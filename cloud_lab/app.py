"""Temporary PaaS/SaaS-style cloud tenant for viva testing.

This is not a second detection stack. It only pushes CIC-IDS2017 flow rows
into the existing FastAPI backend (`POST /api/ingest/flow`).

Run after backend (port 8000) and frontend (port 5173):
    streamlit run cloud_lab/app.py --server.port 8501
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
CIC_DIR = ROOT / "backend" / "data" / "cic2017"

SCENARIOS = {
    "DDoS flood (Friday afternoon)": {
        "file": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "want_attack": True,
        "blurb": "HTTP/HTTPS volumetric flood toward the tenant load balancer.",
    },
    "Port scan": {
        "file": "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "want_attack": True,
        "blurb": "Recon against exposed tenant ports.",
    },
    "Web application attack": {
        "file": "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "want_attack": True,
        "blurb": "Brute-force / XSS / SQLi-style web traffic on the SaaS app.",
    },
    "Infiltration": {
        "file": "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        "want_attack": True,
        "blurb": "Slow infiltration after a foothold inside the VPC.",
    },
    "Normal customer traffic (benign)": {
        "file": "Monday-WorkingHours.pcap_ISCX.csv",
        "want_attack": False,
        "blurb": "Healthy tenant API traffic — detector should stay quiet.",
    },
}


def _jsonable(row: dict) -> dict:
    out: dict = {}
    for key, value in row.items():
        name = str(key).strip()
        if pd.isna(value):
            continue
        if hasattr(value, "item"):
            try:
                value = value.item()
            except (ValueError, AttributeError):
                pass
        out[name] = value
    return out


@st.cache_data(show_spinner=False)
def load_pool(csv_name: str, want_attack: bool, limit: int = 800) -> list[dict]:
    path = CIC_DIR / csv_name
    if not path.exists():
        return []
    frame = pd.read_csv(path, nrows=limit, low_memory=False)
    frame.columns = [str(c).strip() for c in frame.columns]
    if "Label" not in frame.columns:
        return [_jsonable(r) for r in frame.to_dict(orient="records")]
    labels = frame["Label"].astype(str).str.strip().str.upper()
    if want_attack:
        picked = frame[labels != "BENIGN"]
        if picked.empty:
            picked = frame
    else:
        picked = frame[labels == "BENIGN"]
        if picked.empty:
            picked = frame
    return [_jsonable(r) for r in picked.to_dict(orient="records")]


def health_payload(api: str) -> tuple[bool, dict | str]:
    try:
        response = requests.get(f"{api.rstrip('/')}/health", timeout=4)
        response.raise_for_status()
        return True, response.json()
    except requests.RequestException as exc:
        return False, str(exc)


def push_flow(api: str, row: dict, source: str) -> dict:
    response = requests.post(
        f"{api.rstrip('/')}/api/ingest/flow",
        params={"source": source},
        json=row,
        timeout=60,
    )
    response.raise_for_status()
    return response.json()


st.set_page_config(page_title="Nimbus Cloud Lab", page_icon="☁️", layout="wide")

st.markdown(
    """
    <style>
      .block-container {padding-top: 1.4rem;}
      div[data-testid="stMetric"] {background: #0f172a; border: 1px solid #1e293b; padding: 12px; border-radius: 12px;}
    </style>
    """,
    unsafe_allow_html=True,
)

st.sidebar.title("Nimbus Cloud")
st.sidebar.caption("Temporary presentation tenant · not a real cloud account")
api_url = st.sidebar.text_input("Detector API", value="http://127.0.0.1:8000")
tenant = st.sidebar.text_input("Tenant", value="acme-payments")
region = st.sidebar.selectbox("Region", ["ap-south-1", "us-east-1", "eu-west-1"])
source_tag = f"cloud-lab:{tenant}"

ok, health = health_payload(api_url)
st.sidebar.write("Detector link")
if ok and isinstance(health, dict):
    st.sidebar.success(f"Connected · index {health.get('index_size', '?')} · {health.get('llm_adapter', '?')}")
else:
    st.sidebar.error("Backend is down. Start uvicorn on port 8000 first.")
    st.sidebar.code(str(health))

st.title("Nimbus Cloud Control Plane")
st.caption(
    "Dummy PaaS/SaaS infrastructure for the viva. Pushing traffic here sends real CIC-2017 "
    "flows into the existing detector — watch the React dashboard, not this page, for alerts."
)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Tenant", tenant)
c2.metric("Region", region)
c3.metric("API gateway", "Healthy")
c4.metric("Detector", "Online" if ok else "Offline")

left, right = st.columns((1.15, 1))
with left:
    st.subheader("Workloads")
    st.dataframe(
        pd.DataFrame(
            [
                {"service": "payments-api", "kind": "SaaS API", "replicas": 3, "status": "Running"},
                {"service": "checkout-web", "kind": "PaaS web", "replicas": 2, "status": "Running"},
                {"service": "edge-lb", "kind": "Load balancer", "replicas": 1, "status": "Running"},
                {"service": "ids-sidecar", "kind": "Flow export → detector", "replicas": 1, "status": "Linked" if ok else "Waiting"},
            ]
        ),
        hide_index=True,
        use_container_width=True,
    )

with right:
    st.subheader("Push test traffic")
    scenario = st.selectbox("Scenario", list(SCENARIOS.keys()))
    meta = SCENARIOS[scenario]
    st.write(meta["blurb"])
    burst = st.slider("Flows to push", 1, 8, 1)
    pool = load_pool(meta["file"], meta["want_attack"])
    st.caption(f"{len(pool)} CIC-2017 sample flows ready from `{meta['file']}`")

    if st.button("Push traffic to detector", type="primary", disabled=not ok or not pool):
        results = []
        start = st.session_state.get("cursor", 0)
        for i in range(burst):
            row = dict(pool[(start + i) % len(pool)])
            row["Source IP"] = row.get("Source IP") or f"203.0.113.{(start + i) % 200 + 1}"
            row["Destination IP"] = row.get("Destination IP") or "10.8.0.12"
            row["Session ID"] = source_tag
            try:
                verdict = push_flow(api_url, row, source_tag)
                results.append(verdict)
            except requests.RequestException as exc:
                st.error(f"Push failed: {exc}")
                break
        st.session_state["cursor"] = start + burst
        st.session_state["last"] = results
        attacks = [r for r in results if str(r.get("verdict", "")).upper() == "ATTACK"]
        if attacks:
            st.success(
                f"Detector labeled {len(attacks)}/{len(results)} as ATTACK. "
                "Open http://localhost:5173 — live feed + attacks.csv should update."
            )
        elif results:
            st.info(
                f"Pushed {len(results)} flow(s); none labeled ATTACK. "
                "Benign is expected for the normal-traffic scenario."
            )

last = st.session_state.get("last") or []
if last:
    st.subheader("Last detector replies")
    st.json(
        [
            {
                "verdict": item.get("verdict"),
                "attack_type": item.get("attack_type"),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "source": item.get("source"),
                "true_label": item.get("true_label"),
            }
            for item in last
        ]
    )
    with st.expander("Full JSON"):
        st.code(json.dumps(last, indent=2, default=str))

st.markdown(
    "**Guide note:** this control plane is a local mock. A production SaaS would run the same "
    "`/api/ingest/flow` contract from VPC flow logs or a sidecar, with auth, TLS, and a real cloud account."
)
