"""Temporary PaaS/SaaS-style cloud tenant for viva testing.

This is not a second detection stack. It only pushes CIC-IDS2017 flow rows
into the existing FastAPI backend (`POST /api/ingest/flow`).

Run after backend (port 8000) and frontend (port 5173):
    streamlit run cloud_lab/app.py --server.port 8501
"""

from __future__ import annotations

import json
import math
from numbers import Real
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st  # type: ignore[import-not-found]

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


def _jsonable(row: dict[str, Any]) -> dict[str, Any]:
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
        if isinstance(value, Real) and not math.isfinite(value):
            continue
        out[name] = value
    return out


@st.cache_data(show_spinner=False)
def load_pool(csv_name: str, want_attack: bool, limit: int = 800) -> list[dict[str, Any]]:
    path = CIC_DIR / csv_name
    if not path.exists():
        raise FileNotFoundError(f"CIC-2017 sample file not found: {path}")

    picked_rows: list[dict[str, Any]] = []
    rows_scanned = 0
    scan_limit = 250_000
    for chunk in pd.read_csv(path, chunksize=10_000, low_memory=False):
        chunk.columns = [str(column).strip() for column in chunk.columns]
        if "Label" not in chunk.columns:
            raise ValueError(f"The sample file has no Label column: {path.name}")

        labels = chunk["Label"].astype(str).str.strip().str.upper()
        mask = labels.ne("BENIGN") if want_attack else labels.eq("BENIGN")
        matching = chunk.loc[mask]
        remaining = limit - len(picked_rows)
        picked_rows.extend(
            _jsonable(row)
            for row in matching.head(remaining).to_dict(orient="records")
        )
        rows_scanned += len(chunk)
        if len(picked_rows) >= limit or rows_scanned >= scan_limit:
            break

    if not picked_rows:
        traffic_kind = "attack" if want_attack else "benign"
        raise ValueError(
            f"No {traffic_kind} flows were found in the first {rows_scanned:,} "
            f"rows of {path.name}."
        )
    return picked_rows


@st.cache_data(ttl=5, max_entries=5, show_spinner=False)
def health_payload(api: str) -> tuple[bool, dict | str]:
    base_url = api.strip().rstrip("/")
    if not base_url:
        return False, "Enter the backend URL."
    try:
        response = requests.get(f"{base_url}/health", timeout=10)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return False, "The backend returned an unexpected health response."
        return True, payload
    except (requests.RequestException, ValueError) as exc:
        return False, str(exc)


def push_flow(api: str, row: dict[str, Any], source: str) -> dict[str, Any]:
    response = requests.post(
        f"{api.strip().rstrip('/')}/api/ingest/flow",
        params={"source": source},
        json=row,
        timeout=60,
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict):
        raise ValueError("The detector returned an unexpected response.")
    return result


st.set_page_config(page_title="Nimbus Cloud Lab", page_icon=":material/cloud:", layout="wide")

st.sidebar.title("Nimbus Cloud")
st.sidebar.caption("Local demo tenant · connected to your intrusion detector")
api_url = st.sidebar.text_input(
    "Detector API",
    value="http://127.0.0.1:8000",
    help="Base URL of the FastAPI backend.",
)
tenant = st.sidebar.text_input("Tenant", value="acme-payments", max_chars=40).strip()
region = st.sidebar.selectbox("Region", ["ap-south-1", "us-east-1", "eu-west-1"])
source_tag = f"cloud-lab:{tenant or 'demo'}"

if st.sidebar.button("Refresh connection", icon=":material/refresh:"):
    health_payload.clear()
ok, health = health_payload(api_url)
if ok:
    st.sidebar.success(
        f"Connected · {health.get('llm_adapter', 'detector')} · "
        f"{health.get('index_size', '?')} indexed flows"
    )
else:
    st.sidebar.error("Detector offline")
    st.sidebar.caption("Start FastAPI on port 8000, then refresh the connection.")
    with st.sidebar.expander("Connection details"):
        st.code(str(health))
st.sidebar.divider()
st.sidebar.link_button(
    "Open detector dashboard",
    "http://localhost:5173",
    icon=":material/open_in_new:",
    width="stretch",
)

st.title("Nimbus Cloud Lab")
st.caption(
    "A local cloud-tenant simulation that streams CIC-IDS2017 traffic into the "
    "backend detector. Use the dashboard to follow alerts in real time."
)

with st.container(horizontal=True, gap="medium"):
    st.metric("Tenant", tenant or "Demo")
    st.metric("Region", region)
    st.metric("Detector", "Online" if ok else "Offline")
    st.metric("Flows sent this session", st.session_state.get("total_pushed", 0))

workloads_column, traffic_column = st.columns((1, 1.2), gap="large")
with workloads_column:
    with st.container(border=True):
        st.subheader("Tenant workloads", divider="gray")
        workloads = pd.DataFrame(
            [
                {"Service": "payments-api", "Type": "SaaS API", "Replicas": 3, "Status": "Running"},
                {"Service": "checkout-web", "Type": "PaaS web", "Replicas": 2, "Status": "Running"},
                {"Service": "edge-lb", "Type": "Load balancer", "Replicas": 1, "Status": "Running"},
                {
                    "Service": "ids-sidecar",
                    "Type": "Flow export",
                    "Replicas": 1,
                    "Status": "Linked" if ok else "Waiting",
                },
            ]
        )
        st.dataframe(workloads, hide_index=True)
        st.caption("Simulated services only; no traffic is generated against real infrastructure.")

with traffic_column:
    with st.container(border=True):
        st.subheader("Send test traffic", divider="gray")
        scenario = st.selectbox("Traffic scenario", list(SCENARIOS))
        meta = SCENARIOS[scenario]
        st.write(meta["blurb"])

        try:
            pool = load_pool(meta["file"], meta["want_attack"])
        except (OSError, ValueError, pd.errors.ParserError) as exc:
            pool = []
            st.error(f"Could not load the selected CIC-2017 sample: {exc}")

        st.caption(f"{len(pool):,} matching sample flows ready · `{meta['file']}`")
        burst = st.slider("Flows per push", min_value=1, max_value=8, value=1)
        push_clicked = st.button(
            "Push traffic to detector",
            type="primary",
            icon=":material/bolt:",
            disabled=not ok or not pool or not tenant,
            width="stretch",
        )
        if not tenant:
            st.warning("Enter a tenant name before sending flows.")
        elif not ok:
            st.info("Start the FastAPI backend to enable flow delivery.")

        if pool:
            preview_columns = [
                column
                for column in (
                    "Label",
                    "Destination Port",
                    "Protocol",
                    "Flow Packets/s",
                )
                if column in pool[0]
            ]
            with st.expander("Preview selected flows"):
                st.dataframe(
                    pd.DataFrame(pool)[preview_columns].head(5),
                    hide_index=True,
                )

        if push_clicked:
            results: list[dict[str, Any]] = []
            start = st.session_state.get("cursor", 0)
            with st.spinner("Sending flows to the detector..."):
                for offset in range(burst):
                    sample_index = start + offset
                    row = dict(pool[sample_index % len(pool)])
                    row["Source IP"] = row.get("Source IP") or (
                        f"203.0.113.{sample_index % 200 + 1}"
                    )
                    row["Destination IP"] = row.get("Destination IP") or "10.8.0.12"
                    row["Session ID"] = source_tag
                    try:
                        results.append(push_flow(api_url, row, source_tag))
                    except (requests.RequestException, ValueError) as exc:
                        st.error(f"Flow {offset + 1} failed: {exc}")
                        break

            st.session_state["cursor"] = start + len(results)
            st.session_state["last"] = results
            st.session_state["total_pushed"] = (
                st.session_state.get("total_pushed", 0) + len(results)
            )

            attacks = [
                result
                for result in results
                if str(result.get("verdict", "")).upper() == "ATTACK"
            ]
            if attacks:
                st.success(
                    f"Detector flagged {len(attacks)} of {len(results)} delivered "
                    "flow(s). Check the live dashboard for the alert details."
                )
            elif results:
                st.info(
                    f"Delivered {len(results)} flow(s); none were labeled ATTACK. "
                    "This is expected for normal customer traffic."
                )

last = st.session_state.get("last") or []
if last:
    st.subheader("Latest detector results")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Verdict": item.get("verdict", "Unknown"),
                    "Attack type": item.get("attack_type", "—"),
                    "Severity": item.get("severity", "—"),
                    "Confidence": item.get("confidence"),
                    "Source": item.get("source", "—"),
                    "CIC-2017 label": item.get("true_label", "—"),
                }
                for item in last
            ]
        ),
        hide_index=True,
    )
    with st.expander("View raw detector response"):
        st.code(json.dumps(last, indent=2, default=str), language="json")

with st.expander("About this demo"):
    st.write(
        "This control plane is a local mock for demonstrations. A production "
        "deployment would send VPC flow logs through an authenticated, encrypted "
        "integration rather than using this sample-data interface."
    )
