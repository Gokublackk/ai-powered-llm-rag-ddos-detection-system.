from app.ingestion.flow_normalizer import flow_from_csv_row
from app.rag.templater import flow_to_text


BENIGN_ROW = {
    "Destination Port": 49188,
    "Flow Duration": 4,
    "Total Fwd Packets": 2,
    "Total Backward Packets": 0,
    "Total Length of Fwd Packets": 12,
    "Total Length of Bwd Packets": 0,
    "Fwd Packet Length Max": 6,
    "Fwd Packet Length Min": 6,
    "Fwd Packet Length Mean": 6,
    "Fwd Packet Length Std": 0,
    "Bwd Packet Length Max": 0,
    "Bwd Packet Length Min": 0,
    "Bwd Packet Length Mean": 0,
    "Bwd Packet Length Std": 0,
    "Flow Bytes/s": 3000000,
    "Flow Packets/s": 500000,
    "Flow IAT Mean": 4,
    "Flow IAT Std": 0,
    "Flow IAT Max": 4,
    "Flow IAT Min": 4,
    "Fwd IAT Total": 4,
    "Fwd IAT Mean": 4,
    "Fwd IAT Std": 0,
    "Fwd IAT Max": 4,
    "Fwd IAT Min": 4,
    "Bwd IAT Total": 0,
    "Bwd IAT Mean": 0,
    "Bwd IAT Std": 0,
    "Bwd IAT Max": 0,
    "Bwd IAT Min": 0,
    "Fwd PSH Flags": 0,
    "Bwd PSH Flags": 0,
    "Fwd URG Flags": 0,
    "Bwd URG Flags": 0,
    "Fwd Header Length": 40,
    "Bwd Header Length": 0,
    "Fwd Packets/s": 500000,
    "Bwd Packets/s": 0,
    "Min Packet Length": 6,
    "Max Packet Length": 6,
    "Packet Length Mean": 6,
    "Packet Length Std": 0,
    "Packet Length Variance": 0,
    "FIN Flag Count": 0,
    "SYN Flag Count": 0,
    "RST Flag Count": 0,
    "PSH Flag Count": 0,
    "ACK Flag Count": 1,
    "URG Flag Count": 1,
    "CWE Flag Count": 0,
    "ECE Flag Count": 0,
    "Down/Up Ratio": 0,
    "Average Packet Size": 9,
    "Avg Fwd Segment Size": 6,
    "Avg Bwd Segment Size": 0,
    "Fwd Avg Bytes/Bulk": 0,
    "Fwd Avg Packets/Bulk": 0,
    "Fwd Avg Bulk Rate": 0,
    "Bwd Avg Bytes/Bulk": 0,
    "Bwd Avg Packets/Bulk": 0,
    "Bwd Avg Bulk Rate": 0,
    "Subflow Fwd Packets": 2,
    "Subflow Fwd Bytes": 12,
    "Subflow Bwd Packets": 0,
    "Subflow Bwd Bytes": 0,
    "Init_Win_bytes_forward": 329,
    "Init_Win_bytes_backward": -1,
    "act_data_pkt_fwd": 1,
    "min_seg_size_forward": 20,
    "Active Mean": 0,
    "Active Std": 0,
    "Active Max": 0,
    "Active Min": 0,
    "Idle Mean": 0,
    "Idle Std": 0,
    "Idle Max": 0,
    "Idle Min": 0,
    "Label": "BENIGN",
}


def test_normalize_strips_spaces_and_maps_port():
    spaced = {" Destination Port": "80", " Flow Duration": "100", "Label": "DDoS"}
    spaced.update({k: 0 for k in BENIGN_ROW if k not in spaced})
    flow = flow_from_csv_row(spaced)
    assert flow.destination_port == 80
    assert flow.label == "DDoS"


def test_template_mentions_port_and_flags():
    flow = flow_from_csv_row(BENIGN_ROW)
    text = flow_to_text(flow)
    assert "destination port 49188" in text
    assert "SYN" in text
    assert "packets/s" in text
