from app.capture.cic_exporter import PacketEvent, packets_to_flows
from app.capture.csv_logger import AttackCsvLogger
from app.ingestion.flow_normalizer import FlowRecord
from app.rag.templater import flow_to_text

def test_packets_to_flows_builds_cic_columns():
    packets = [
        PacketEvent(1.0, "10.0.0.1", "10.0.0.2", 44321, 80, 6, 60, 40, 0, 8192, "S"),
        PacketEvent(1.01, "10.0.0.2", "10.0.0.1", 80, 44321, 6, 60, 40, 0, 8192, "SA"),
        PacketEvent(1.02, "10.0.0.1", "10.0.0.2", 44321, 80, 6, 120, 40, 80, 8192, "PA"),
        PacketEvent(1.03, "10.0.0.2", "10.0.0.1", 80, 44321, 6, 200, 40, 160, 8192, "PA"),
        PacketEvent(1.04, "10.0.0.1", "10.0.0.2", 44321, 80, 6, 60, 40, 0, 8192, "FA"),
    ]
    rows = packets_to_flows(packets, session_id="demo", idle=1.0, active=30.0)
    assert len(rows) == 1
    row = rows[0]
    assert row["Source IP"] == "10.0.0.1"
    assert row["Destination Port"] == 80
    assert row["Total Fwd Packets"] == 3
    assert row["Total Backward Packets"] == 2
    assert row["SYN Flag Count"] >= 1
    assert row["Session ID"] == "demo"
    assert float(row["Flow Packets/s"]) > 0


def test_attack_csv_logger_appends(tmp_path):
    logger = AttackCsvLogger(tmp_path)
    flow = FlowRecord(
        destination_port=80,
        src_ip="1.1.1.1",
        dst_ip="8.8.8.8",
        src_port=5555,
        protocol="6",
        session_id="s1",
        flow_packets_s=100,
        total_fwd_packets=10,
        total_bwd_packets=1,
    )
    logger.log_flow(flow)
    logger.log_attack(
        {
            "id": 9,
            "verdict": "ATTACK",
            "attack_type": "DDoS",
            "confidence": 0.91,
            "severity": "high",
            "source": "retrieval",
            "recommended_action": "rate-limit",
            "reasoning": "flood",
        },
        flow,
    )
    logger.log_attack({"verdict": "BENIGN", "attack_type": "BENIGN"}, flow)
    attacks = logger.recent_attacks()
    assert len(attacks) == 1
    assert attacks[0]["attack_type"] == "DDoS"
    assert attacks[0]["src_ip"] == "1.1.1.1"
    text = logger.flows_path.read_text(encoding="utf-8")
    assert "1.1.1.1" in text


def test_session_attack_path_stays_within_logs_dir(tmp_path):
    logger = AttackCsvLogger(tmp_path)

    path = logger.session_attack_path("capture/../../external")

    assert path.parent.resolve() == tmp_path.resolve()
    assert path.name == "attacks_capture_external.csv"


def test_template_still_works():
    flow = FlowRecord(destination_port=80, syn_flag_count=1, flow_packets_s=12)
    text = flow_to_text(flow)
    assert "destination port 80" in text
