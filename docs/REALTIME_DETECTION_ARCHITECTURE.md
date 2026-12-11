# Realtime Detection Architecture

```text
Network Traffic
  -> Npcap Capture
  -> Flow Aggregation
  -> CICFlowMeter Feature Extraction
  -> Feature Normalization
  -> ML Detection
  -> RAG Retrieval
  -> Heuristic Analysis
  -> Conditional LLM
  -> Final Threat Decision
  -> SQLAlchemy Alert Persistence
  -> WebSocket Broadcast
  -> Production Dashboard
```

Actual module responsibilities:

- `capture/npcap.py`: interface and capture discovery.
- `capture/cic_exporter.py`: packet-to-flow and CIC feature aggregation.
- `ingestion/flow_normalizer.py`: canonical schema and numeric normalization.
- `ml/inference.py`: registered model inference.
- `rag/vector_store.py`: similarity retrieval.
- `detection/heuristics.py`: lightweight candidate analysis.
- `llm/factory.py`: provider selection.
- `detection/pipeline.py`: real branch ordering and final verdict.
- `db/models.py`: persistent alert and experiment records.
- `api/ws.py`: live event broadcasting.

Capture controls call existing start/stop API endpoints. The architecture page does not pause or stop real capture when its visualization is paused.
