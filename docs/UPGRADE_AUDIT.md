# UPGRADE AUDIT

## Scope and validation status

This repository was audited as a working intrusion-detection and investigation platform rather than as a greenfield project. The audit was performed against the current workspace state and the released code paths in the backend, cloud lab, and frontend.

Verified runtime state in this environment:

- Python: 3.11.6
- Node.js: 24.21.0
- npm: 11.19.0
- Backend validation command: `python -m pytest -q`
- Result: 8 tests passed

## 1. Repository structure and entry points

Primary folders and responsibilities:

- `backend/`: FastAPI service, capture engine, detector logic, data, and tests.
- `backend/app/`: Python application package.
- `backend/data/`: local datasets, live capture logs, log exports, and persisted vector-store files.
- `cloud_lab/`: Streamlit demo that injects CIC-IDS2017 flows into the backend.
- `frontend/`: Vite + React dashboard.
- `scripts/`: operational helpers, including the live monitor and vector-index build scripts.

Relevant entry points confirmed in code:

- `backend/app/main.py`: FastAPI application with root, `/health`, and WebSocket alert endpoint.
- `backend/app/api/routes.py`: alert listing, stats, detection ingest, replay controls.
- `backend/app/capture/engine.py`: live capture engine and PCAP ingestion.
- `cloud_lab/app.py`: local cloud-lab simulator.
- `frontend/package.json`: frontend installation and dev/build scripts.

## 2. Existing architecture and verified pipeline

The implemented system follows the intended detection pipeline described in the project README:

1. Packet capture / flow collection
2. CICFlowMeter-compatible flow normalization
3. Retrieval + evidence lookup
4. Optional LLM verdicting
5. Structured alert persistence and dashboard broadcast

The current code path matches that flow:

- `backend/app/capture/engine.py` creates a `CaptureEngine` that uses `scapy` packets and a `FlowTable` to aggregate bidirectional network flows.
- `backend/app/ingestion/flow_normalizer.py` normalizes CSV rows into a `FlowRecord`, stripping whitespace and converting column names to a canonical CIC-like schema.
- `backend/app/detection/pipeline.py` queries the vector store, applies heuristic filtering, and optionally resolves an LLM verdict.
- `backend/app/api/routes.py` exposes ingestion and replay endpoints used by the live demo, the cloud lab, and the frontend dashboard.

## 3. Capture & flow lifecycle

The live capture path is implemented in `backend/app/capture/engine.py` and `backend/app/capture/npcap.py`.

### Npcap support

- `npcap_installed()` checks common Windows Npcap installation directories.
- `list_interfaces()` enumerates interfaces through `scapy` and Windows adapters when available.
- `detect_java_cicflowmeter()` checks explicit paths, environment variables, and local tool directories for CICFlowMeter binaries.

### Runtime behavior

- `CaptureEngine.start()` validates Npcap availability before launching a background sniff thread.
- `CaptureEngine._sniff_loop()` receives packets with `scapy.sniff()` and routes them to `scapy_packet_to_event()`.
- Packet events are placed into `FlowTable`, which tracks idle/active flow timeouts and flushes stale flows.
- `CaptureEngine.stop()` flushes remaining flows and runs final analysis.

### Data export

- `backend/app/capture/csv_logger.py` writes both `flows.csv` and `attacks.csv` into `backend/data/logs`.
- It maintains a thread-safe append lock and produces per-session attack exports when a session ID is available.

## 4. CICFlowMeter-compatible feature normalization

The feature ordering and schema are defined in `backend/app/ingestion/flow_normalizer.py`.

Verified characteristics:

- The file declares a canonical CIC-like schema via `CIC_FEATURE_COLUMNS`.
- `strip_row()` normalizes whitespace and duplicate column names.
- `flow_from_csv_row()` maps common CICFlowMeter and CIC-IDS2017 variants to the same internal field names.
- `flow_to_cic_row()` serializes back to CICFlowMeter-style CSV output, preserving the expected column order.
- `normalize_label()` handles the known CBC-style formatting variations for web-attack labels.
- NaN/infinite values are converted to zero via `_to_float()` to keep detection inputs stable.

This is a pragmatic compatibility layer, not an assertion that the project’s export is byte-for-byte identical to the official Java CICFlowMeter CSV specification. The project explicitly avoids claiming that equivalence unless it is experimentally validated.

## 5. Detection and inference logic

The main detection pipeline is in `backend/app/detection/pipeline.py`.

Confirmed behavior:

- `analyze_csv_row()` converts a row to `FlowRecord` and runs `analyze_flow()`.
- `VectorStore.query()` performs similarity retrieval over persisted embeddings stored under `backend/data/chroma_store`.
- `looks_like_attack_candidate()` applies an inexpensive heuristic prefilter to catch obvious floods, port scans, and single-direction bursts.
- `resolve_adapter()` chooses the active LLM backend. It prefers Ollama when available, then Anthropic if configured, and otherwise falls back to retrieval-only mode.
- `analyze_flow()` keeps classification working without a live LLM by using retrieval-based fallback logic.

Persistence and alerting:

- `backend/app/db/models.py` creates the SQLite-backed `alerts` table.
- `backend/app/api/routes.py` exposes stats and alert-list endpoints backed by the SQLAlchemy model.
- `backend/app/api/ws.py` exposes a simple WebSocket broadcast hub for live frontend updates.

## 6. RAG and LLM implementation

The project contains a retrieval stack and an adapter layer: `backend/app/rag/` and `backend/app/llm/`.

Notable verified components:

- `backend/app/rag/embedder.py`: embedding wrapper used by the vector store.
- `backend/app/rag/vector_store.py`: persisted cosine-similarity retrieval index with `add()` and `query()` methods.
- `backend/app/llm/factory.py`: provider resolution logic for `auto`, `retrieval`, `ollama`, and `anthropic`.
- `backend/app/llm/ollama_adapter.py` and `backend/app/llm/anthropic_adapter.py`: provider-specific adapters.
- `backend/app/llm/verdict_schema.py`: Pydantic verdict schema.

Important limitation:

- The code uses retrieval-plus-LLM reasoning as an operational pattern, but it does not claim a production-grade detection model trained on a known benchmark. The project’s design is intentionally modular and falls back gracefully when external services are not available.

## 7. API and frontend integration

Verified API behavior:

- `GET /` returns backend entry points.
- `GET /health` reports service state, LLM adapter, index size, and capture status.
- `POST /api/ingest/flow` ingests a single CIC-style flow row.
- `GET /api/alerts` and `/api/stats` provide persisted alert history and aggregate counts.
- `POST /api/replay/start` and `/api/replay/stop` drive synthetic demo playback.
- `WS /ws/alerts` streams live verdicts to clients.

Frontend stack:

- `frontend/package.json` confirms Vite + React + TypeScript + Recharts.
- The frontend is designed to connect to the backend at `http://127.0.0.1:8000` and display live alerts.
- The demo cloud lab in `cloud_lab/app.py` is not a second detection engine; it is a local simulation that posts flow rows to the same backend API.

## 8. Streamlit cloud lab and demo flow

The `cloud_lab/app.py` module does the following:

- loads CIC-2017 sample CSVs from `backend/data/cic2017`
- filters by scenario (DDoS, port scan, web attack, benign)
- pushes a configurable number of flows to the backend via `requests.post(... /api/ingest/flow)`
- tracks session cursor and total-push counters in Streamlit session state
- renders results and keeps the demo running without requiring a second model stack

This path is a demonstration harness; it intentionally uses labeled sample traffic that is visibly simulated or replayed rather than pretending to be production telemetry.

## 9. Known limitations and risks

The codebase is functional and the current validation passes, but the following limitations remain important:

1. The detection engine is a hybrid retrieval + heuristic + optional LLM architecture rather than a fully trained production classifier.
2. `CaptureEngine` is tuned for local Windows/Npcap workflows and is not guaranteed to work in non-Windows environments without scapy interface support.
3. The project stores persisted local data in `backend/data` and expects a stable directory layout; this is suitable for a demo environment but not a distributed multi-tenant deployment.
4. AI and retrieval services are optional; the backend falls back to retrieval-only behavior, which is useful for resilience but not equivalent to a calibrated supervised model.
5. The project does not claim perfect accuracy or a guaranteed attack-detection rate; it is designed for experimentation and demonstration.

## 10. Recommended implementation sequence

1. Keep the current core backend stable and validated.
2. Treat the flow-normalizer and CSV logger as the canonical edge between dataset files, live capture, and ingestion.
3. Add or refine real supervised learning only behind a training pipeline and artifact registry, not as an ad hoc runtime shortcut.
4. Keep the LLM/RAG stack separate from the latency-critical packet path.
5. Maintain the current fallback design: retrieval or heuristics should remain available when external services are down.
6. Validate upstream and downstream changes with the existing backend test suite before expanding the feature set.

## 11. Conclusion

The project is already a credible, working prototype of a local network intrusion-detection system with:

- live capture capability
- CICFlowMeter-style normalization
- persisted evidence retrieval
- optional LLM verdicting
- attack CSV logging
- real-time alert broadcast
- a Streamlit demo and React dashboard

It is appropriately positioned as an experimental, locally run security analysis platform rather than a production grade, universally deployed IDS. The current design is sound in principle, matches the project’s documented architecture, and has been validated by the backend test suite.
