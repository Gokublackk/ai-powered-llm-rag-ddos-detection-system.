# Project Audit

## Existing implementation

- Backend: FastAPI, SQLAlchemy, Pydantic Settings, SQLite/PostgreSQL support.
- Frontend: React 18, React Router, Tailwind CSS, Motion, Recharts, Three.js, and Lucide.
- Detection: Npcap/Scapy capture, CICFlowMeter-compatible exporter, 78-feature normalization, ML inference, RAG retrieval, heuristics, Ollama/Anthropic/retrieval fallback.
- Persistence: SQLAlchemy `Alert`, `EvalRun`, `EvaluationExperiment`, and `EvaluationReport` records plus CSV logs.
- Live delivery: `/ws/alerts` WebSocket and REST APIs.
- Dataset workflow: CIC-IDS2017 was the original primary recorded dataset. CIC-DDoS2019 support is now configured and discovered through `CIC_DDOS2019_DATA_DIR`.
- Evaluation: benchmark execution, experiment persistence, and JSON/CSV/PDF report generation.

## Actual routes

Production:

- `/`
- `/workflow`
- `/architecture`

Research:

- `/evaluation`
- `/evaluation/model`
- `/evaluation/dataset-lab`
- `/evaluation/agent`
- `/evaluation/rag`
- `/evaluation/flows`
- `/evaluation/experiments`
- `/evaluation/reports`
- `/evaluation/research`

## Current limitation

CIC-DDoS2019 CSV files were not found in the workspace or on the D: drive during this audit. Dataset APIs return explicit unavailable/warning states until the extracted files are placed under the configured directory.
