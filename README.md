# AI-Powered LLM & RAG DDoS Detection System

An end-to-end **Hybrid Network Intrusion & DDoS Detection Platform** combining **Npcap packet capture**, **CICFlowMeter-compatible 78-feature extraction**, **Supervised ML classification**, **Retrieval-Augmented Generation (RAG)** over labeled CIC-IDS2017 / CIC-DDoS2019 flows + attack definitions, and **LLM reasoning** (Ollama local or Anthropic Claude), complete with a **FastAPI + WebSocket backend**, **React 3D/Telemetry Dashboard**, **Research Evaluation Console**, **Streamlit Cloud Lab Simulator**, and **Docker Compose** deployment.

---

## Table of Contents

1. [System Flowcharts & Architecture](#system-flowcharts--architecture)
   - [1. End-to-End Architecture Flowchart](#1-end-to-end-architecture-flowchart)
   - [2. Hybrid Detection Pipeline Decision Flow](#2-hybrid-detection-pipeline-decision-flow)
   - [3. Docker Compose Service Topology](#3-docker-compose-service-topology)
2. [Project Structure (Every File & Module)](#project-structure-every-file--module)
3. [How to Import & Set Up the Project](#how-to-import--set-up-the-project)
4. [How to Run Each Component & File Step-by-Step](#how-to-run-each-component--file-step-by-step)
   - [Step 1: Backend Environment & Vector Index (`build_index.py`)](#step-1-backend-environment--vector-index-build_indexpy)
   - [Step 2: Train or Inspect Supervised ML Model (`train.py` / `train_cic_model.py`)](#step-2-train-or-inspect-supervised-ml-model-trainpy--train_cic_modelpy)
   - [Step 3: Run the FastAPI Backend (`app/main.py`)](#step-3-run-the-fastapi-backend-appmainpy)
   - [Step 4: Run the React Dashboard (`frontend/`)](#step-4-run-the-react-dashboard-frontend)
   - [Step 5: Run the Cloud Lab Traffic Simulator (`cloud_lab/app.py`)](#step-5-run-the-cloud-lab-traffic-simulator-cloud_labapppy)
   - [Step 6: Run External CICFlowMeter Bridge (`scripts/live_monitor.py`)](#step-6-run-external-cicflowmeter-bridge-scriptslive_monitorpy)
   - [Step 7: Run Single-Flow CLI Detection (`app/cli_detect.py`)](#step-7-run-single-flow-cli-detection-appcli_detectpy)
   - [Step 8: Run Evaluation Benchmark (`app/evaluation/benchmark.py`)](#step-8-run-evaluation-benchmark-appevaluationbenchmarkpy)
   - [Step 9: Run Automated Tests (`pytest`)](#step-9-run-automated-tests-pytest)
5. [How to Use Docker & Docker Compose](#how-to-use-docker--docker-compose)
6. [Datasets Setup (CIC-IDS2017 & CIC-DDoS2019)](#datasets-setup-cic-ids2017--cic-ddos2019)
7. [API & WebSocket Reference](#api--websocket-reference)
8. [Production Security & Operations](#production-security--operations)

---

## System Flowcharts & Architecture

> **Interactive Offline Explorer:** Open [`docs/project_architecture_workflow.html`](./docs/project_architecture_workflow.html) in any browser for an animated phase-by-phase workflow simulator, technology matrix, folder contribution explorer, and Docker/native topology viewer.

### 1. End-to-End Architecture Flowchart

```mermaid
flowchart LR
    subgraph Sources["1. Traffic & Flow Sources"]
        NIC["Live NIC Sniffer\n(Npcap / Scapy)"]
        PCAP["Offline PCAP Upload\n(.pcap / .pcapng)"]
        JAVA["Java CICFlowMeter\n+ live_monitor.py"]
        REPLAY["CIC Dataset Replay\n(/api/replay/start)"]
        LAB["Cloud Lab Simulator\n(Streamlit :8501)"]
    end

    subgraph Normalize["2. Feature Engineering"]
        EXP["CICFlowMeter Exporter\n(cic_exporter.py)"]
        NORM["78-Feature Normalizer\n(flow_normalizer.py)"]
    end

    subgraph Engine["3. Hybrid AI Detection Engine"]
        ML["Supervised ML Model\n(RandomForest / ExtraTrees)"]
        RAG["RAG Vector Store\n(TF-IDF / SBERT + KB)"]
        HEUR["Heuristic Prefilter\n(heuristics.py)"]
        LLM["Conditional LLM\n(Ollama / Anthropic)"]
        PIPE["Pipeline Orchestrator\n(pipeline.py)"]
    end

    subgraph Outputs["4. Persistence, Alerts & UI"]
        DB["SQLite / PostgreSQL\n(alerts.db / sentinel)"]
        CSV["CSV Audit Logs\n(attacks.csv & flows.csv)"]
        WS["WebSocket Hub\n(/ws/alerts)"]
        UI["React Dashboard (:5173)\n& Research Console"]
    end

    NIC --> EXP
    PCAP --> EXP
    EXP --> NORM
    JAVA --> NORM
    REPLAY --> NORM
    LAB --> NORM

    NORM --> PIPE
    PIPE --> ML
    PIPE --> RAG
    PIPE --> HEUR
    PIPE --> LLM

    PIPE --> DB
    PIPE --> CSV
    PIPE --> WS
    WS --> UI
    DB --> UI
```

### 2. Hybrid Detection Pipeline Decision Flow

Implemented in `backend/app/detection/pipeline.py` (`analyze_flow`):

```mermaid
flowchart TD
    A["Incoming 78-Feature FlowRecord"] --> B["Convert Flow to Text\n(flow_to_text)"]
    B --> C["Query RAG Vector Store\n(top-k CIC flows + attack KB)"]
    C --> D["Compute Signals:\n1. retrieval_guess\n2. ml_prediction\n3. looks_like_attack_candidate"]

    D --> E{"ML predicts ATTACK?"}
    E -- Yes --> F["Verdict = ATTACK\nsource: ml_detector"]
    E -- No --> G{"ML BENIGN & RAG ATTACK?"}
    G -- Yes --> H["Verdict = ATTACK\nsource: retrieval"]
    G -- No --> I{"Prefilter enabled &\nnot candidate & RAG BENIGN?"}
    I -- Yes --> J["Verdict = BENIGN\nsource: prefilter\n(Skip LLM for low latency)"]
    I -- No --> K{"LLM Adapter available?\n(Ollama or Anthropic)"}
    K -- Yes --> L["Prompt LLM + RAG Evidence\n(Retry once if invalid JSON)"]
    L -- Valid JSON --> M["Verdict from LLM\nsource: ollama / anthropic"]
    L -- Error / Invalid --> N["Verdict = retrieval_guess\nsource: retrieval_fallback"]
    K -- No --> O["Verdict = retrieval_guess\nsource: retrieval"]

    F --> P["Persist Alert + Log CSV + Broadcast /ws/alerts"]
    H --> P
    J --> P
    M --> P
    N --> P
    O --> P
```

### 3. Docker Compose Service Topology

```mermaid
flowchart LR
    USER["User Browser\nHTTP :5173 | HTTPS :8443"] --> NGINX["frontend container\n(Nginx + React Build)"]
    NGINX -- "/api/* & /health" --> BACKEND["backend container\n(FastAPI + Uvicorn :8000)"]
    NGINX -- "/ws/*" --> BACKEND
    BACKEND -- "SQLAlchemy" --> PG["postgres container\n(PostgreSQL 16 :5432)"]
    BACKEND -- "host.docker.internal:11434" --> OLLAMA["Host Ollama\n(llama3.1:8b-instruct)"]
    BACKEND -. "Volume ./backend/data" .-> DATA["Persisted Models, RAG,\nSQLite & CSV Logs"]
    NGINX -. "Read-only ./certs" .-> CERTS["TLS Certificates"]
```

---

## Project Structure (Every File & Module)

### Root & DevOps Files
| File / Directory | Purpose |
|---|---|
| `docker-compose.yml` | Orchestrates `backend`, `postgres`, and `frontend` services with healthchecks and volumes |
| `.env.example` | Root environment template for PostgreSQL credentials used by Docker Compose |
| `.dockerignore` | Excludes `.git`, `venv`, `node_modules`, `dist`, `.env`, and `backend/data` from Docker context |
| `.gitignore` | Ignores virtualenvs, secrets, TLS certs, large CSV datasets, runtime logs, and build artifacts |
| `OPERATIONS.md` | Production operations runbook (daily startup, backups, TLS, retention, incident rollback) |
| `docs/` | Architecture guides, migration (`CIC_DDOS2019_MIGRATION.md`), audit, research-mode docs, and [`project_architecture_workflow.html`](./docs/project_architecture_workflow.html) |

### Backend (`backend/`)
| File | Role |
|---|---|
| `backend/Dockerfile` | Python 3.11-slim non-root (`sentinel`) container running `uvicorn app.main:app` |
| `backend/.env.example` | Backend configuration template (LLM provider, embeddings, ML artifact dir, DB, API key, rate limits) |
| `backend/requirements.txt` | Python dependencies (FastAPI, Uvicorn, Pydantic, SQLAlchemy, scikit-learn, Scapy, Streamlit, etc.) |
| `backend/pytest.ini` | Pytest configuration |
| `backend/app/main.py` | FastAPI application entrypoint, lifespan startup, security headers, rate limiter, API key auth, router mounting |
| `backend/app/config.py` | Pydantic `Settings` loader (`backend/.env`), path resolution, production validation |
| `backend/app/monitoring.py` | Request metrics, latency/error counters, quality SLOs, and token-bucket rate limiter |
| `backend/app/cli_detect.py` | CLI tool to run a single CSV flow row through `analyze_flow` without starting the HTTP server |
| `backend/app/api/routes.py` | Core endpoints (`/health`, `/api/metrics`, `/api/ingest/flow`, `/api/rag/status`, `/api/model/status`) |
| `backend/app/api/routes_alerts.py` | Alert history, triage workflow (`PATCH /api/alerts/{id}/triage`), JSON bundle export, cleanup |
| `backend/app/api/routes_capture.py` | Live Npcap capture start/stop, NIC listing, PCAP upload, CSV log downloads |
| `backend/app/api/routes_replay.py` | Demo replay stream (`/api/replay/start`, `/api/replay/stop`) |
| `backend/app/api/routes_stats.py` | Aggregated dashboard statistics and traffic breakdowns (`/api/stats`) |
| `backend/app/api/evaluation_routes.py` | Research Mode APIs (dataset validation, model metrics, experiment tracking, PDF/CSV/JSON reports) |
| `backend/app/api/ws.py` | WebSocket connection manager broadcasting live alerts to `/ws/alerts` |
| `backend/app/capture/npcap.py` | Windows Npcap / Scapy interface discovery and availability checks |
| `backend/app/capture/cic_exporter.py` | Packet-to-flow aggregation producing 78 CICFlowMeter-compatible features |
| `backend/app/capture/engine.py` | Background packet capture & flow flushing engine |
| `backend/app/capture/csv_logger.py` | Appends classified flows to `flows.csv`, `attacks.csv`, and per-session `attacks_<session>.csv` |
| `backend/app/db/session.py` | SQLAlchemy engine & session factory (SQLite or PostgreSQL) |
| `backend/app/db/models.py` | ORM models (`Alert`, triage history, experiment runs) and `init_db()` |
| `backend/app/ingestion/flow_normalizer.py` | Canonical 78-feature CIC schema (`cic-compatible-v1`), label normalization, NaN/Inf sanitization |
| `backend/app/ingestion/flow_listener.py` | Background directory watcher tailing external Java CICFlowMeter CSVs in `backend/data/live/` |
| `backend/app/detection/heuristics.py` | Fast heuristic attack-candidate filter and public alert formatter |
| `backend/app/detection/pipeline.py` | Main hybrid detection orchestrator (`ML` + `RAG` + `Heuristics` + `LLM` + DB/CSV/WS) |
| `backend/app/llm/base_adapter.py` | Abstract LLM adapter interface |
| `backend/app/llm/ollama_adapter.py` | Local Ollama HTTP adapter (`llama3.1:8b-instruct`) |
| `backend/app/llm/anthropic_adapter.py` | Anthropic Claude API adapter |
| `backend/app/llm/factory.py` | Auto-resolves Ollama / Anthropic / retrieval fallback based on config and reachability |
| `backend/app/llm/prompt_templates.py` | Builds structured prompts combining normalized flow text and retrieved RAG evidence |
| `backend/app/llm/verdict_schema.py` | Pydantic schema enforcing valid JSON verdicts (`verdict`, `attack_type`, `confidence`, `severity`, `reasoning`) |
| `backend/app/llm/json_parse.py` | Extracts JSON from LLM output and computes retrieval majority-vote fallback verdicts |
| `backend/app/ml/train.py` | Trains & compares Dummy, LogisticRegression, RandomForest, and ExtraTrees; exports `best_model.joblib` + `manifest.json` |
| `backend/app/ml/inference.py` | Loads signed/verified ML registry and predicts flow class & confidence |
| `backend/scripts/training/train_cic_model.py` | Convenience wrapper invoking `app.ml.train.main()` |
| `backend/app/rag/embedder.py` | Text embedding backend (TF-IDF vectorizer or SentenceTransformers SBERT) |
| `backend/app/rag/templater.py` | Converts 78 numeric CIC flow features into natural-language descriptions for RAG & LLM |
| `backend/app/rag/vector_store.py` | Lightweight persisted vector store (`chroma_store/`) for cosine-similarity evidence retrieval |
| `backend/app/rag/knowledge_base/attack_definitions.md` | Curated domain knowledge base describing DDoS, DoS, PortScan, Web Attack, Bot, and Infiltration signatures |
| `backend/app/rag/knowledge_base/build_index.py` | Samples CIC-IDS2017/CIC-DDoS2019 rows + KB sections and builds the persisted RAG vector index |
| `backend/app/evaluation/dataset_manager.py` | Discovers & validates CIC-IDS2017 / CIC-DDoS2019 CSV schemas |
| `backend/app/evaluation/benchmark.py` | Benchmarks LLM+RAG accuracy/precision/recall/F1 against the BiCNN+BiLSTM baseline |
| `backend/tests/*.py` | Unit and integration tests covering API routes, capture, ML training/inference, RAG store, replay, and pipeline |

### Frontend (`frontend/`), Cloud Lab (`cloud_lab/`), and Scripts (`scripts/`)
| File | Role |
|---|---|
| `frontend/Dockerfile` | Multi-stage Node 20 build + Nginx 1.27 Alpine serving SPA and proxying `/api` & `/ws` |
| `frontend/nginx.conf` | Nginx reverse proxy on HTTP `:5173` and HTTPS `:8443` |
| `frontend/package.json` | React 18, Vite 6, TypeScript, Tailwind CSS, Recharts, Three.js (`@react-three/fiber`), Lucide |
| `frontend/src/main.tsx` | React application mount point |
| `frontend/src/App.tsx` | Main Dashboard (`/`), routes for Workflow/Architecture (`/workflow`, `/architecture`), and Research Console (`/evaluation/*`) |
| `frontend/src/pages/WorkflowPage.tsx` | Interactive 3D/visual detection architecture studio (`WorkflowScene.tsx`) |
| `frontend/src/pages/EvaluationPage.tsx` | Research Mode UI (model metrics, Dataset Lab, agent/RAG checks, experiments, report exports) |
| `frontend/src/hooks/useWebSocket.ts` | Live WebSocket hook subscribing to `/ws/alerts` |
| `frontend/src/lib/api.ts` | Typed REST client for all backend endpoints |
| `frontend/src/components/dashboard/*` | Modular dashboard widgets (`CapturePanel`, `LiveAlertFeed`, `AlertCard`, `ReasoningPanel`, `TrafficChart`, `AttackTypeBreakdown`, `AttackCsvTable`, `NetworkRadar`, `ModelComparisonView`) |
| `cloud_lab/app.py` | Streamlit SaaS tenant simulator (`:8501`) that pushes CIC-2017 attack/benign flows to `POST /api/ingest/flow` |
| `scripts/live_monitor.py` | Tails external Java CICFlowMeter CSV output and streams rows to `POST /api/ingest/flow` |
| `scripts/build_vector_index.bat` / `.sh` | One-click scripts to run `python -m app.rag.knowledge_base.build_index` |

---

## How to Import & Set Up the Project

### Prerequisites
- **Git** (2.40+)
- **Python 3.10 or 3.11+** (recommended for local backend/ML/Streamlit runs)
- **Node.js 20+** and **npm** (for local frontend dev/build)
- **Docker Desktop** with **Docker Compose v2** (optional, for containerized deployment)
- **Npcap** (Windows only, required **only** if capturing live NIC packets: install from [npcap.com](https://npcap.com/) with *"Install Npcap in WinPcap API-compatible Mode"* checked)
- **Ollama** (optional, for local LLM reasoning: install from [ollama.com](https://ollama.com/) and run `ollama pull llama3.1:8b-instruct`)

### Step-by-Step Import (Clone & Configure)

1. **Clone the repository**
   ```bash
   git clone https://github.com/Gokublackk/ai-powered-llm-rag-ddos-detection-system..git ai-powered-llm-rag-ddos-detection-system
   cd ai-powered-llm-rag-ddos-detection-system
   ```

   *(If using SSH:)*
   ```bash
   git clone git@github.com:Gokublackk/ai-powered-llm-rag-ddos-detection-system..git ai-powered-llm-rag-ddos-detection-system
   cd ai-powered-llm-rag-ddos-detection-system
   ```

2. **Create environment files**

   **Windows (PowerShell):**
   ```powershell
   copy .env.example .env
   copy backend\.env.example backend\.env
   ```

   **macOS / Linux:**
   ```bash
   cp .env.example .env
   cp backend/.env.example backend/.env
   ```

3. **Review `backend/.env`**
   - For local native development with SQLite (default in `config.py`), keep:
     ```env
     DATABASE_URL=sqlite:///./data/alerts.db
     LLM_PROVIDER=auto
     OLLAMA_BASE_URL=http://127.0.0.1:11434
     OLLAMA_MODEL=llama3.1:8b-instruct
     ```
   - *(Note: `backend/.env.example` includes a PostgreSQL `DATABASE_URL` near the bottom for Docker Compose. If running **natively without Docker/PostgreSQL**, comment out the `postgresql+psycopg://...` line so the SQLite line is used.)*
   - To use **Anthropic Claude** instead of/alongside Ollama, set `ANTHROPIC_API_KEY=sk-ant-...` and `LLM_PROVIDER=anthropic` (or `auto`).
   - If neither Ollama nor Anthropic is available, the detector automatically falls back to **ML + RAG retrieval majority vote**.

---

## How to Run Each Component & File Step-by-Step

> **Windows path note:** If your parent folder path contains `&` (e.g., `finial-llm&rag`), `frontend/package.json` invokes Vite via `node ./node_modules/vite/bin/vite.js` so `npm run dev` and `npm run build` still work cleanly.

### Step 1: Backend Environment & Vector Index (`build_index.py`)

Set up the Python virtual environment and install dependencies first:

**Windows (PowerShell):**
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Now build the RAG vector index (`backend/app/rag/knowledge_base/build_index.py`) from `attack_definitions.md` and any available CIC-IDS2017 / CIC-DDoS2019 CSVs:

```bash
# Run from inside backend/ with venv activated
python -m app.rag.knowledge_base.build_index --force
```

Or use the helper scripts from the repo root:
- **Windows:** `scripts\build_vector_index.bat --force`
- **Linux/macOS:** `bash scripts/build_vector_index.sh`

This generates `backend/data/chroma_store/` (`documents.json`, `embeddings.npy`, `ids.json`, `metadatas.json`, `tfidf_vectorizer.pkl`, and `manifest.json`).

---

### Step 2: Train or Inspect Supervised ML Model (`train.py` / `train_cic_model.py`)

A pre-trained CIC-IDS2017 model registry is already included at `backend/data/models/cic-flow/` (`best_model.joblib` + `manifest.json`).

To train/re-train on **CIC-IDS2017**:
```bash
cd backend
python -m app.ml.train --data-dir ./data/cic2017 --artifact-dir ./data/models/cic-flow --max-rows-per-class 30000
```

To train on **CIC-DDoS2019** into a separate artifact directory:
```bash
cd backend
python -m app.ml.train --data-dir ./data/datasets/CIC-DDoS2019/raw/CSV --artifact-dir ./data/models/cic-ddos2019
```
*(You can also run `python scripts/training/train_cic_model.py` from `backend/` with `PYTHONPATH=.`.)*
Then update `MODEL_ARTIFACT_DIR=./data/models/cic-ddos2019` in `backend/.env` and restart the backend.

---

### Step 3: Run the FastAPI Backend (`app/main.py`)

From `backend/` with your virtual environment activated:

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

*(For live Npcap packet capture on Windows, run your PowerShell terminal as **Administrator** the first time.)*

Verify the backend is running:
- **API Root:** `http://127.0.0.1:8000/`
- **Health Check:** `http://127.0.0.1:8000/health`
- **Interactive Swagger Docs:** `http://127.0.0.1:8000/docs`

---

### Step 4: Run the React Dashboard (`frontend/`)

Open a **second terminal**:

```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser. Available UI pages:
- `/` — **Live SOC Dashboard** (Start/Stop live Npcap capture, Upload `.pcap`/`.pcapng`, Replay CIC-2017/2019, Live WebSocket alert feed, LLM/RAG reasoning inspector, Traffic charts, Download `attacks.csv` / `flows.csv` / JSON incident bundle)
- `/workflow` or `/architecture` — **Interactive 3D Detection Pipeline Visualizer**
- `/evaluation` — **Research Mode Console** (`/evaluation/model`, `/evaluation/dataset-lab`, `/evaluation/agent`, `/evaluation/flows`, `/evaluation/experiments`, `/evaluation/reports`)

To create a production frontend bundle:
```bash
cd frontend
npm run build
npm run preview
```

---

### Step 5: Run the Cloud Lab Traffic Simulator (`cloud_lab/app.py`)

With the **backend** (`:8000`) and **frontend** (`:5173`) running, open a **third terminal** to launch the simulated SaaS tenant that pushes real CIC-IDS2017 flows into `POST /api/ingest/flow`:

```bash
cd backend
# Activate venv first (.\venv\Scripts\Activate.ps1 on Windows, or source venv/bin/activate)
cd ../cloud_lab
streamlit run app.py --server.port 8501
```

Open **`http://localhost:8501`**, select an attack scenario (*DDoS flood*, *Port scan*, *Web application attack*, *Infiltration*, or *Normal customer traffic*), and click **Push traffic** while watching the React dashboard on `:5173`.

---

### Step 6: Run External CICFlowMeter Bridge (`scripts/live_monitor.py`)

Only needed if you run the **external Java CICFlowMeter** (`cfm.bat`) separately instead of the built-in Python capture engine:

```bash
# Watch a folder where Java CICFlowMeter writes CSVs:
python scripts/live_monitor.py --watch backend/data/live --api http://127.0.0.1:8000/api/ingest/flow

# Or tail a single CSV file:
python scripts/live_monitor.py --csv path/to/output.csv
```

*(Note: When `CICFLOWMETER_BIN` is configured, the FastAPI backend also watches `backend/data/live/` automatically via `app/ingestion/flow_listener.py`.)*

---

### Step 7: Run Single-Flow CLI Detection (`app/cli_detect.py`)

Test a single CSV row directly through the hybrid pipeline without starting the server:

```bash
cd backend
python -m app.cli_detect --csv data/cic2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --row 200
```

This prints the full structured JSON verdict, confidence, severity, reasoning, ML prediction, and retrieved RAG evidence.

---

### Step 8: Run Evaluation Benchmark (`app/evaluation/benchmark.py`)

Evaluate the LLM+RAG pipeline across balanced samples per class and generate `backend/data/benchmarks/llm_rag.json` and `comparison.json`:

```bash
cd backend
python -m app.evaluation.benchmark --per-class 8
```

---

### Step 9: Run Automated Tests (`pytest`)

Run the full backend test suite from `backend/`:

```bash
cd backend
pytest -q
```

Individual test files can also be executed directly, for example:
- `pytest tests/test_pipeline.py` — Hybrid ML + RAG + LLM fallback pipeline
- `pytest tests/test_ml_dataset.py tests/test_ml_inference.py` — Dataset normalization, training & inference
- `pytest tests/test_rag_store.py` — Vector store indexing & similarity retrieval
- `pytest tests/test_capture_engine.py tests/test_capture_csv.py tests/test_capture_api.py` — Packet capture, CSV audit logging & upload routes
- `pytest tests/test_main.py tests/test_replay.py tests/test_normalizer.py tests/test_cloud_lab.py` — API health, security middleware, replay & normalizer

---

## How to Use Docker & Docker Compose

Docker Compose runs the **Frontend (Nginx)**, **Backend (FastAPI)**, and **PostgreSQL 16** in one command.

> **Important Note on Live Capture in Docker:** Linux containers cannot access Windows Npcap NIC drivers directly. Use Docker for the **Dashboard, PostgreSQL persistence, PCAP file uploads, CIC Replay, and Cloud Lab ingestion**. For **live NIC sniffing**, run the backend natively on Windows with Npcap installed.

### 1. Prepare Environment & Certificates

```powershell
# From the repository root:
copy .env.example .env
copy backend\.env.example backend\.env
```

Edit `.env` and `backend/.env` so both use matching PostgreSQL credentials:

```env
# .env
POSTGRES_DB=sentinel
POSTGRES_USER=sentinel
POSTGRES_PASSWORD=change-this-strong-password
DATABASE_URL=postgresql+psycopg://sentinel:change-this-strong-password@postgres:5432/sentinel
```

*(Optional TLS for `https://localhost:8443`)*: Nginx mounts `./certs` to `/etc/nginx/certs:ro` and expects `certs/server.crt` and `certs/server.key`. If you don't have local certs yet, generate a self-signed pair before starting:

```bash
mkdir -p certs
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=localhost"
```

### 2. Build & Start All Containers

```bash
docker compose up --build
```

Run in detached background mode:
```bash
docker compose up --build -d
```

### 3. Access the Running Docker Services

| Service | URL / Address | Notes |
|---|---|---|
| **Frontend Dashboard (HTTP)** | `http://localhost:5173` | Nginx proxies `/api/*`, `/health`, and `/ws/*` to `backend:8000` |
| **Frontend Dashboard (HTTPS)** | `https://localhost:8443` | Requires `certs/server.crt` and `certs/server.key` |
| **Backend API** | `http://localhost:8000` | Interactive docs at `/docs`, health at `/health` |
| **PostgreSQL 16** | Internal `postgres:5432` | Persisted in Docker volume `postgres-data` |
| **Host Ollama (LLM)** | `http://host.docker.internal:11434` | Automatically wired in `docker-compose.yml` so the container calls Ollama running on your host |

### 4. Useful Docker Operations & Maintenance Commands

```bash
# Check container status and healthchecks
docker compose ps

# View live logs
docker compose logs -f backend
docker compose logs -f frontend

# Rebuild the RAG index inside the running backend container
docker compose exec backend python -m app.rag.knowledge_base.build_index --force

# Run backend tests inside the container
docker compose exec backend pytest -q

# Back up PostgreSQL database
docker compose exec postgres pg_dump -U sentinel -d sentinel -Fc > sentinel-backup.dump

# Restore PostgreSQL database
docker compose exec -T postgres pg_restore -U sentinel -d sentinel --clean --if-exists < sentinel-backup.dump

# Stop containers (keeps postgres-data volume)
docker compose down

# Stop containers and remove volumes (resets database)
docker compose down -v
```

---

## Datasets Setup (CIC-IDS2017 & CIC-DDoS2019)

Large raw CSV files are excluded from Git (`.gitignore`) due to repository size limits:

1. **CIC-IDS2017**: Place the `.pcap_ISCX.csv` files inside `backend/data/cic2017/`.
2. **CIC-DDoS2019**: Download from the [UNB CIC-DDoS2019 dataset page](https://www.unb.ca/cic/datasets/ddos-2019.html) and extract CSVs into `backend/data/datasets/CIC-DDoS2019/raw/CSV/` (or `backend/data/cic_ddos2019/`, nested folders are supported).
3. Rebuild the RAG index and/or train a model as shown in Steps 1 and 2.

---

## API & WebSocket Reference

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Process, RAG index, ML model, LLM, and Npcap capture status |
| `GET` | `/api/metrics` & `/api/metrics/quality` | Request counts, latency, and quality/SLO telemetry |
| `GET` | `/api/alerts` | Paginated alert history |
| `PATCH` | `/api/alerts/{id}/triage` | Update alert triage state and audit trail |
| `GET` | `/api/alerts/export/json` | Download full JSON incident bundle |
| `GET` | `/api/stats` | Attack counts, severity distribution, and traffic series |
| `POST` | `/api/ingest/flow` | Ingest a single 78-feature CIC flow JSON object |
| `POST` | `/api/replay/start` / `stop` | Stream sample flows from CIC datasets |
| `GET` | `/api/capture/status` | Npcap availability, NIC list, and active session counters |
| `POST` | `/api/capture/start?iface=...` | Start live Npcap capture on selected interface |
| `POST` | `/api/capture/stop` | Stop live capture and flush remaining flows |
| `POST` | `/api/capture/pcap` | Upload `.pcap` or `.pcapng` for offline classification |
| `GET` | `/api/capture/logs/attacks.csv` | Download detected attacks CSV |
| `GET` | `/api/capture/logs/flows.csv` | Download all classified flows CSV |
| `WS` | `/ws/alerts` | Real-time WebSocket stream of classified flow verdicts |

---

## Production Security & Operations

For production hardening, set the following in `backend/.env`:
- `ENVIRONMENT=production`
- `REQUIRE_API_KEY=true` and `API_KEY=<strong-secret>` (clients pass `x-api-key` or `Authorization: Bearer <key>`)
- `PUBLIC_BASE_URL=https://your-domain`
- `REQUIRE_SIGNED_ARTIFACTS=true` and `ARTIFACT_HMAC_KEY=<hmac-secret>`

See [`OPERATIONS.md`](./OPERATIONS.md) for the full production runbook, backup/restore procedures, and incident rollback checklist.
