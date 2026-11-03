# LLM & RAG Cloud Intrusion / DDoS Detector



Final-year system: **Npcap** captures packets, a **CICFlowMeter-compatible exporter**

builds 78-feature flows, **RAG + LLM** labels them, and every **ATTACK** is appended

automatically to CSV.



```

Npcap (live NIC or pcap upload)

        ↓

CICFlowMeter-style 78-feature CSV  (also tails Java CICFlowMeter output if you use it)

        ↓

FastAPI pipeline  (template → retrieve CIC-2017 neighbors → LLM/JSON)

        ↓

React dashboard  +  backend/data/logs/attacks.csv  +  flows.csv

```



## Automatic CSV logging



Every classified flow is appended to:



| File | Contents |

|---|---|

| `backend/data/logs/flows.csv` | All CICFlowMeter-style flows |

| `backend/data/logs/attacks.csv` | Only `verdict=ATTACK` rows (timestamp, IPs, ports, type, confidence, session) |

| `backend/data/logs/attacks_<session>.csv` | Per-capture-session attack file |



Download the same files from the dashboard (**Download attacks.csv** / **flows.csv**).



## What you must install for *live* capture



1. **Npcap** — https://npcap.com/ (enable WinPcap API compatibility). Run the API as Administrator the first time.

2. **Optional Java CICFlowMeter** — if you already have `cfm.bat` / CICFlowMeter, set `CICFLOWMETER_BIN` in `.env` and point it at your output folder `backend/data/live/`. The API **tails that folder automatically**.

3. If Java CICFlowMeter is not installed, the bundled Python exporter produces the **same 78 CIC-IDS2017 columns** the RAG model expects.



## Setup (Windows)



Python 3.10+ and Node 20+ required. The folder name contains `&`; Vite is invoked via

`node ./node_modules/vite/bin/vite.js` so npm scripts still work.



```powershell

cd backend

python -m venv venv

.\venv\Scripts\Activate.ps1

pip install -r requirements.txt

copy .env.example .env

python -m app.rag.knowledge_base.build_index --force

python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

```



```powershell

cd frontend

npm install

npm run dev

```



Open http://localhost:5173

The backend is available at http://127.0.0.1:8000. Its root page returns
API links; use http://127.0.0.1:8000/docs for interactive API documentation
and http://127.0.0.1:8000/health for the health check.

### Temporary cloud lab (presentation / detection test)



This is **not** a second product. It is a dummy PaaS/SaaS-looking tenant that **pushes CIC-2017 flows** into the same FastAPI backend so you can prove the dashboard detects them.



Run order: **1) backend  2) frontend  3) cloud lab**



```powershell

cd backend

.\venv\Scripts\Activate.ps1

pip install -r requirements.txt

cd ..\cloud_lab

streamlit run app.py --server.port 8501

```



Open http://localhost:8501 — pick a scenario (DDoS, PortScan, web attack, or benign) and **Push traffic**. Watch the React dashboard live feed and `attacks.csv`.



### Dashboard actions



- **Start live capture** — pick the NIC, Npcap sniffs, CIC flows are exported, attacks hit CSV + live feed.

- **Upload PCAP** — offline CICFlowMeter-style conversion + classification.

- **Replay CIC-2017** — viva demo without generating real DDoS (still writes attack CSV).

- **Download attacks.csv** — evidence file for the report.



Optional LLM: install [Ollama](https://ollama.com) and `ollama pull llama3.1:8b-instruct`.

If Ollama is down, the engine uses **retrieval majority vote** over CIC-2017 neighbors.



External Java CICFlowMeter (optional adapter):



```powershell

python ..\scripts\live_monitor.py --watch .\data\live

```



Not required if you use **Start live capture** or the built-in live-folder watcher.



## Tests



```powershell

cd backend

.\venv\Scripts\Activate.ps1

pytest -q

```



Single-flow CLI:



```powershell

python -m app.cli_detect --csv data/cic2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --row 200

```



## API



| Method | Path | Purpose |

|---|---|---|

| GET | `/health` | Process + index + LLM + Npcap/capture |

| GET | `/api/alerts` | Paginated history |

| GET | `/api/stats` | Counts |

| POST | `/api/replay/start` | Demo stream |

| POST | `/api/ingest/flow?source=` | CICFlowMeter / cloud-lab / live_monitor row |

| GET | `/api/capture/status` | Npcap, NICs, session counters |

| POST | `/api/capture/start?iface=` | Live Npcap capture |

| POST | `/api/capture/stop` | Stop capture and flush flows |

| POST | `/api/capture/pcap` | Upload `.pcap` / `.pcapng` |

| GET | `/api/capture/logs/attacks.csv` | Attack CSV download |

| GET | `/api/capture/logs/flows.csv` | Flow CSV download |

| WS | `/ws/alerts` | Live verdicts |



## Architecture choices (for the report)



- **Npcap** is the Windows packet source; **CICFlowMeter-compatible features** keep the model aligned with CIC-IDS2017.

- **Feature-to-text templating** before embedding, so RAG works on CIC numeric flows.

- **Stratified CIC-2017 index** plus a written attack knowledge base (not all 2.8M rows).

- **Structured JSON verdicts** (Pydantic), retry once on invalid LLM JSON.

- **Heuristic prefilter** skips the LLM on obviously benign + BENIGN neighbors (latency).

- **Automatic CSV audit trail** for every detected attack (viva evidence).

- **Two LLM backends** behind one adapter; retrieval fallback for offline demos.
