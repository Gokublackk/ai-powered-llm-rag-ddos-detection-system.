# Deployment Guide

## Native development

```powershell
cd backend
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

```powershell
cd frontend
npm install
npm run dev
```

## Docker

```powershell
copy backend\.env.example backend\.env
docker compose up --build
```

Configure `CIC_DDOS2019_DATA_DIR` before starting the backend. Mount or copy extracted CIC-DDoS2019 CSV files into the configured directory.

## Validation

```powershell
cd backend
python -m pytest -q
```

```powershell
cd frontend
npm run build
```
