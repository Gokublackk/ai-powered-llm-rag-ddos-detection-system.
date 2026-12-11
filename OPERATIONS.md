# Operations Runbook

## Daily startup

1. Copy `backend/.env.example` to `backend/.env` and set secrets.
2. Copy `.env.example` to `.env` and set PostgreSQL credentials.
3. Run `docker compose up --build -d`.
4. Verify:
   - `GET http://127.0.0.1:5173/health`
   - `GET http://127.0.0.1:5173/api/model/status`
   - `GET http://127.0.0.1:5173/api/metrics/quality`
   - `docker compose ps`

## Production authentication

Set `ENVIRONMENT=production`, `REQUIRE_API_KEY=true`, `API_KEY`, `PUBLIC_BASE_URL`, `REQUIRE_SIGNED_ARTIFACTS=true`, and `ARTIFACT_HMAC_KEY`.

Protected HTTP calls can send `x-api-key` or `Authorization: Bearer <key>`. WebSocket clients must send `api_key` or `x-api-key` during the handshake.

Never commit `.env`, TLS private keys, API keys, database credentials, or artifact signing keys.

## PostgreSQL

PostgreSQL is internal to the Compose network. It is persisted by the `postgres-data` volume.

Back up:

```powershell
docker compose exec postgres pg_dump -U sentinel -d sentinel -Fc > sentinel-backup.dump
```

Restore:

```powershell
docker compose exec -T postgres pg_restore -U sentinel -d sentinel --clean --if-exists < sentinel-backup.dump
```

Test restores on a separate database before production use.

## TLS

Local Compose serves TLS on `https://localhost:8443`. Replace `certs/server.crt` and `certs/server.key` with CA-issued certificates before internet exposure. Monitor certificate expiry and rotate before the expiry date.

## Capture operations

- Run live Npcap capture on the dedicated Windows host.
- Use a narrow interface selection and least-privilege operator account.
- Prefer private worker-to-backend transport.
- Keep PCAP uploads below the configured 200 MB limit and quarantine uploads before long-term storage.
- Uploading or starting capture remains an operator action and must be authorized.

## Model and RAG lifecycle

Before replacement:

1. Train the candidate model in an isolated environment.
2. Validate on a separate, representative capture.
3. Verify accuracy, precision, recall, F1, false-positive rate, and false-negative rate.
4. Generate signed artifact metadata.
5. Record model fingerprint and dataset fingerprint.
6. Deploy and compare live SLO and quality metrics.
7. Roll back to the previous artifact pair if false-positive or false-negative rates regress.

Rebuild RAG after changing embedding backend or scikit-learn version.

## Monitoring and alerts

Monitor:

- `/health`
- `/api/metrics`
- `/api/metrics/quality`
- PostgreSQL health
- model registry availability
- RAG index availability
- backend error rate
- WebSocket connection rate
- packet and flow arrival latency
- false-positive and false-negative trends
- certificate expiry
- disk usage for PostgreSQL, logs, PCAP files, and model artifacts

## Retention

Use a bounded cleanup:

```powershell
curl.exe -X POST "http://127.0.0.1:5173/api/alerts/cleanup?retention_days=30&max_rows=5000"
```

Schedule this only after confirming database backups and retention policy.

## Incident rollback

1. Stop replay or capture.
2. Preserve alert and flow logs.
3. Stop public ingress.
4. Restore database from the latest verified backup if required.
5. Restore the previous model/RAG artifact pair.
6. Rebuild the frontend/backend containers.
7. Verify `/health`, model status, RAG status, and quality metrics.
