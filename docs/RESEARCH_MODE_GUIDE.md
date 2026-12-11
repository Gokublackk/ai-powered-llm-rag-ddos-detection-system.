# Research Mode Guide

Research routes are separate from production operations:

- `/evaluation`: research overview.
- `/evaluation/model`: model metrics.
- `/evaluation/dataset-lab`: CIC-DDoS2019 inventory and validation.
- `/evaluation/agent`: agent and RAG availability.
- `/evaluation/flows`: ground-truth live-flow metrics.
- `/evaluation/experiments`: persisted experiment history.
- `/evaluation/reports`: PDF/CSV/JSON report downloads.

The Dataset Laboratory calls real backend validation/preprocessing endpoints.

No benchmark, live accuracy, agent score, or RAG relevance score is fabricated. Missing labels or reference cases produce unavailable states.
