# CIC-DDoS2019 Migration

## Data location

Set:

```text
CIC_DDOS2019_DATA_DIR=backend/data/datasets/CIC-DDoS2019/raw/CSV
```

The default configuration resolves this path relative to `backend/`.

The system discovers recursively:

1. `CIC_DDOS2019_DATA_DIR`
2. the legacy `backend/data/cic_ddos2019` directory

No dataset is downloaded by the application.

## Feature compatibility

`flow_normalizer.py` defines the canonical 78-feature CIC schema and exposes `CIC_FEATURE_MAPPING_VERSION = "cic-compatible-v1"`.

Training and inference must use `CIC_FEATURE_COLUMNS` in the same order. Missing numeric features become zero only after the dataset schema is reported. Missing/infinite values are sanitized. Duplicate columns are skipped. Target columns and IP metadata are excluded from the model feature vector.

## Workflows migrated

- Dataset inventory and validation API.
- CIC-DDoS2019 benchmark selection.
- DDoS replay discovery.
- RAG index construction using the configured 2019 directory.
- Default training dataset discovery.
- Research Dataset Laboratory.

## Preservation

Existing CIC-IDS2017 files, model artifacts, RAG artifacts, and experiment records are preserved. A CIC-DDoS2019 model must be trained and validated separately before activation. The current model registry continues to represent the active registered artifact.
