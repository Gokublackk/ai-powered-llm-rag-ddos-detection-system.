from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parent.parent


def _ensure_directory(path_value: str | Path, *, create: bool = True) -> str:
    path = Path(path_value).expanduser()
    if not path.is_absolute():
        path = (BACKEND_ROOT / path).resolve()
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return str(path)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "LLM RAG DDoS Detector"
    app_version: str = "1.0.0"
    environment: str = "development"

    host: str = "0.0.0.0"
    port: int = 8000

    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    database_url: str = f"sqlite:///{(BACKEND_ROOT / 'data' / 'alerts.db').as_posix()}"

    chroma_persist_dir: str = str(BACKEND_ROOT / "data" / "chroma_store")
    cic2017_data_dir: str = str(BACKEND_ROOT / "data" / "cic2017")
    cic2019_data_dir: str = str(BACKEND_ROOT / "data" / "datasets" / "CIC-DDoS2019" / "raw" / "CSV")
    cic_ddos2019_data_dir: str = ""
    model_artifact_dir: str = str(BACKEND_ROOT / "data" / "models" / "cic-flow")
    live_capture_dir: str = str(BACKEND_ROOT / "data" / "live")
    logs_dir: str = str(BACKEND_ROOT / "data" / "logs")
    pcap_dir: str = str(BACKEND_ROOT / "data" / "pcaps")
    benchmarks_dir: str = str(BACKEND_ROOT / "data" / "benchmarks")
    reports_dir: str = str(BACKEND_ROOT / "data" / "reports")
    cicflowmeter_bin: str = ""
    capture_idle_timeout_sec: float = 8.0
    capture_active_timeout_sec: float = 120.0
    embedding_model: str = "BAAI/bge-small-en-v1.5"

    llm_provider: str = "auto"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1:8b-instruct"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-20250514"

    retrieval_k: int = 5
    enable_heuristic_prefilter: bool = True
    samples_per_class: int = 80
    replay_interval_sec: float = 1.2
    require_api_key: bool = False
    api_key: str = ""
    artifact_hmac_key: str = ""
    require_signed_artifacts: bool = False
    trusted_proxy_hops: int = 1
    public_base_url: str = ""
    enable_security_headers: bool = True
    rate_limit_requests_per_minute: int = 300
    rate_limit_burst: int = 180
    slo_error_rate_warning: float = 0.05
    slo_error_rate_critical: float = 0.2
    alert_retention_days: int = 30
    max_alerts: int = 5000

    def model_post_init(self, __context):
        if self.cic_ddos2019_data_dir.strip():
            self.cic2019_data_dir = self.cic_ddos2019_data_dir
        environment = str(self.environment).strip().lower()
        if environment not in {"development", "staging", "production", "test"}:
            raise ValueError("ENVIRONMENT must be development, staging, production, or test.")
        if environment == "production":
            self.require_api_key = True
            if not self.api_key:
                raise ValueError("API_KEY is required when ENVIRONMENT=production.")
            if not self.public_base_url:
                raise ValueError("PUBLIC_BASE_URL is required when ENVIRONMENT=production.")
        self.trusted_proxy_hops = max(0, min(int(self.trusted_proxy_hops), 10))
        self.chroma_persist_dir = _ensure_directory(self.chroma_persist_dir)
        self.cic2017_data_dir = _ensure_directory(self.cic2017_data_dir)
        self.cic2019_data_dir = _ensure_directory(self.cic2019_data_dir)
        self.model_artifact_dir = _ensure_directory(self.model_artifact_dir)
        self.live_capture_dir = _ensure_directory(self.live_capture_dir)
        self.logs_dir = _ensure_directory(self.logs_dir)
        self.pcap_dir = _ensure_directory(self.pcap_dir)
        self.benchmarks_dir = _ensure_directory(self.benchmarks_dir)
        self.reports_dir = _ensure_directory(self.reports_dir)

        self.capture_idle_timeout_sec = max(1.0, min(float(self.capture_idle_timeout_sec), 30.0))
        self.capture_active_timeout_sec = max(5.0, min(float(self.capture_active_timeout_sec), 600.0))
        self.replay_interval_sec = max(0.25, min(float(self.replay_interval_sec), 10.0))
        self.retrieval_k = max(1, min(int(self.retrieval_k), 25))
        self.samples_per_class = max(1, int(self.samples_per_class))
        self.rate_limit_requests_per_minute = max(1, min(int(self.rate_limit_requests_per_minute), 1000))
        self.rate_limit_burst = max(1, min(int(self.rate_limit_burst), 1000))
        self.slo_error_rate_warning = max(0.0, min(float(self.slo_error_rate_warning), 1.0))
        self.slo_error_rate_critical = max(self.slo_error_rate_warning, min(float(self.slo_error_rate_critical), 1.0))
        self.alert_retention_days = max(1, min(int(self.alert_retention_days), 3650))
        self.max_alerts = max(100, min(int(self.max_alerts), 100000))

        origin_values = []
        for origin in self.cors_origins or []:
            value = str(origin).strip()
            if value:
                origin_values.append(value)
        self.cors_origins = origin_values


@lru_cache
def get_settings() -> Settings:
    return Settings()
