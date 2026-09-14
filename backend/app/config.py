from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parent.parent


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
    live_capture_dir: str = str(BACKEND_ROOT / "data" / "live")
    logs_dir: str = str(BACKEND_ROOT / "data" / "logs")
    pcap_dir: str = str(BACKEND_ROOT / "data" / "pcaps")
    benchmarks_dir: str = str(BACKEND_ROOT / "data" / "benchmarks")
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


@lru_cache
def get_settings() -> Settings:
    return Settings()
