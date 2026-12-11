import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from app.api.routes import router
from app.monitoring import metrics, rate_limiter
from app.api.routes_alerts import router as alerts_router
from app.api.routes_capture import router as capture_router
from app.api.routes_replay import router as replay_router
from app.api.routes_stats import router as stats_router
from app.api.evaluation_routes import router as evaluation_router
from app.api.ws import hub
from app.capture.engine import get_engine
from app.config import get_settings
from app.db.models import init_db
from app.detection.pipeline import get_store
from app.ingestion.flow_listener import watch_cicflowmeter_dir
from app.llm.factory import ollama_available, resolve_adapter
from app.ml.train import load_registry

settings = get_settings()


def _api_key_ok(request: Request) -> bool:
    if not settings.require_api_key and settings.environment != "production":
        return True
    if not settings.api_key:
        return False
    auth_header = request.headers.get("authorization", "")
    api_key_header = request.headers.get("x-api-key", "")
    candidates = [
        auth_header.replace("Bearer ", "", 1).strip() if auth_header.lower().startswith("bearer ") else "",
        api_key_header.strip(),
    ]
    return any(candidate == settings.api_key for candidate in candidates if candidate)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    get_store()
    loop = asyncio.get_running_loop()
    get_engine().bind_loop(loop)
    watcher = asyncio.create_task(watch_cicflowmeter_dir())
    yield
    watcher.cancel()
    engine = get_engine()
    if engine.running:
        engine.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="LLM-reasoning + RAG-retrieval Cloud Intrusion/DDoS Detection API",
    lifespan=lifespan,
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url="/redoc" if settings.environment != "production" else None,
    openapi_url="/openapi.json" if settings.environment != "production" else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_layer(request: Request, call_next):
    public_paths = {"/", "/health", "/docs", "/openapi.json", "/redoc"}
    if request.url.path not in public_paths:
        rate_limiter.requests_per_minute = settings.rate_limit_requests_per_minute
        rate_limiter.burst = settings.rate_limit_burst
        if not rate_limiter.allow(request):
            metrics.record_request(request.url.path, 429)
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded."})
        if settings.require_api_key and not _api_key_ok(request):
            metrics.record_request(request.url.path, 401)
            return JSONResponse(status_code=401, content={"detail": "API key required."})

    response = await call_next(request)
    if settings.enable_security_headers:
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["cache-control"] = "no-store"
    metrics.record_request(request.url.path, response.status_code)
    return response


app.include_router(router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
app.include_router(stats_router, prefix="/api")
app.include_router(replay_router, prefix="/api")
app.include_router(capture_router, prefix="/api")
app.include_router(evaluation_router, prefix="/api")


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "message": f"{settings.app_name} API is running",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
async def health() -> dict:
    try:
        store = get_store()
        index_size = int(store.count())
    except Exception:
        index_size = 0
    try:
        ollama_up = await ollama_available()
    except Exception:
        ollama_up = False
    try:
        adapter = await resolve_adapter(ollama_is_available=ollama_up)
        llm_adapter = adapter.name if adapter else "retrieval"
    except Exception:
        llm_adapter = "retrieval"
    try:
        model = load_registry()
    except Exception:
        model = {"available": False, "reason": "Model registry could not be loaded."}
    try:
        capture = get_engine().status()
    except Exception:
        capture = {"running": False, "engine": "unavailable"}
    metric_summary = metrics.summary()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "llm_provider": settings.llm_provider,
        "llm_adapter": llm_adapter,
        "ollama_up": ollama_up,
        "index_size": index_size,
        "model_available": model.get("available", False),
        "model_winner": model.get("manifest", {}).get("winner") if isinstance(model, dict) and model.get("manifest") else None,
        "model_datasets": model.get("manifest", {}).get("datasets", []) if isinstance(model, dict) and model.get("manifest") else [],
        "capture": capture,
        "slo": metric_summary,
    }


@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket) -> None:
    if settings.require_api_key or settings.environment == "production":
        candidate = ws.headers.get("x-api-key") or ws.query_params.get("api_key")
        if not settings.api_key or candidate != settings.api_key:
            await ws.close(code=1008, reason="Authentication required")
            return
    origin = ws.headers.get("origin")
    if origin:
        allowed_origins = {origin.strip().rstrip("/") for origin in settings.cors_origins}
        if origin.rstrip("/") not in allowed_origins:
            await ws.close(code=1008, reason="Origin not allowed")
            return
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)
