import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.api.routes_capture import router as capture_router
from app.api.ws import hub
from app.capture.engine import get_engine
from app.config import get_settings
from app.db.models import init_db
from app.detection.pipeline import get_store
from app.ingestion.flow_listener import watch_cicflowmeter_dir
from app.llm.factory import ollama_available, resolve_adapter

settings = get_settings()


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
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")
app.include_router(capture_router, prefix="/api")


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "message": f"{settings.app_name} API is running",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
async def health() -> dict:
    store = get_store()
    ollama_up = await ollama_available()
    adapter = await resolve_adapter(ollama_is_available=ollama_up)
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "llm_provider": settings.llm_provider,
        "llm_adapter": adapter.name if adapter else "retrieval",
        "ollama_up": ollama_up,
        "index_size": store.count(),
        "capture": get_engine().status(),
    }


@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket) -> None:
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)
