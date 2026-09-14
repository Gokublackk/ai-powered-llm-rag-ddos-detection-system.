@echo off
cd /d "%~dp0\..\backend"
python -m app.rag.knowledge_base.build_index %*
