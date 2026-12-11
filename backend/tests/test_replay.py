import asyncio
from unittest.mock import Mock

import pandas as pd

import app.api.routes_replay as replay_routes


def test_replay_status_reports_dataset_failures(monkeypatch, tmp_path):
    monkeypatch.setattr(replay_routes, "_replay_running", False)
    monkeypatch.setattr(replay_routes, "_replay_error", None)
    (tmp_path / "flows.csv").write_text("Label\nBENIGN\n", encoding="utf-8")
    monkeypatch.setattr(
        replay_routes,
        "get_settings",
        Mock(return_value=Mock(cic2017_data_dir=str(tmp_path))),
    )
    monkeypatch.setattr(
        pd,
        "read_csv",
        Mock(side_effect=RuntimeError("dataset read failed")),
    )

    asyncio.run(replay_routes._replay_loop(1, 0.25))

    assert replay_routes.replay_status() == {
        "running": False,
        "error": "dataset read failed",
    }


def test_replay_running_state_is_immediate_and_stop_waits(monkeypatch):
    async def hold_replay(_n, _interval):
        await asyncio.Event().wait()

    monkeypatch.setattr(replay_routes, "_replay_loop", hold_replay)
    monkeypatch.setattr(replay_routes, "_replay_task", None)
    monkeypatch.setattr(replay_routes, "_replay_running", False)
    monkeypatch.setattr(replay_routes, "_replay_error", None)

    async def exercise_replay():
        started = await replay_routes.replay_start(n=1, interval=0.25)
        assert started["status"] == "started"
        assert replay_routes.replay_status()["running"] is True
        stopped = await replay_routes.replay_stop()
        assert stopped["status"] == "stopped"
        assert replay_routes.replay_status()["running"] is False

    asyncio.run(exercise_replay())
