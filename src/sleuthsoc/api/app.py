"""Starlette JSON API over ``InvestigationService``.

Designed as the backend for a React/Vite frontend (see ``web/README.md``).
Run locally with ``sleuthsoc-api`` (binds to 127.0.0.1:8000 by default).

Security model: local, single-user tool. It binds to localhost by default. If
``SLEUTHSOC_API_TOKEN`` is set, every ``/api`` request except ``/api/health``
must send ``Authorization: Bearer <token>``. Telemetry and reports can be
sensitive, so do not expose this server on a shared network without the token
and TLS in front of it.
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from sleuthsoc.config import load_config
from sleuthsoc.service import InvestigationService, NotFoundError, StartInvestigation

DEFAULT_CORS_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
_MAX_WAIT_S = 25.0


# Responses can carry raw telemetry and verdicts: keep them out of browser and proxy caches.
_NO_STORE = {"Cache-Control": "no-store"}


def _json(data: Any, status_code: int = 200) -> JSONResponse:
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    elif isinstance(data, list):
        data = [d.model_dump(mode="json") if hasattr(d, "model_dump") else d for d in data]
    return JSONResponse(data, status_code=status_code, headers=_NO_STORE)


def _error(status_code: int, message: str, detail: Any = None) -> JSONResponse:
    body: dict[str, Any] = {"error": message}
    if detail is not None:
        body["detail"] = detail
    return JSONResponse(body, status_code=status_code, headers=_NO_STORE)


def create_app(service: InvestigationService, *, api_token: str | None = None,
               cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS,
               static_dir: str | Path | None = None) -> Starlette:
    """Build the ASGI app. Pass a service so tests can inject a fake LLM."""

    async def health(request: Request) -> Response:
        return _json(service.health())

    async def scenarios(request: Request) -> Response:
        return _json(await run_in_threadpool(service.list_scenarios))

    async def alerts(request: Request) -> Response:
        return _json(await run_in_threadpool(service.list_alerts))

    async def start_investigation(request: Request) -> Response:
        try:
            body = await request.json()
            req = StartInvestigation(**body)
        except json.JSONDecodeError:
            return _error(400, "Request body must be JSON")
        except ValidationError as exc:
            return _error(422, "Invalid investigation request", json.loads(exc.json(include_url=False)))
        try:
            job = await run_in_threadpool(service.start, req)
        except NotFoundError as exc:
            return _error(404, str(exc))
        except RuntimeError as exc:  # e.g. missing API key
            return _error(503, str(exc))
        return _json(job, status_code=202)

    async def jobs(request: Request) -> Response:
        return _json(service.list_jobs())

    async def job(request: Request) -> Response:
        try:
            return _json(service.get_job(request.path_params["job_id"]))
        except NotFoundError as exc:
            return _error(404, str(exc))

    async def job_events(request: Request) -> Response:
        job_id = request.path_params["job_id"]
        try:
            after = int(request.query_params.get("after", "-1"))
            wait = min(float(request.query_params.get("wait", "0")), _MAX_WAIT_S)
        except ValueError:
            return _error(400, "after must be an integer and wait a number")
        try:
            events = await run_in_threadpool(service.events_since, job_id, after, wait_s=wait)
            info = service.get_job(job_id)
        except NotFoundError as exc:
            return _error(404, str(exc))
        return _json({"job": info.model_dump(mode="json"), "events": [e.model_dump(mode="json") for e in events]})

    async def job_stream(request: Request) -> Response:
        job_id = request.path_params["job_id"]
        try:
            service.get_job(job_id)
        except NotFoundError as exc:
            return _error(404, str(exc))

        async def stream() -> AsyncIterator[str]:
            last = int(request.query_params.get("after", "-1"))
            while True:
                if await request.is_disconnected():
                    return
                events = await run_in_threadpool(service.events_since, job_id, last, wait_s=10.0)
                for ev in events:
                    last = ev.seq
                    yield f"id: {ev.seq}\nevent: {ev.type}\ndata: {ev.model_dump_json()}\n\n"
                if not events:
                    if service.is_done(job_id):
                        info = service.get_job(job_id)
                        yield f"event: end\ndata: {info.model_dump_json()}\n\n"
                        return
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def runs(request: Request) -> Response:
        return _json(await run_in_threadpool(service.list_runs))

    async def run(request: Request) -> Response:
        try:
            return _json(await run_in_threadpool(service.get_run, request.path_params["run_id"]))
        except NotFoundError as exc:
            return _error(404, str(exc))

    async def record(request: Request) -> Response:
        try:
            return _json(
                await run_in_threadpool(
                    service.get_record, request.path_params["table"], request.path_params["event_id"]
                )
            )
        except NotFoundError as exc:
            return _error(404, str(exc))

    async def record_any(request: Request) -> Response:
        try:
            return _json(await run_in_threadpool(service.find_record, request.path_params["event_id"]))
        except NotFoundError as exc:
            return _error(404, str(exc))

    async def run_audit(request: Request) -> Response:
        try:
            return _json(await run_in_threadpool(service.verify_run_audit, request.path_params["run_id"]))
        except NotFoundError as exc:
            return _error(404, str(exc))

    async def cases(request: Request) -> Response:
        return _json(await run_in_threadpool(service.list_cases))

    async def case(request: Request) -> Response:
        try:
            return _json(await run_in_threadpool(service.get_case, request.path_params["alert_id"]))
        except NotFoundError as exc:
            return _error(404, str(exc))

    routes = [
        Route("/api/health", health),
        Route("/api/cases", cases),
        Route("/api/cases/{alert_id}", case),
        Route("/api/runs/{run_id}/audit", run_audit),
        Route("/api/scenarios", scenarios),
        Route("/api/alerts", alerts),
        Route("/api/investigations", start_investigation, methods=["POST"]),
        Route("/api/jobs", jobs),
        Route("/api/jobs/{job_id}", job),
        Route("/api/jobs/{job_id}/events", job_events),
        Route("/api/jobs/{job_id}/stream", job_stream),
        Route("/api/runs", runs),
        Route("/api/runs/{run_id}", run),
        Route("/api/records/{event_id}", record_any),
        Route("/api/records/{table}/{event_id}", record),
    ]

    class _TokenAuth:
        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
            if (
                api_token
                and scope["type"] == "http"
                and scope["path"].startswith("/api/")
                and scope["path"] != "/api/health"
                and scope.get("method") != "OPTIONS"
            ):
                headers = dict(scope.get("headers") or [])
                supplied = headers.get(b"authorization", b"").decode()
                expected = f"Bearer {api_token}"
                if not hmac.compare_digest(supplied, expected):
                    await JSONResponse({"error": "Missing or invalid API token"}, status_code=401, headers=_NO_STORE)(scope, receive, send)
                    return
            await self.app(scope, receive, send)

    middleware = [
        Middleware(
            CORSMiddleware,
            allow_origins=list(cors_origins),
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
        ),
        Middleware(_TokenAuth),
    ]
    if static_dir is not None and Path(static_dir).is_dir():
        # The built React UI (web/dist). API routes above take precedence.
        routes.append(Mount("/", app=StaticFiles(directory=str(static_dir), html=True), name="ui"))
    return Starlette(routes=routes, middleware=middleware)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sleuthsoc-api", description="Run the SleuthSOC JSON API.")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--alerts", default="data/alerts.jsonl")
    parser.add_argument("--db", default=None, help="Telemetry database (default: config db_path)")
    parser.add_argument("--static", default="web/dist", help="Built web UI to serve at / (if present)")
    args = parser.parse_args(argv)

    import uvicorn

    cfg = load_config(args.config)
    service = InvestigationService(cfg, alerts_path=args.alerts, db_path=args.db)
    origins_env = os.environ.get("SLEUTHSOC_CORS_ORIGINS")
    origins = tuple(o.strip() for o in origins_env.split(",") if o.strip()) if origins_env else DEFAULT_CORS_ORIGINS
    app = create_app(
        service, api_token=os.environ.get("SLEUTHSOC_API_TOKEN"), cors_origins=origins, static_dir=args.static
    )
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
