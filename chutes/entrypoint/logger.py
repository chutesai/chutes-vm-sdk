import json
import asyncio
import os
import stat
import time
from pathlib import Path
from typing import Optional, List, AsyncGenerator
from datetime import datetime
import aiofiles
from fastapi import FastAPI, Query, HTTPException, Request, Depends, Response
from fastapi.responses import StreamingResponse
from chutes.entrypoint._shared import authenticate_request, is_td_native_env, is_cpu_tee_env
import uvicorn

# Managed paths are fixed by the measured runner and mounted read-only.
LOG_BASE = (
    "/run/chutes-native-logs/_chute.log"
    if is_td_native_env() or is_cpu_tee_env()
    else os.getenv("LOG_BASE", "/tmp/_chute.log")
)
MAX_READ_BYTES = 1024 * 1024
MAX_LINES = 500
MAX_LINE_BYTES = 16 * 1024
STREAM_IDLE_SECONDS = 10
STREAM_TIMEOUT_SECONDS = 30
POLL_INTERVAL = 1.0

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.dev = False


def get_available_logs() -> List[str]:
    logs = []
    if Path(LOG_BASE).exists():
        logs.append("current")
    for i in range(1, 5):
        if Path(f"{LOG_BASE}.{i}").exists():
            logs.append(str(i))
    return logs


async def verify_auth(request: Request):
    """The authentication dependency of every endpoint."""
    if app.dev:
        return await request.body() if request.method in ("POST", "PUT", "PATCH") else None
    body_bytes, error_response = await authenticate_request(request)
    if error_response:
        raise HTTPException(
            status_code=error_response.status_code,
            detail=json.loads(error_response.body),
        )
    return body_bytes


def get_log_path(filename: str) -> Path:
    if filename == "current":
        return Path(LOG_BASE)
    elif filename in ["1", "2", "3", "4"]:
        return Path(f"{LOG_BASE}.{filename}")
    else:
        raise ValueError(f"Invalid filename: {filename}")


def _read_log_window(filepath: Path, *, offset=None, limit=MAX_READ_BYTES):
    """Nonblocking bounded regular-file read; never follow a substituted final symlink."""
    try:
        fd = os.open(filepath, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return b"", 0, None
            start = max(0, info.st_size - limit) if offset is None else min(offset, info.st_size)
            os.lseek(fd, start, os.SEEK_SET)
            data = os.read(fd, min(limit, max(0, info.st_size - start)))
            next_position = start + len(data)
            # A tail window must not expose a partial first line as a full record.
            if offset is None and start and b"\n" in data:
                data = data.split(b"\n", 1)[1]
            return data, next_position, (info.st_dev, info.st_ino)
        finally:
            os.close(fd)
    except OSError:
        return b"", 0, None


def _bounded_lines(data: bytes, count=MAX_LINES):
    return [line[:MAX_LINE_BYTES].decode("utf-8", errors="replace") for line in data.splitlines()[-min(count, MAX_LINES):]]


async def read_last_n_lines(filepath: Path, n: Optional[int] = None) -> List[str]:
    data, _, _ = await asyncio.to_thread(_read_log_window, filepath)
    return _bounded_lines(data, MAX_LINES if n is None else max(1, min(n, MAX_LINES)))


@app.get("/_alive")
async def pong():
    return {"alive": True}


@app.get("/")
async def root(auth: bytes = Depends(verify_auth)):
    return {
        "service": "Log Streaming API",
        "endpoints": {
            "/logs": "List available log files",
            "/logs/read/{filename}": "Read log file contents",
            "/logs/stream": "Stream current log file via SSE",
        },
    }


@app.get("/logs")
async def list_logs(auth: bytes = Depends(verify_auth)):
    logs = get_available_logs()
    log_info = []
    for log in logs:
        path = get_log_path(log)
        if path.exists():
            stat = path.stat()
            log_info.append(
                {
                    "name": log,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    "path": str(path),
                }
            )
    return {"logs": log_info}


@app.get("/logs/read/{filename}")
async def read_log(
    filename: str,
    lines: Optional[int] = Query(None, ge=1, le=MAX_LINES, description="Recent lines (up to 500 and 1 MiB)"),
    auth: bytes = Depends(verify_auth),
):
    try:
        path = get_log_path(filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Log file '{filename}' not found")

    log_lines = await read_last_n_lines(path, lines)

    return Response(
        content="\n".join(log_lines),
        media_type="text/plain",
        headers={
            "X-Filename": filename,
            "X-Lines-Returned": str(len(log_lines)),
        },
    )


async def log_streamer(filename: str, backfill: Optional[int] = None) -> AsyncGenerator[str, None]:
    """A bounded SSE page. Callers reconnect to continue; idle and total time are finite."""
    try:
        path = get_log_path(filename)
    except ValueError:
        yield f"data: {json.dumps({'error': 'Invalid log filename'})}\n\n"
        return
    started = last_activity = time.monotonic()
    total_bytes = total_lines = 0
    data, position, identity = await asyncio.to_thread(_read_log_window, path)
    if identity is None:
        return
    yield f"data: {json.dumps({'event': 'connected', 'filename': filename})}\n\n"
    if backfill:
        for line in _bounded_lines(data, min(backfill, MAX_LINES)):
            event = f"data: {json.dumps({'log': line})}\n\n"
            if total_bytes + len(event.encode()) > MAX_READ_BYTES:
                return
            total_bytes += len(event.encode())
            total_lines += 1
            yield event
    while total_bytes < MAX_READ_BYTES and total_lines < MAX_LINES:
        now = time.monotonic()
        if now - started >= STREAM_TIMEOUT_SECONDS or now - last_activity >= STREAM_IDLE_SECONDS:
            return
        data, next_position, next_identity = await asyncio.to_thread(
            _read_log_window, path, offset=position, limit=min(64 * 1024, MAX_READ_BYTES - total_bytes)
        )
        if next_identity is None:
            return
        if next_identity != identity or next_position < position:
            position, identity = 0, next_identity
            yield f"data: {json.dumps({'event': 'file_rotated', 'filename': filename})}\n\n"
            continue
        if data:
            last_activity = now
            # Only completed records advance the cursor. Oversized unterminated records
            # are truncated in a bounded chunk so they cannot monopolize this reader.
            boundary = data.rfind(b"\n") + 1
            consumed = boundary or (len(data) if len(data) >= MAX_LINE_BYTES else 0)
            if consumed:
                for line in _bounded_lines(data[:consumed], MAX_LINES - total_lines):
                    event = f"data: {json.dumps({'log': line})}\n\n"
                    if total_bytes + len(event.encode()) > MAX_READ_BYTES:
                        return
                    total_bytes += len(event.encode())
                    total_lines += 1
                    yield event
                position += consumed
        await asyncio.sleep(POLL_INTERVAL)


@app.get("/logs/stream")
async def stream_log(
    backfill: Optional[int] = Query(
        None, ge=1, le=MAX_LINES, description="Recent lines to send before streaming (maximum 500)"
    ),
    auth: bytes = Depends(verify_auth),
):
    headers = {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }

    return StreamingResponse(
        log_streamer("current", backfill),
        media_type="text/event-stream",
        headers=headers,
    )


@app.get("/test-stream")
async def test_stream():
    """Test endpoint to verify SSE is working"""

    async def generate():
        for i in range(5):
            yield f"data: {json.dumps({'count': i, 'time': datetime.now().isoformat()})}\n\n"
            await asyncio.sleep(1)
        yield f"data: {json.dumps({'event': 'complete'})}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


async def launch_server(
    host: str = "0.0.0.0",
    port: int = 8001,
    dev: bool = False,
    certfile: Optional[str] = None,
    keyfile: Optional[str] = None,
    keyfile_password: Optional[str] = None,
    ca_certs: Optional[str] = None,
):
    import ssl as _ssl

    if dev:
        app.dev = True

    config = uvicorn.Config(
        app=app,
        host=host,
        port=port,
        limit_concurrency=1000,
        ssl_certfile=certfile,
        ssl_keyfile=keyfile,
        ssl_keyfile_password=keyfile_password,
        ssl_ca_certs=ca_certs,
        ssl_cert_reqs=_ssl.CERT_REQUIRED if ca_certs else _ssl.CERT_NONE,
        log_level="info",
        access_log=True,
    )
    server = uvicorn.Server(config)
    await server.serve()


def main():
    asyncio.run(launch_server())


if __name__ == "__main__":
    main()
