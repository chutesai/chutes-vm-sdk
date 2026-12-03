import os
import pytest
from chutes.entrypoint import logger


@pytest.mark.asyncio
async def test_bounded_tail_and_line_length(tmp_path):
    path = tmp_path / 'log'
    path.write_bytes(b'x' * (logger.MAX_READ_BYTES * 2) + b'\n' + b'entry\n' * 1000)
    lines = await logger.read_last_n_lines(path)
    assert len(lines) == 500
    assert all(len(x.encode()) <= logger.MAX_LINE_BYTES for x in lines)
    assert lines[-1] == 'entry'
    _, position, _ = logger._read_log_window(path)
    assert position == path.stat().st_size


@pytest.mark.asyncio
async def test_log_reads_refuse_symlink_fifo_and_hardlink(tmp_path):
    original = tmp_path / 'original'
    original.write_text('secret')
    link = tmp_path / 'link'
    link.symlink_to(original)
    fifo = tmp_path / 'fifo'
    os.mkfifo(fifo)
    assert await logger.read_last_n_lines(link) == []
    assert await logger.read_last_n_lines(fifo) == []
    os.link(original, tmp_path / 'hardlink')
    assert await logger.read_last_n_lines(original) == []


@pytest.mark.asyncio
async def test_stream_page_bounds_include_json_encoding(tmp_path, monkeypatch):
    path = tmp_path / '_chute.log'
    path.write_bytes((b'"' * logger.MAX_LINE_BYTES + b'\n') * 600)
    monkeypatch.setattr(logger, 'LOG_BASE', str(path))
    events = [event async for event in logger.log_streamer('current', 500)]
    assert sum(len(e.encode()) for e in events[1:]) <= logger.MAX_READ_BYTES
    assert len(events) <= 501
