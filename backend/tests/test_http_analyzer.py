import asyncio
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from app import http_analyzer, main


def test_slow_drip_response_cannot_exceed_total_deadline() -> None:
    client, server = socket.socketpair()
    deadline = time.monotonic() + 0.18
    finished = threading.Event()

    def send_slow_response() -> None:
        try:
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\na")
            while not finished.is_set():
                time.sleep(0.04)
                server.sendall(b"x")
        except OSError:
            pass
        finally:
            server.close()

    sender = threading.Thread(target=send_slow_response, daemon=True)
    sender.start()

    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            http_analyzer._read_response(client, deadline)
        assert time.monotonic() - started < 1.0
    finally:
        finished.set()
        client.close()
        sender.join(timeout=1)


def test_response_body_is_capped_at_maximum_size() -> None:
    client, server = socket.socketpair()
    try:
        body = b"a" * (http_analyzer.MAX_RESPONSE_BYTES + 100)
        server.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body
        )
        server.shutdown(socket.SHUT_WR)

        status, headers, response_body, limited = http_analyzer._read_response(
            client,
            time.monotonic() + 2,
        )

        assert status == 200
        assert headers["content-type"] == "text/plain"
        assert len(response_body) == http_analyzer.MAX_RESPONSE_BYTES
        assert limited is True
    finally:
        client.close()
        server.close()


def test_worker_slot_is_held_until_timed_out_thread_finishes(monkeypatch) -> None:
    release_worker = threading.Event()
    worker_started = threading.Event()
    worker_finished = threading.Event()
    executor = ThreadPoolExecutor(max_workers=1)

    def slow_analyzer(_parsed):
        worker_started.set()
        try:
            release_worker.wait(timeout=3)
            return {"status": "available"}
        finally:
            worker_finished.set()

    monkeypatch.setattr(main, "_HTTP_EXECUTOR", executor)
    monkeypatch.setattr(main, "_HTTP_WORKER_SLOTS", threading.BoundedSemaphore(1))
    monkeypatch.setattr(main, "_HTTP_LOOKUP_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(main, "analyze_http", slow_analyzer)

    try:
        result = asyncio.run(main._safe_http_lookup(object()))

        assert worker_started.is_set()
        assert result["status"] == "unavailable"
        assert result["error"] == "HTTP analysis timed out."

        # The request timed out, but its worker is still running.
        assert main._HTTP_WORKER_SLOTS.acquire(blocking=False) is False

        release_worker.set()
        assert worker_finished.wait(timeout=1)

        # Wait briefly for the concurrent-future completion callback.
        slot_available = False
        for _ in range(100):
            if main._HTTP_WORKER_SLOTS.acquire(blocking=False):
                slot_available = True
                break
            time.sleep(0.01)

        assert slot_available is True
        main._HTTP_WORKER_SLOTS.release()
    finally:
        release_worker.set()
        executor.shutdown(wait=True)


def test_exhausted_worker_capacity_rejects_without_submitting(monkeypatch) -> None:
    slots = threading.BoundedSemaphore(1)
    assert slots.acquire(blocking=False)

    called = False

    def should_not_run(_parsed):
        nonlocal called
        called = True
        return {"status": "available"}

    monkeypatch.setattr(main, "_HTTP_WORKER_SLOTS", slots)
    monkeypatch.setattr(main, "analyze_http", should_not_run)

    result = asyncio.run(main._safe_http_lookup(object()))

    assert result["status"] == "unavailable"
    assert result["error"] == "HTTP analysis capacity is temporarily exhausted."
    assert called is False
    slots.release()
