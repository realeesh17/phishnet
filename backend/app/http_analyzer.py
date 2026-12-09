from __future__ import annotations

import socket
import ssl
import time
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, urljoin

from .dns_intelligence import resolve_addresses
from .url_parser import ParsedUrl, parse_url

MAX_RESPONSE_BYTES = 128_000
MAX_REDIRECTS = 5

HTTP_TOTAL_TIMEOUT_SECONDS = 4.5
MAX_HEADER_BYTES = 32_768
MAX_HEADER_COUNT = 100
MAX_HEADER_LINE_BYTES = 8192
READ_CHUNK_SIZE = 16_384


class HTTPResponseError(Exception):
    """Raised when an HTTP response is malformed or exceeds protocol limits."""


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.description = None
        self.favicon = None
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag.lower() == "title":
            self._in_title = True
        if tag.lower() == "meta" and attributes.get("name", "").lower() == "description":
            self.description = attributes.get("content")
        if tag.lower() == "link" and attributes.get("rel", "").lower() in {"icon", "shortcut icon"}:
            self.favicon = attributes.get("href")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and not self.title:
            self.title = data.strip()[:300]


def _remaining_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP analysis deadline exceeded.")
    return remaining


def _receive(connection: socket.socket, deadline: float, size: int) -> bytes:
    connection.settimeout(_remaining_time(deadline))
    return connection.recv(size)


def _read_response(
    connection: socket.socket,
    deadline: float,
) -> tuple[int, dict[str, str], bytes, bool]:
    header_buffer = bytearray()
    separator = b"\r\n\r\n"

    while separator not in header_buffer:
        if len(header_buffer) >= MAX_HEADER_BYTES:
            raise HTTPResponseError("HTTP response headers exceed the permitted size.")

        chunk = _receive(
            connection,
            deadline,
            min(4096, MAX_HEADER_BYTES - len(header_buffer)),
        )
        if not chunk:
            raise HTTPResponseError("The remote server returned incomplete HTTP headers.")

        header_buffer.extend(chunk)

    header_end = header_buffer.index(separator)
    raw_headers = bytes(header_buffer[:header_end])
    body = bytearray(header_buffer[header_end + len(separator):])

    lines = raw_headers.split(b"\r\n")
    if not lines or len(lines[0]) > MAX_HEADER_LINE_BYTES:
        raise HTTPResponseError("Invalid HTTP response status line.")

    status_line = lines[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

    if len(lines) - 1 > MAX_HEADER_COUNT:
        raise HTTPResponseError("HTTP response contains too many headers.")

    headers: dict[str, str] = {}

    for line in lines[1:]:
        if len(line) > MAX_HEADER_LINE_BYTES:
            raise HTTPResponseError("An HTTP response header exceeds the permitted size.")

        name, separator, value = line.decode("latin-1", "replace").partition(":")
        if separator and name:
            headers[name.strip().lower()] = value.strip()

    limited = len(body) > MAX_RESPONSE_BYTES
    if limited:
        del body[MAX_RESPONSE_BYTES:]

    while len(body) <= MAX_RESPONSE_BYTES:
        if len(body) == MAX_RESPONSE_BYTES:
            chunk = _receive(connection, deadline, 1)
        else:
            chunk = _receive(
                connection,
                deadline,
                min(READ_CHUNK_SIZE, MAX_RESPONSE_BYTES + 1 - len(body)),
            )

        if not chunk:
            break

        body.extend(chunk)

    limited = limited or len(body) > MAX_RESPONSE_BYTES
    del body[MAX_RESPONSE_BYTES:]

    return status_code, headers, bytes(body), limited


def analyze_http(parsed: ParsedUrl) -> dict[str, Any]:
    current = parsed
    redirects: list[dict[str, Any]] = []
    started = time.monotonic()
    deadline = started + HTTP_TOTAL_TIMEOUT_SECONDS
    last: dict[str, Any] = {}

    try:
        for _ in range(MAX_REDIRECTS + 1):
            _remaining_time(deadline)

            addresses = resolve_addresses(current)
            if not addresses:
                return {
                    "status": "unavailable",
                    "error": "No public address resolved.",
                    "redirects": redirects,
                    "response_time_ms": round((time.monotonic() - started) * 1000, 2),
                }

            _remaining_time(deadline)
            last = _request_once(current, addresses[0], deadline)

            location = last.get("headers", {}).get("location")
            if not location or not 300 <= int(last.get("status_code", 0)) < 400:
                break

            target = parse_url(urljoin(current.normalized_url, location))
            redirects.append({
                "from": current.normalized_url,
                "to": target.normalized_url,
                "status_code": last.get("status_code"),
            })
            current = target
        else:
            last["error"] = "Redirect limit exceeded."

    except (TimeoutError, socket.timeout):
        return {
            "status": "unavailable",
            "error": "HTTP analysis deadline exceeded.",
            "redirects": redirects,
            "response_time_ms": round((time.monotonic() - started) * 1000, 2),
        }

    return {
        **last,
        "status": "available" if last else "unavailable",
        "final_url": current.normalized_url,
        "redirect_chain": redirects,
        "redirect_count": len(redirects),
        "response_time_ms": round((time.monotonic() - started) * 1000, 2),
    }


def _request_once(
    parsed: ParsedUrl,
    address: str,
    deadline: float,
) -> dict[str, Any]:
    raw_socket: socket.socket | None = None
    connection: socket.socket | ssl.SSLSocket | None = None

    try:
        raw_socket = socket.create_connection(
            (address, parsed.port),
            timeout=_remaining_time(deadline),
        )

        if parsed.scheme == "https":
            context = ssl.create_default_context()
            raw_socket.settimeout(_remaining_time(deadline))
            try:
                connection = context.wrap_socket(
                    raw_socket,
                    server_hostname=parsed.hostname,
                )
                raw_socket = None
                tls_error = None
            except ssl.SSLCertVerificationError:
                raw_socket.close()
                raw_socket = socket.create_connection(
                    (address, parsed.port),
                    timeout=_remaining_time(deadline),
                )
                raw_socket.settimeout(_remaining_time(deadline))
                connection = ssl._create_unverified_context().wrap_socket(
                    raw_socket,
                    server_hostname=parsed.hostname,
                )
                raw_socket = None
                tls_error = "Certificate verification failed."
        else:
            connection = raw_socket
            raw_socket = None
            tls_error = None

        connection.settimeout(_remaining_time(deadline))

        request_path = quote(parsed.path or "/", safe="/%:@-._~!$&'()*+,;=")
        if parsed.query:
            request_path += f"?{parsed.query}"

        request = (
            f"GET {request_path} HTTP/1.1\r\nHost: {parsed.host_header}\r\n"
            "User-Agent: PhishNet/2.0\r\nAccept: text/html,application/xhtml+xml\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii", "ignore")

        connection.sendall(request)

        status_code, headers, body, limited = _read_response(connection, deadline)

        content_type = headers.get("content-type")
        page = _PageParser()

        if content_type and "html" in content_type.lower():
            try:
                page.feed(body.decode("utf-8", "replace"))
            except Exception:
                pass

        return {
            "status_code": status_code,
            "headers": headers,
            "server": headers.get("server"),
            "content_type": content_type,
            "content_length": len(body),
            "response_size_limited": limited,
            "title": page.title or None,
            "description": page.description,
            "favicon_url": urljoin(parsed.normalized_url, page.favicon) if page.favicon else None,
            "security_headers": {
                key: headers.get(key)
                for key in (
                    "strict-transport-security",
                    "content-security-policy",
                    "x-frame-options",
                    "x-content-type-options",
                    "referrer-policy",
                )
            },
            "tls_certificate_verification_error": tls_error,
        }

    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass

        if raw_socket is not None:
            try:
                raw_socket.close()
            except OSError:
                pass
