from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qsl, urlencode


@dataclass
class ParsedRequest:
    method: str
    url: str
    path: str
    query: str
    headers: dict[str, str]
    body: str
    host: str = ""
    scheme: str = "https"
    client_ip: str = "127.0.0.1"


def parse_http_request(
    method: str = "GET",
    url: str = "/",
    headers: dict[str, str] | None = None,
    body: str = "",
    client_ip: str = "127.0.0.1",
    path: str | None = None,
    query: str | None = None,
) -> ParsedRequest:
    method = (method or "GET").upper()
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    raw_url = url or "/"
    parsed = urlparse(raw_url if "://" in raw_url else "http://placeholder" + (raw_url if raw_url.startswith("/") else "/" + raw_url))
    p = path if path is not None else (parsed.path or "/")
    q = query if query is not None else (parsed.query or "")
    host = parsed.netloc or headers.get("host", "")
    scheme = parsed.scheme or "https"
    return ParsedRequest(
        method=method,
        url=raw_url,
        path=p,
        query=q,
        headers=headers,
        body=body or "",
        host=host,
        scheme=scheme,
        client_ip=client_ip,
    )


def query_dict(query: str) -> dict[str, str]:
    return {k: v for k, v in parse_qsl(query, keep_blank_values=True)}


def rebuild_query(d: dict[str, str]) -> str:
    return urlencode(d)


def record_to_parsed(record: dict) -> ParsedRequest:
    return parse_http_request(**{k: record[k] for k in
        ("method", "url", "headers", "body", "path", "query", "client_ip") if k in record})
