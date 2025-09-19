# main.py
from __future__ import annotations

from fastapi import FastAPI, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from urllib.parse import urlparse
import socket
import httpx
import os
from typing import Optional, Tuple, Any

app = FastAPI(title="Server Status & IP Checker")

# ---- CORS (allow your Next.js origin) ----
# For dev: http://localhost:3000
# For prod: set FRONTEND_ORIGINS env, e.g. "https://yourapp.vercel.app,https://yourdomain.com"
frontend_origins_env = os.getenv("FRONTEND_ORIGINS")
if frontend_origins_env:
    ALLOW_ORIGINS = [o.strip() for o in frontend_origins_env.split(",") if o.strip()]
else:
    ALLOW_ORIGINS = ["http://localhost:3000"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOW_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET"],
    allow_headers=["*"],
)

# ---- Helpers ----
BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

def normalize_url(raw: str) -> Optional[str]:
    s = (raw or "").strip().strip('"\'')
    if not s:
        return None

    # already has scheme?
    if "://" in s:
        try:
            u = urlparse(s)
            if u.scheme in ("http", "https") and u.netloc:
                return s
            return None
        except Exception:
            return None

    # looks like domain or domain/path -> coerce to https
    return f"https://{s}"

def _first_ip_from_sockaddr(sockaddr: Tuple[Any, ...]) -> Optional[str]:
    """
    socket.getaddrinfo(...) returns sockaddr tuples:
      - IPv4: (host: str, port: int)
      - IPv6: (host: str, port: int, flowinfo: int, scopeid: int)
    Stubs make sockaddr[0] -> str | int, so we guard with isinstance.
    """
    if not sockaddr:
        return None
    host_part = sockaddr[0]
    return host_part if isinstance(host_part, str) else None

def resolve_ip(host: str) -> Optional[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        # prefer IPv4 then IPv6
        for fam in (socket.AF_INET, socket.AF_INET6):
            for info in infos:
                if info[0] == fam:
                    ip = _first_ip_from_sockaddr(info[4])
                    if ip:
                        return ip
        # fallback to first entry's host str if present
        if infos:
            ip2 = _first_ip_from_sockaddr(infos[0][4])
            if ip2:
                return ip2
        return None
    except Exception:
        return None

async def fetch_url(url: str) -> Tuple[bool, Optional[int], Optional[str]]:
    """Return (reachable, status_code, error_text)."""
    timeout = httpx.Timeout(8.0, connect=6.0)
    async with httpx.AsyncClient(
        headers=BROWSER_HEADERS,
        follow_redirects=True,
        timeout=timeout,
        verify=True,
    ) as client:
        try:
            r = await client.get(url)
            return True, r.status_code, None
        except Exception as e:
            return False, None, str(e)

# ---- Routes ----
@app.get("/check/")
async def check_server(url: str = Query(..., description="Enter the domain or URL to check")):
    """
    Check if a site is reachable from the server.
    Accepts domain (example.com) or full URL (https://example.com).
    """
    normalized = normalize_url(url)
    if not normalized:
        return {"status": "error", "message": "Invalid URL or domain."}

    host = urlparse(normalized).hostname
    if not host or "." not in host:
        return {"status": "error", "message": "Host must include a valid TLD (e.g., example.com)."}

    ip = resolve_ip(host)

    # Try HTTPS (normalized), then HTTP fallback if connection fails
    ok, code, err = await fetch_url(normalized)
    if not ok and normalized.startswith("https://"):
        http_url = "http://" + normalized.removeprefix("https://")
        ok, code, err = await fetch_url(http_url)

    if ok and code is not None:
        # Treat 2xx/3xx/4xx as "reachable" (site can be up but block bots → 403)
        if code < 500:
            return {"status": "up", "message": f"Reachable (HTTP {code}).", "ip": ip}
        else:
            return {"status": "down", "message": f"Server responded with HTTP {code}.", "ip": ip}

    # not ok
    return {"status": "error", "message": err or "Unable to reach host.", "ip": ip}

@app.get("/my-ip/")
async def get_my_ip(request: Request):
    """
    request.client is Address | None; guard for None to satisfy MyPy.
    Also consider X-Forwarded-For if you're behind a proxy.
    """
    client = request.client  # Address | None
    if client is not None:
        ip = client.host
    else:
        # fall back to header (may contain multiple, take first)
        xff = request.headers.get("x-forwarded-for", "")
        ip = (xff.split(",")[0].strip() if xff else "unknown")
    return {"your_ip": ip}
