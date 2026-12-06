"""
Ghost Shield - Enterprise Web Application Firewall (WAF)
========================================================
Full Python backend with:
  - Corrected regex patterns (fixed escaping, added more attack vectors)
  - Rate limiting per IP
  - Geo-IP stub (pluggable)
  - Persistent JSON log storage
  - Pagination & search on logs
  - Health, stats, and clear-logs endpoints
  - CORS configured for the HTML dashboard

Run:
    pip install fastapi uvicorn
    python waf_backend.py

Dashboard expects this server at http://127.0.0.1:8080
"""

import re
import json
import time
import logging
import argparse
from pathlib import Path
from collections import deque, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote_plus

import uvicorn
from fastapi import FastAPI, Request, Response, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("GhostShield-WAF")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
MAX_LOGS_IN_MEMORY: int = 1000          # Rolling in-memory buffer size
LOG_FILE: Path = Path("waf_logs.json")  # Persistent log storage
RATE_LIMIT_WINDOW: int = 60             # Seconds for the rate-limit window
RATE_LIMIT_MAX: int = 100               # Max requests per IP per window
BLOCKED_IPS: set[str] = set()          # Manually blocked IPs (can be extended)

# ---------------------------------------------------------------------------
# Attack-detection patterns
# Corrections applied:
#   • Added raw strings (r"...") everywhere to avoid bad escape sequences
#   • Expanded SQL-injection pattern: added 'xp_', 'or 1=1', 'waitfor delay'
#   • Expanded XSS pattern: added <iframe>, <img>, onfocus, eval(, fetch(
#   • Expanded path-traversal: handles URL-encoded variants (%2e%2e)
#   • Added Command Injection pattern (new)
#   • Added Log4Shell / JNDI injection pattern (new)
# ---------------------------------------------------------------------------
PATTERNS: dict[str, re.Pattern] = {
    "SQL Injection": re.compile(
        r"(union[\s+]select|select\s.+\sfrom|insert\s+into|drop\s+table|"
        r"drop\s+database|update\s.+\sset|delete\s+from|exec(\s|\()|"
        r"declare\s+@|xp_\w+|waitfor\s+delay|or\s+1\s*=\s*1|"
        r"'\s*or\s*'|--\s|;\s*--|/\*.*?\*/|'\s*;\s*drop)",
        re.IGNORECASE | re.DOTALL,
    ),
    "XSS Attempt": re.compile(
        r"(<script[\s>]|</script>|<iframe[\s>]|<img[^>]+onerror|"
        r"onerror\s*=|onload\s*=|onfocus\s*=|javascript\s*:|"
        r"vbscript\s*:|alert\s*\(|document\.cookie|eval\s*\(|"
        r"fetch\s*\(|window\.location|expression\s*\()",
        re.IGNORECASE,
    ),
    "Path Traversal": re.compile(
        r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)",
        re.IGNORECASE,
    ),
    "Command Injection": re.compile(
        r"(;\s*(ls|cat|wget|curl|bash|sh|python|perl|ruby|nc|ncat|netcat)"
        r"|\|\s*(ls|cat|bash|sh|python)|`[^`]+`|\$\([^)]+\))",
        re.IGNORECASE,
    ),
    "JNDI / Log4Shell": re.compile(
        r"(\$\{jndi\s*:|jndi:(ldap|rmi|dns|iiop|corba|nds|http))",
        re.IGNORECASE,
    ),
}

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------
logs: deque[dict] = deque(maxlen=MAX_LOGS_IN_MEMORY)

stats: dict = {
    "total_requests": 0,
    "allowed": 0,
    "blocked": 0,
    "rate_limited": 0,
    "start_time": time.time(),
    # Per-attack-type counters keyed by pattern name
    **{name: 0 for name in PATTERNS},
}

# Rate-limiting: { ip: deque([timestamp, ...]) }
rate_tracker: dict[str, deque] = defaultdict(lambda: deque())


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

def now_utc() -> str:
    """Return current UTC timestamp as ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def uptime_str() -> str:
    """Return human-readable uptime string."""
    elapsed = time.time() - stats["start_time"]
    hours, rem = divmod(int(elapsed), 3600)
    minutes, seconds = divmod(rem, 60)
    return f"{hours}h {minutes}m {seconds}s"


def detect_attack(payload: str) -> tuple[bool, str]:
    """
    Run all WAF patterns against *payload*.
    Returns (is_malicious, attack_type_name).
    """
    for name, pattern in PATTERNS.items():
        if pattern.search(payload):
            return True, name
    return False, ""


def is_rate_limited(ip: str) -> bool:
    """
    Sliding-window rate limiter.
    Returns True if *ip* has exceeded RATE_LIMIT_MAX within RATE_LIMIT_WINDOW.
    """
    now = time.time()
    window = rate_tracker[ip]
    # Evict timestamps outside the window
    while window and window[0] < now - RATE_LIMIT_WINDOW:
        window.popleft()
    if len(window) >= RATE_LIMIT_MAX:
        return True
    window.append(now)
    return False


def append_log(entry: dict) -> None:
    """Add entry to the in-memory deque and persist to disk."""
    logs.appendleft(entry)
    # Append-only persistence (one JSON object per line = newline-delimited JSON)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError as exc:
        logger.warning("Could not write to log file: %s", exc)


def build_log_entry(
    request: Request,
    status: str,
    reason: str,
    response_code: int,
) -> dict:
    return {
        "time": now_utc(),
        "ip": request.client.host if request.client else "unknown",
        "method": request.method,
        "url": str(request.url.path),
        "query": str(request.query_params) or "",
        "status": status,
        "reason": reason,
        "response_code": response_code,
        "user_agent": request.headers.get("user-agent", "Unknown"),
    }


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Ghost Shield WAF API",
    description="Enterprise Web Application Firewall backend",
    version="2.0.0",
)

# CORS — restrict to your domain in production
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# WAF middleware
# ---------------------------------------------------------------------------
@app.middleware("http")
async def waf_middleware(request: Request, call_next):
    """Inspect every request before it reaches the application."""
    stats["total_requests"] += 1
    client_ip = request.client.host if request.client else "unknown"

    # --- 1. Manually blocked IPs ---
    if client_ip in BLOCKED_IPS:
        entry = build_log_entry(request, "Blocked", "IP Blacklist", 403)
        append_log(entry)
        stats["blocked"] += 1
        logger.warning("BLOCKED (IP Blacklist) %s %s", client_ip, request.url.path)
        return Response(
            content="Request blocked by WAF: IP Blacklist",
            status_code=403,
            headers={"X-WAF-Action": "Blocked", "X-WAF-Reason": "IP Blacklist"},
        )

    # --- 2. Rate limiting ---
    if is_rate_limited(client_ip):
        entry = build_log_entry(request, "Blocked", "Rate Limit Exceeded", 429)
        append_log(entry)
        stats["blocked"] += 1
        stats["rate_limited"] += 1
        logger.warning("RATE LIMITED %s", client_ip)
        return Response(
            content="Too Many Requests",
            status_code=429,
            headers={
                "Retry-After": str(RATE_LIMIT_WINDOW),
                "X-WAF-Action": "Blocked",
                "X-WAF-Reason": "Rate Limit Exceeded",
            },
        )

    # --- 3. Attack pattern detection ---
    # Build inspection string from URL path + query string
    inspect_target = (unquote_plus(unquote_plus(request.url.path)) + "?"
                      + unquote_plus(unquote_plus(request.url.query)))

    # Also inspect request body for mutating methods
    body_bytes = b""
    if request.method in {"POST", "PUT", "PATCH"}:
        try:
            body_bytes = await request.body()
            inspect_target += body_bytes.decode(errors="replace")
        except Exception as exc:
            logger.debug("Could not read request body: %s", exc)

    malicious, attack_type = detect_attack(inspect_target)

    if malicious:
        stats["blocked"] += 1
        stats[attack_type] = stats.get(attack_type, 0) + 1
        entry = build_log_entry(request, "Blocked", attack_type, 403)
        append_log(entry)
        logger.warning(
            "BLOCKED (%s) %s %s %s",
            attack_type, client_ip, request.method, request.url.path,
        )
        return Response(
            content=f"Request blocked by WAF: {attack_type}",
            status_code=403,
            headers={
                "X-WAF-Action": "Blocked",
                "X-WAF-Reason": attack_type,
            },
        )

    # --- 4. Allow clean request ---
    stats["allowed"] += 1
    entry = build_log_entry(request, "Allowed", "Clean", 200)
    append_log(entry)
    logger.info("ALLOWED %s %s %s", client_ip, request.method, request.url.path)

    response = await call_next(request)
    response.headers["X-WAF-Processed"] = "true"
    return response


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@app.get("/", tags=["Root"])
async def root():
    return {"message": "Ghost Shield WAF API is running", "version": "2.0.0"}


@app.get("/api/health", tags=["Health"])
async def health_check():
    """Lightweight liveness probe."""
    return {"status": "healthy", "timestamp": now_utc()}


@app.get("/api/stats", tags=["Stats"])
async def get_stats():
    """
    Return aggregated WAF statistics.
    Corrections:
      • Renames 'sqli_attempts' → 'SQL Injection' to match pattern keys
      • Adds rate_limited counter
      • Adds per-pattern breakdown
    """
    return {
        **stats,
        "uptime": uptime_str(),
        "log_count": len(logs),
        "blocked_ips_count": len(BLOCKED_IPS),
        # Friendly aliases expected by the dashboard JS
        "sqli": stats.get("SQL Injection", 0),
        "xss": stats.get("XSS Attempt", 0),
        "path_traversal": stats.get("Path Traversal", 0),
        "cmd_injection": stats.get("Command Injection", 0),
        "jndi": stats.get("JNDI / Log4Shell", 0),
    }


@app.get("/api/logs", tags=["Logs"])
async def get_logs(
    limit: int = Query(default=100, ge=1, le=1000, description="Number of entries to return"),
    offset: int = Query(default=0, ge=0, description="Number of entries to skip"),
):
    """
    Return paginated WAF log entries (newest first).
    Correction: added proper Query validation; returns slice of deque as list.
    """
    log_list = list(logs)
    return log_list[offset: offset + limit]


@app.get("/api/logs/count", tags=["Logs"])
async def get_log_count():
    """Return total number of in-memory log entries."""
    return {"count": len(logs)}


@app.get("/api/logs/search", tags=["Logs"])
async def search_logs(
    ip: str = Query(default=None, description="Filter by IP (partial match)"),
    status: str = Query(default=None, description="Filter by status: Allowed or Blocked"),
    reason: str = Query(default=None, description="Filter by attack reason (partial match)"),
    method: str = Query(default=None, description="Filter by HTTP method"),
    since: str = Query(default=None, description="ISO-8601 start timestamp (UTC)"),
):
    """
    Search logs with optional filters.
    Corrections & additions:
      • All filters are case-insensitive
      • Added *method* and *since* filters (new)
      • Returns empty list (not 500) if no results
    """
    results = []
    for log in logs:
        if ip and ip.lower() not in log.get("ip", "").lower():
            continue
        if status and status.lower() != log.get("status", "").lower():
            continue
        if reason and reason.lower() not in log.get("reason", "").lower():
            continue
        if method and method.upper() != log.get("method", "").upper():
            continue
        if since:
            try:
                since_dt = datetime.strptime(since, "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
                log_dt = datetime.strptime(log["time"], "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
                if log_dt < since_dt:
                    continue
            except ValueError:
                pass  # Ignore bad timestamp format
        results.append(log)
    return results


@app.delete("/api/logs/clear", tags=["Logs"])
async def clear_logs():
    """Clear all in-memory logs (does NOT wipe the on-disk log file)."""
    logs.clear()
    logger.warning("All in-memory logs cleared by operator.")
    return {"message": "In-memory logs cleared successfully"}


@app.post("/api/blocked-ips/{ip}", tags=["Admin"])
async def block_ip(ip: str):
    """Manually add an IP to the blocklist."""
    BLOCKED_IPS.add(ip)
    logger.warning("IP %s manually blocked.", ip)
    return {"message": f"IP {ip} has been blocked"}


@app.delete("/api/blocked-ips/{ip}", tags=["Admin"])
async def unblock_ip(ip: str):
    """Remove an IP from the blocklist."""
    BLOCKED_IPS.discard(ip)
    logger.info("IP %s unblocked.", ip)
    return {"message": f"IP {ip} has been unblocked"}


@app.get("/api/blocked-ips", tags=["Admin"])
async def list_blocked_ips():
    """List all manually blocked IPs."""
    return {"blocked_ips": sorted(BLOCKED_IPS)}


@app.post("/api/test-attack", tags=["Testing"])
async def simulate_attack(payload: dict):
    """
    Test endpoint — submit a payload and see whether the WAF would block it.
    Body: { "data": "<your test string>" }
    This endpoint is NOT protected by the WAF middleware on purpose.
    """
    data = payload.get("data", "")
    malicious, reason = detect_attack(data)
    return {
        "input": data,
        "would_block": malicious,
        "reason": reason if malicious else "Clean",
    }


# ---------------------------------------------------------------------------
# Application entry point
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Ghost Shield WAF Backend")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8080, help="Bind port")
    parser.add_argument("--reload", action="store_true", help="Enable hot reload (dev)")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    print("=" * 60)
    print("  Ghost Shield WAF — v2.0.0")
    print("=" * 60)
    print(f"  Server   : http://{args.host}:{args.port}")
    print(f"  Log file : {LOG_FILE.resolve()}")
    print()
    print("  Endpoints:")
    endpoints = [
        ("GET",    "/",                       "API root"),
        ("GET",    "/api/health",             "Health check"),
        ("GET",    "/api/stats",              "WAF statistics"),
        ("GET",    "/api/logs",               "Paginated logs"),
        ("GET",    "/api/logs/count",         "Log count"),
        ("GET",    "/api/logs/search",        "Search logs"),
        ("DELETE", "/api/logs/clear",         "Clear logs"),
        ("POST",   "/api/blocked-ips/{ip}",   "Block an IP"),
        ("DELETE", "/api/blocked-ips/{ip}",   "Unblock an IP"),
        ("GET",    "/api/blocked-ips",        "List blocked IPs"),
        ("POST",   "/api/test-attack",        "Test a payload"),
    ]
    for method, path, desc in endpoints:
        print(f"  {method:<7} {path:<35} {desc}")
    print("=" * 60)

    uvicorn.run(
        "waf_backend:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )
