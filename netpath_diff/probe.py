"""Deterministic TCP and optional TLS reachability probes."""

import socket
import ssl
import statistics
import time


def parse_target(spec: str) -> tuple[str, int]:
    host, sep, port_str = spec.rpartition(":")
    if not sep or not port_str.isdigit():
        raise ValueError(f"expected host:port, got {spec!r}")
    return host.strip("[]"), int(port_str)


def probe_endpoint(spec: str, timeout: float = 3.0, check_tls: bool = False) -> dict:
    host, port = parse_target(spec)
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            tcp_ms = round((time.monotonic() - t0) * 1000.0, 2)
            tls_ms = None
            if check_tls:
                t1 = time.monotonic()
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=host):
                    tls_ms = round((time.monotonic() - t1) * 1000.0, 2)
        return {"target": spec, "ok": True, "tcp_ms": tcp_ms, "tls_ms": tls_ms}
    except Exception as exc:
        return {"target": spec, "ok": False, "error": str(exc)}


def summarize(results: list[dict]) -> dict:
    """Collapse repeated probes of one target into loss, median and jitter."""
    ok = [r["tcp_ms"] for r in results if r["ok"]]
    gaps = [abs(b - a) for a, b in zip(ok, ok[1:])]
    summary = {
        "target": results[0]["target"],
        "ok": bool(ok),
        "sent": len(results),
        "loss_pct": round(100.0 * (len(results) - len(ok)) / len(results), 1),
        "tcp_ms_min": min(ok) if ok else None,
        "tcp_ms_median": round(statistics.median(ok), 2) if ok else None,
        "tcp_ms_max": max(ok) if ok else None,
        "jitter_ms": round(sum(gaps) / len(gaps), 2) if gaps else None,
    }
    errors = sorted({r["error"] for r in results if not r["ok"]})
    if errors:
        summary["errors"] = errors
    return summary
