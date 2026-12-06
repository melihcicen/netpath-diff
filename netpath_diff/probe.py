"""Deterministic TCP and optional TLS reachability probes."""

import socket
import ssl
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
