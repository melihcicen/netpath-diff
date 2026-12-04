"""Host network state collectors and text parsers (macOS + Linux)."""

import json
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run_cmd(cmd: list[str], timeout: int = 5) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout
    except Exception:
        return 1, ""


def parse_macos_netstat_routes(raw: str) -> list[dict]:
    routes = []
    in_inet = False
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("Internet:") or s.startswith("Internet6:"):
            in_inet = True
            continue
        if not in_inet or not s or s.startswith("Destination"):
            continue
        parts = s.split()
        if len(parts) < 4:
            continue
        routes.append(
            {
                "destination": parts[0],
                "gateway": parts[1],
                "flags": parts[2],
                "interface": parts[3],
            }
        )
    return routes


def parse_macos_scutil_dns(raw: str) -> list[dict]:
    resolvers = []
    cur: dict | None = None
    for line in raw.splitlines():
        s = line.strip()
        m_head = re.match(r"^resolver\s+#(\d+)", s)
        if m_head:
            if cur:
                resolvers.append(cur)
            cur = {"id": int(m_head.group(1)), "domain": None, "nameservers": []}
            continue
        if not cur:
            continue
        if s.startswith("domain"):
            cur["domain"] = s.split(":", 1)[1].strip()
        elif s.startswith("nameserver["):
            ns = s.split(":", 1)[1].strip()
            if ns not in cur["nameservers"]:
                cur["nameservers"].append(ns)
    if cur:
        resolvers.append(cur)
    return [r for r in resolvers if r["nameservers"] or r["domain"]]


def parse_linux_resolv_conf(raw: str) -> list[dict]:
    nameservers: list[str] = []
    search_domains: list[str] = []
    for line in raw.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        parts = s.split()
        if parts[0] == "nameserver" and len(parts) >= 2 and parts[1] not in nameservers:
            nameservers.append(parts[1])
        elif parts[0] in ("search", "domain") and len(parts) >= 2:
            for d in parts[1:]:
                if d not in search_domains:
                    search_domains.append(d)
    if not nameservers and not search_domains:
        return []
    return [{"id": 1, "domain": search_domains[0] if search_domains else None, "nameservers": nameservers}]


def parse_ifconfig_mtu(raw: str) -> dict[str, int]:
    mtus: dict[str, int] = {}
    cur_iface = None
    for line in raw.splitlines():
        m_if = re.match(r"^([A-Za-z0-9._-]+):.*\bmtu\s+(\d+)", line)
        if m_if:
            cur_iface = m_if.group(1)
            mtus[cur_iface] = int(m_if.group(2))
            continue
        if cur_iface and "mtu " in line:
            m_mtu = re.search(r"\bmtu\s+(\d+)", line)
            if m_mtu:
                mtus[cur_iface] = int(m_mtu.group(1))
    return mtus


def capture_snapshot() -> dict:
    system = platform.system().lower()
    routes = []
    dns = []
    mtus = {}

    if system == "darwin":
        if shutil.which("netstat"):
            rc, out = run_cmd(["netstat", "-rn"])
            if rc == 0:
                routes = parse_macos_netstat_routes(out)
        if shutil.which("scutil"):
            rc, out = run_cmd(["scutil", "--dns"])
            if rc == 0:
                dns = parse_macos_scutil_dns(out)
        if shutil.which("ifconfig"):
            rc, out = run_cmd(["ifconfig"])
            if rc == 0:
                mtus = parse_ifconfig_mtu(out)
    else:
        if shutil.which("ip"):
            rc, out = run_cmd(["ip", "-j", "route"])
            if rc == 0 and out.strip():
                try:
                    raw_routes = json.loads(out)
                    routes = [
                        {
                            "destination": r.get("dst", "unknown"),
                            "gateway": r.get("gateway", "direct"),
                            "flags": r.get("protocol", ""),
                            "interface": r.get("dev", ""),
                        }
                        for r in raw_routes
                    ]
                except json.JSONDecodeError:
                    routes = []
            rc_l, out_l = run_cmd(["ip", "-o", "link", "show"])
            if rc_l == 0:
                for line in out_l.splitlines():
                    m = re.match(r"^\d+:\s+([^:@]+).*?\bmtu\s+(\d+)", line)
                    if m:
                        mtus[m.group(1)] = int(m.group(2))
        resolv_path = Path("/etc/resolv.conf")
        if resolv_path.exists():
            dns = parse_linux_resolv_conf(resolv_path.read_text(encoding="utf-8", errors="ignore"))

    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "platform": system,
        "routes": routes,
        "dns": dns,
        "mtus": mtus,
    }
