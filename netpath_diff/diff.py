"""Semantic drift calculator and tunnel MTU anomaly checks."""


def _default_routes(snapshot: dict) -> list[tuple[str, str]]:
    out = []
    for r in snapshot.get("routes", []):
        if r.get("destination") in ("default", "0.0.0.0/0", "::/0"):
            out.append((r.get("interface", ""), r.get("gateway", "")))
    return sorted(set(out))


def _dns_map(snapshot: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for entry in snapshot.get("dns", []):
        key = entry.get("domain") or "__global__"
        out[key] = sorted(set(entry.get("nameservers", [])))
    return out


MAX_LISTED_ROUTES = 10


def route_label(route: dict) -> str:
    gateway = route.get("gateway") or "link"
    return f"{route.get('destination')} via {gateway} dev {route.get('interface') or '?'}"


def route_lines(routes: list[dict], limit: int = MAX_LISTED_ROUTES) -> list[str]:
    """Readable labels for the first `limit` routes, plus a count of the rest."""
    lines = [route_label(r) for r in routes[:limit]]
    if len(routes) > limit:
        lines.append(f"and {len(routes) - limit} more")
    return lines


def detect_tunnel_mtu_mismatches(mtus: dict[str, int]) -> list[str]:
    warnings: list[str] = []
    phys = [v for k, v in mtus.items() if k.startswith(("en", "eth", "wlan")) and v > 0]
    base_mtu = min(phys) if phys else 1500
    for iface, mtu in sorted(mtus.items()):
        if iface.startswith(("utun", "wg", "tun")) and mtu >= base_mtu:
            warnings.append(f"tunnel {iface} mtu {mtu} >= physical link mtu {base_mtu} (fragmentation risk)")
    return warnings


def diff_snapshots(baseline: dict, current: dict) -> dict:
    base_defs = _default_routes(baseline)
    curr_defs = _default_routes(current)

    base_mtus = baseline.get("mtus", {})
    curr_mtus = current.get("mtus", {})
    mtu_changes = {}
    for iface in sorted(set(base_mtus) | set(curr_mtus)):
        if base_mtus.get(iface) != curr_mtus.get(iface):
            mtu_changes[iface] = {"before": base_mtus.get(iface), "after": curr_mtus.get(iface)}

    base_dns = _dns_map(baseline)
    curr_dns = _dns_map(current)
    dns_changes = {}
    for dom in sorted(set(base_dns) | set(curr_dns)):
        if base_dns.get(dom) != curr_dns.get(dom):
            dns_changes[dom] = {"before": base_dns.get(dom, []), "after": curr_dns.get(dom, [])}

    base_route_set = {(r.get("destination"), r.get("gateway"), r.get("interface")) for r in baseline.get("routes", [])}
    curr_route_set = {(r.get("destination"), r.get("gateway"), r.get("interface")) for r in current.get("routes", [])}

    added_routes = [
        {"destination": d, "gateway": g, "interface": i}
        for d, g, i in sorted(curr_route_set - base_route_set)
    ]
    removed_routes = [
        {"destination": d, "gateway": g, "interface": i}
        for d, g, i in sorted(base_route_set - curr_route_set)
    ]

    mtu_warnings = detect_tunnel_mtu_mismatches(curr_mtus)
    default_changed = base_defs != curr_defs
    has_drift = bool(default_changed or mtu_changes or dns_changes or added_routes or removed_routes or mtu_warnings)
    return {
        "has_drift": has_drift,
        "default_gateway_changed": default_changed,
        "default_routes_before": base_defs,
        "default_routes_after": curr_defs,
        "mtu_changes": mtu_changes,
        "mtu_warnings": mtu_warnings,
        "dns_changes": dns_changes,
        "added_routes": added_routes,
        "removed_routes": removed_routes,
    }


def format_markdown_diff(report: dict) -> str:
    if not report.get("has_drift"):
        return "### Network Drift Check\n\nNo routing, MTU, or DNS drift detected.\n"
    lines = ["### Network Drift Report", ""]
    if report.get("default_gateway_changed"):
        lines.append(f"- **Default route changed:** `{report['default_routes_before']}` -> `{report['default_routes_after']}`")
    for iface, chg in report.get("mtu_changes", {}).items():
        lines.append(f"- **MTU `{iface}`:** `{chg['before']}` -> `{chg['after']}`")
    for warn in report.get("mtu_warnings", []):
        lines.append(f"- **MTU Warning:** {warn}")
    for dom, chg in report.get("dns_changes", {}).items():
        lines.append(f"- **DNS `{dom}`:** `{chg['before']}` -> `{chg['after']}`")
    for key, title in (("added_routes", "Routes added"), ("removed_routes", "Routes removed")):
        routes = report.get(key) or []
        if routes:
            lines.append(f"- **{title}:** `{len(routes)}`")
            labels = route_lines(routes)
            lines.extend(f"  - `{label}`" for label in labels[:MAX_LISTED_ROUTES])
            lines.extend(f"  - {label}" for label in labels[MAX_LISTED_ROUTES:])
    return "\n".join(lines) + "\n"
