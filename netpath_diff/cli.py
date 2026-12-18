"""CLI entrypoint for netpath-diff."""

import argparse
import json
import sys
from pathlib import Path
from .collectors import capture_snapshot
from .diff import diff_snapshots, format_markdown_diff
from .probe import probe_endpoint, summarize


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture and diff host routes, MTUs, and split-DNS state.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Capture current network state to JSON")
    p_snap.add_argument("--out", help="Write snapshot JSON to file instead of stdout")

    p_diff = sub.add_parser("diff", help="Compare baseline and current snapshot JSON files")
    p_diff.add_argument("baseline", help="Path to baseline snapshot JSON")
    p_diff.add_argument("current", help="Path to current snapshot JSON")
    p_diff.add_argument("--json", action="store_true", help="Print structured diff JSON")
    p_diff.add_argument("--markdown", action="store_true", help="Print Markdown summary")

    p_probe = sub.add_parser("probe", help="Measure TCP/TLS reachability for host:port targets")
    p_probe.add_argument("targets", nargs="+", help="Endpoints formatted as host:port")
    p_probe.add_argument("--tls", action="store_true", help="Perform TLS handshake timing")
    p_probe.add_argument("--timeout", type=float, default=3.0, help="Per-endpoint timeout in seconds")

    p_probe.add_argument("--count", type=int, default=1, help="Probes per target; above 1 reports loss and jitter")

    args = parser.parse_args(argv)

    if args.cmd == "snapshot":
        snap = capture_snapshot()
        rendered = json.dumps(snap, indent=2)
        if args.out:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0

    if args.cmd == "probe":
        results = []
        for target in args.targets:
            runs = [probe_endpoint(target, timeout=args.timeout, check_tls=args.tls) for _ in range(max(1, args.count))]
            results.append(runs[0] if len(runs) == 1 else summarize(runs))
        print(json.dumps(results, indent=2))
        return 0 if all(r["ok"] for r in results) else 1

    base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    curr = json.loads(Path(args.current).read_text(encoding="utf-8"))
    report = diff_snapshots(base, curr)

    if args.json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        print(format_markdown_diff(report))
    else:
        if not report["has_drift"]:
            print("No routing, MTU, or DNS drift detected.")
        else:
            if report["default_gateway_changed"]:
                print(f"! Default route shifted: {report['default_routes_before']} -> {report['default_routes_after']}")
            for iface, chg in report["mtu_changes"].items():
                print(f"! MTU changed on {iface}: {chg['before']} -> {chg['after']}")
            for warn in report["mtu_warnings"]:
                print(f"! {warn}")
            for dom, chg in report["dns_changes"].items():
                print(f"! DNS changed ({dom}): {chg['before']} -> {chg['after']}")
            if report["added_routes"]:
                print(f"+ Added routes: {len(report['added_routes'])}")
            if report["removed_routes"]:
                print(f"- Removed routes: {len(report['removed_routes'])}")

    return 1 if report["has_drift"] else 0


if __name__ == "__main__":
    sys.exit(main())
