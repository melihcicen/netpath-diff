import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from netpath_diff.cli import main
from netpath_diff.diff import diff_snapshots, format_markdown_diff, route_label, route_lines

BASE = {"routes": [{"destination": "default", "gateway": "192.168.1.1", "interface": "en0"}], "mtus": {}, "dns": []}
VPN = {
    "routes": BASE["routes"] + [
        {"destination": "10.0.0.0/8", "gateway": "10.8.0.1", "interface": "utun3"},
        {"destination": "172.16.0.0/12", "gateway": "", "interface": "utun3"},
    ],
    "mtus": {},
    "dns": [],
}


class RouteListingTests(unittest.TestCase):
    def test_route_label_names_gateway_and_interface(self):
        self.assertEqual(route_label(VPN["routes"][1]), "10.0.0.0/8 via 10.8.0.1 dev utun3")
        self.assertEqual(route_label(VPN["routes"][2]), "172.16.0.0/12 via link dev utun3")

    def test_route_lines_caps_long_lists(self):
        routes = [{"destination": f"10.{i}.0.0/16", "gateway": "10.8.0.1", "interface": "utun3"} for i in range(13)]
        lines = route_lines(routes, limit=10)
        self.assertEqual(len(lines), 11)
        self.assertEqual(lines[-1], "and 3 more")

    def test_markdown_lists_added_routes(self):
        md = format_markdown_diff(diff_snapshots(BASE, VPN))
        self.assertIn("- **Routes added:** `2`", md)
        self.assertIn("  - `10.0.0.0/8 via 10.8.0.1 dev utun3`", md)
        self.assertNotIn("Routes removed", md)

    def test_cli_text_output_lists_each_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, curr = Path(tmp, "base.json"), Path(tmp, "curr.json")
            base.write_text(json.dumps(VPN))
            curr.write_text(json.dumps(BASE))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["diff", str(base), str(curr)])
        self.assertEqual(code, 1)
        self.assertIn("- route 10.0.0.0/8 via 10.8.0.1 dev utun3", out.getvalue())
        self.assertIn("- route 172.16.0.0/12 via link dev utun3", out.getvalue())


if __name__ == "__main__":
    unittest.main()
