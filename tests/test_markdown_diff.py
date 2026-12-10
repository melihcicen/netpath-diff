import unittest
from netpath_diff.diff import detect_tunnel_mtu_mismatches, format_markdown_diff


class MarkdownAndMtuTests(unittest.TestCase):
    def test_flags_tunnel_mtu_not_below_physical_mtu(self):
        warnings = detect_tunnel_mtu_mismatches({"en0": 1400, "wg0": 1420})
        self.assertEqual(len(warnings), 1)
        self.assertIn("wg0", warnings[0])

    def test_formats_markdown_report(self):
        md = format_markdown_diff(
            {
                "has_drift": True,
                "default_gateway_changed": True,
                "default_routes_before": [("en0", "192.168.1.1")],
                "default_routes_after": [("utun4", "link#21")],
                "mtu_changes": {},
                "mtu_warnings": [],
                "dns_changes": {},
                "added_routes": [],
                "removed_routes": [],
            }
        )
        self.assertIn("### Network Drift Report", md)
        self.assertIn("Default route changed", md)


if __name__ == "__main__":
    unittest.main()
