import unittest
from netpath_diff.collectors import parse_ifconfig_mtu, parse_macos_netstat_routes, parse_macos_scutil_dns
from netpath_diff.diff import diff_snapshots

NETSTAT_SAMPLE = """
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
192.168.1/24       link#12            UCS                   en0
"""

SCUTIL_SAMPLE = """
DNS configuration

resolver #1
  nameserver[0] : 1.1.1.1
  if_index : 12 (en0)

resolver #2
  domain   : corp.internal
  nameserver[0] : 10.64.0.1
"""

IFCONFIG_SAMPLE = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
"""


class NetpathDiffTests(unittest.TestCase):
    def test_parses_routes_dns_and_mtus(self):
        routes = parse_macos_netstat_routes(NETSTAT_SAMPLE)
        self.assertEqual(routes[0]["destination"], "default")
        self.assertEqual(routes[0]["interface"], "en0")

        dns = parse_macos_scutil_dns(SCUTIL_SAMPLE)
        self.assertEqual(len(dns), 2)
        self.assertEqual(dns[1]["domain"], "corp.internal")

        mtus = parse_ifconfig_mtu(IFCONFIG_SAMPLE)
        self.assertEqual(mtus["en0"], 1500)
        self.assertEqual(mtus["utun4"], 1280)

    def test_detects_vpn_gateway_mtu_and_dns_drift(self):
        before = {
            "routes": [{"destination": "default", "gateway": "192.168.1.1", "interface": "en0"}],
            "dns": [{"domain": None, "nameservers": ["1.1.1.1"]}],
            "mtus": {"en0": 1500},
        }
        after = {
            "routes": [{"destination": "default", "gateway": "link#21", "interface": "utun4"}],
            "dns": [{"domain": None, "nameservers": ["10.64.0.1"]}],
            "mtus": {"en0": 1500, "utun4": 1280},
        }
        report = diff_snapshots(before, after)
        self.assertTrue(report["has_drift"])
        self.assertTrue(report["default_gateway_changed"])
        self.assertIn("utun4", report["mtu_changes"])
        self.assertIn("__global__", report["dns_changes"])


if __name__ == "__main__":
    unittest.main()
