import socket
import threading
import unittest
from netpath_diff.probe import parse_target, probe_endpoint


class ProbeTests(unittest.TestCase):
    def test_parse_target_handles_ipv4_and_ipv6(self):
        self.assertEqual(parse_target("example.com:443"), ("example.com", 443))
        self.assertEqual(parse_target("[::1]:8443"), ("::1", 8443))

    def test_probe_connects_to_local_ephemeral_listener(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        t = threading.Thread(target=lambda: srv.accept()[0].close(), daemon=True)
        t.start()
        res = probe_endpoint(f"127.0.0.1:{port}", timeout=2.0)
        srv.close()
        self.assertTrue(res["ok"])
        self.assertIsNotNone(res["tcp_ms"])


if __name__ == "__main__":
    unittest.main()
