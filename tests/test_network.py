"""Network table parsing, IOC matching and monitor de-duplication."""

from __future__ import annotations

import unittest

from aegis import network

WINDOWS_NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234
  TCP    192.168.1.5:52344      203.0.113.7:443        ESTABLISHED     5678
  TCP    [::1]:49670            [::1]:49671            ESTABLISHED     9012
  UDP    0.0.0.0:5353           *:*                                    3456
"""

SS_OUTPUT = """
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   ESTAB  0      0      192.168.1.5:52344   203.0.113.7:443   users:(("curl",pid=5678,fd=3))
udp   UNCONN 0      0      0.0.0.0:5353        0.0.0.0:*         users:(("svc",pid=3456,fd=5))
"""


class NetworkParsingTests(unittest.TestCase):
    def test_parse_endpoint(self) -> None:
        self.assertEqual(network.parse_endpoint("1.2.3.4:443"), ("1.2.3.4", 443))
        self.assertEqual(network.parse_endpoint("[::1]:80"), ("::1", 80))
        self.assertEqual(network.parse_endpoint("*:*"), ("", 0))
        self.assertEqual(network.parse_endpoint("0.0.0.0:*"), ("", 0))
        self.assertEqual(network.parse_endpoint("host"), ("host", 0))

    def test_windows_netstat(self) -> None:
        rows = network.parse_windows_netstat(WINDOWS_NETSTAT)
        self.assertEqual(len(rows), 4)
        tcp = [row for row in rows if row["proto"] == "tcp"]
        self.assertEqual(tcp[1]["remote_host"], "203.0.113.7")
        self.assertEqual(tcp[1]["remote_port"], 443)
        self.assertEqual(tcp[1]["pid"], 5678)
        self.assertEqual(tcp[1]["state"], "ESTABLISHED")
        udp = [row for row in rows if row["proto"] == "udp"]
        self.assertEqual(udp[0]["pid"], 3456)
        self.assertEqual(udp[0]["state"], "")

    def test_ss_output(self) -> None:
        rows = network.parse_ss(SS_OUTPUT)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["remote_host"], "203.0.113.7")
        self.assertEqual(rows[0]["pid"], 5678)
        self.assertEqual(rows[1]["remote_port"], 0)

    def test_auto_detect(self) -> None:
        self.assertEqual(len(network.parse_netstat(WINDOWS_NETSTAT)), 4)
        self.assertEqual(len(network.parse_netstat(SS_OUTPUT)), 2)

    def test_public_host(self) -> None:
        self.assertTrue(network.is_public_host("8.8.8.8"))
        self.assertFalse(network.is_public_host("192.168.1.1"))
        self.assertFalse(network.is_public_host("127.0.0.1"))
        self.assertFalse(network.is_public_host("::1"))
        self.assertFalse(network.is_public_host("not-an-ip"))


class NetworkMatchTests(unittest.TestCase):
    def test_evaluate_connections(self) -> None:
        rows = network.parse_windows_netstat(WINDOWS_NETSTAT)
        matches = [
            {
                "kind": "ip",
                "value": "203.0.113.7",
                "source": "feodo",
                "note": "TestBot port 443",
            }
        ]
        findings = network.evaluate_connections(rows, matches)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["rule_id"], "NET-C2-CONNECTION")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("203.0.113.7:443", finding["evidence"])
        self.assertEqual(finding["pid"], 5678)

    def test_evaluate_deduplicates(self) -> None:
        rows = [
            {"remote_host": "203.0.113.7", "remote_port": 443, "pid": 1},
            {"remote_host": "203.0.113.7", "remote_port": 443, "pid": 1},
        ]
        matches = [{"kind": "ip", "value": "203.0.113.7", "source": "feed"}]
        self.assertEqual(len(network.evaluate_connections(rows, matches)), 1)

    def test_scan_network_with_fake_storage(self) -> None:
        class Storage:
            def match_iocs(self, iocs):
                self.requested = iocs
                return [
                    {"kind": "ip", "value": "203.0.113.7", "source": "feodo"}
                ]

        rows = network.parse_windows_netstat(WINDOWS_NETSTAT)
        report = network.scan_network(Storage(), connections=rows)
        self.assertEqual(report["verdict"], "suspicious")
        self.assertEqual(report["score"], 65)
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn("203.0.113.7", report["findings"][0]["evidence"])

    def test_scan_network_clean(self) -> None:
        class Storage:
            def match_iocs(self, iocs):
                return []

        rows = network.parse_windows_netstat(WINDOWS_NETSTAT)
        report = network.scan_network(Storage(), connections=rows)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["findings"], [])

    def test_monitor_deduplicates(self) -> None:
        class Storage:
            def match_iocs(self, iocs):
                return [
                    {"kind": "ip", "value": "203.0.113.7", "source": "feodo"}
                ]

        rows = network.parse_windows_netstat(WINDOWS_NETSTAT)
        monitor = network.NetworkMonitor(Storage(), collector=lambda: rows)
        self.assertEqual(len(monitor.poll_once()), 1)
        self.assertEqual(len(monitor.poll_once()), 0)
        self.assertEqual(monitor.stats()["findings"], 1)


if __name__ == "__main__":
    unittest.main()
