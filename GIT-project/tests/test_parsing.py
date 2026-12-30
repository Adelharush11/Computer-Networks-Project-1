"""Parsing tests use fixed sample text, so they pass with or without Internet."""
import subprocess
import unittest
from unittest import mock

from network_explorer import discovery, probes
from network_explorer.report import summarize

MAC_PING_OK = """PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=59 time=6.944 ms
64 bytes from 1.1.1.1: icmp_seq=1 ttl=59 time=8.478 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=59 time=6.669 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=59 time=6.266 ms

--- 1.1.1.1 ping statistics ---
4 packets transmitted, 4 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 6.266/7.089/8.478/0.837 ms
"""

MAC_PING_ALL_LOST = """PING 1.1.1.1 (1.1.1.1): 56 data bytes
Request timeout for icmp_seq 0
Request timeout for icmp_seq 1
Request timeout for icmp_seq 2

--- 1.1.1.1 ping statistics ---
4 packets transmitted, 0 packets received, 100.0% packet loss
"""

WINDOWS_PING_PARTIAL = """Pinging 1.1.1.1 with 32 bytes of data:
Reply from 1.1.1.1: bytes=32 time=12ms TTL=57
Request timed out.
Reply from 1.1.1.1: bytes=32 time<1ms TTL=57
Reply from 1.1.1.1: bytes=32 time=14ms TTL=57

Ping statistics for 1.1.1.1:
    Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),
"""

MAC_TRACEROUTE = """ 1  10.100.102.1  4.863 ms
 2  212.143.22.23  7.959 ms
 3  *
 4  207.232.10.115  5.929 ms
 5  1.1.1.1  6.967 ms
"""

WINDOWS_TRACERT = """Tracing route to example.com [93.184.215.14]
over a maximum of 12 hops:

  1    <1 ms    <1 ms     1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    10 ms     9 ms    11 ms  93.184.215.14

Trace complete.
"""

MAC_IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 10.100.102.8 netmask 0xffffff00 broadcast 10.100.102.255
"""

MAC_ROUTE = """   route to: default
destination: default
    gateway: 10.100.102.1
  interface: en0
"""

WINDOWS_IPCONFIG = """Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 192.168.1.20
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%12
                                       192.168.1.1
"""


class PingParsingTests(unittest.TestCase):
    def test_mac_ping_success(self):
        parsed = probes.parse_ping_output(MAC_PING_OK)
        self.assertEqual(parsed["rtt_ms"], [6.944, 8.478, 6.669, 6.266])
        self.assertEqual(parsed["packet_loss_pct"], 0.0)
        self.assertEqual(parsed["rtt_min_ms"], 6.266)
        self.assertEqual(parsed["rtt_max_ms"], 8.478)
        self.assertAlmostEqual(parsed["rtt_avg_ms"], 7.089, places=3)

    def test_mac_ping_all_lost(self):
        parsed = probes.parse_ping_output(MAC_PING_ALL_LOST)
        self.assertEqual(parsed["rtt_ms"], [])
        self.assertEqual(parsed["packet_loss_pct"], 100.0)
        self.assertIsNone(parsed["rtt_avg_ms"])

    def test_windows_ping_partial_loss(self):
        parsed = probes.parse_ping_output(WINDOWS_PING_PARTIAL)
        self.assertEqual(parsed["rtt_ms"], [12.0, 1.0, 14.0])
        self.assertEqual(parsed["packet_loss_pct"], 25.0)
        self.assertEqual(parsed["packets_sent"], 4)
        self.assertEqual(parsed["packets_received"], 3)

    def test_empty_or_malformed_output_does_not_crash(self):
        parsed = probes.parse_ping_output("garbage text without numbers")
        self.assertEqual(parsed["rtt_ms"], [])
        self.assertIsNone(parsed["packet_loss_pct"])

    def test_missing_ping_command_is_handled(self):
        with mock.patch("subprocess.run", side_effect=FileNotFoundError("ping not found")):
            result = probes.ping("1.1.1.1")
        self.assertEqual(result["rtt_ms"], [])
        self.assertIn("ping not found", result["error"])

    def test_ping_timeout_is_handled(self):
        with mock.patch("subprocess.run",
                        side_effect=subprocess.TimeoutExpired(cmd="ping", timeout=25)):
            result = probes.ping("1.1.1.1")
        self.assertIsNone(result["packet_loss_pct"])

    def test_count_limit_is_kept(self):
        with self.assertRaises(ValueError):
            probes.ping("1.1.1.1", count=5)


class TracerouteParsingTests(unittest.TestCase):
    def test_mac_traceroute_with_timeout_hop(self):
        hops = probes.parse_traceroute_output(MAC_TRACEROUTE)
        self.assertEqual([hop["hop"] for hop in hops], [1, 2, 3, 4, 5])
        self.assertEqual(hops[0], {"hop": 1, "address": "10.100.102.1",
                                   "rtt_ms": [4.863], "timeout": False})
        self.assertEqual(hops[2], {"hop": 3, "address": None, "rtt_ms": [], "timeout": True})
        self.assertEqual(hops[-1]["address"], "1.1.1.1")

    def test_windows_tracert(self):
        hops = probes.parse_traceroute_output(WINDOWS_TRACERT)
        self.assertEqual(len(hops), 3)
        self.assertEqual(hops[0]["address"], "192.168.1.1")
        self.assertEqual(hops[0]["rtt_ms"], [1.0, 1.0, 1.0])
        self.assertTrue(hops[1]["timeout"])
        self.assertEqual(hops[2]["address"], "93.184.215.14")

    def test_empty_traceroute_output(self):
        self.assertEqual(probes.parse_traceroute_output(""), [])

    def test_disallowed_traceroute_target(self):
        with self.assertRaises(ValueError):
            probes.traceroute("8.8.8.8")


class DiscoveryParsingTests(unittest.TestCase):
    def test_mac_netmask_hex_to_dotted(self):
        self.assertEqual(discovery.parse_ifconfig_netmask(MAC_IFCONFIG, "10.100.102.8"),
                         "255.255.255.0")

    def test_netmask_unknown_ip_returns_none(self):
        self.assertIsNone(discovery.parse_ifconfig_netmask(MAC_IFCONFIG, "1.2.3.4"))

    def test_mac_route_gateway_and_interface(self):
        self.assertEqual(discovery.parse_route_gateway(MAC_ROUTE), "10.100.102.1")
        self.assertEqual(discovery.parse_route_interface(MAC_ROUTE), "en0")

    def test_windows_ipconfig(self):
        info = discovery.parse_windows_ipconfig(WINDOWS_IPCONFIG, "192.168.1.20")
        self.assertEqual(info, {"subnet_mask": "255.255.255.0",
                                "default_gateway": "192.168.1.1"})

    def test_host_summary_never_crashes_without_commands(self):
        with mock.patch("subprocess.run", side_effect=FileNotFoundError):
            host = discovery.host_summary()
        self.assertIn("ipv4", host)
        self.assertIsNone(host["default_gateway"])
        self.assertNotEqual(host["ipv4"], "127.0.0.1")


class SummaryTests(unittest.TestCase):
    def test_summary_reports_failures(self):
        data = {
            "host": {"ipv4": "10.100.102.8", "subnet_mask": None, "default_gateway": None},
            "measurements": {
                "ping": [{"target": "example.com", "rtt_ms": [], "packet_loss_pct": None,
                          "error": "ping: cannot resolve example.com: Unknown host"}],
                "traceroute": {"target": "example.com", "hops": [], "error": ""},
            },
            "delay_models": {"nodal_s": None},
        }
        text = summarize(data)
        self.assertIn("Could not determine: subnet_mask, default_gateway", text)
        self.assertIn("no replies", text)
        self.assertIn("cannot resolve", text)
        self.assertIn("no hops parsed", text)

    def test_summary_uses_measured_values(self):
        data = {
            "host": {"ipv4": "10.100.102.8", "subnet_mask": "255.255.255.0",
                     "default_gateway": "10.100.102.1"},
            "measurements": {
                "ping": [{"target": "1.1.1.1", **probes.parse_ping_output(MAC_PING_OK)}],
                "traceroute": {"target": "1.1.1.1",
                               "hops": probes.parse_traceroute_output(MAC_TRACEROUTE)},
            },
            "delay_models": {"processing_s": 0.0005, "queueing_s": 0.001,
                             "transmission_s": 0.0012, "propagation_s": 0.0005,
                             "nodal_s": 0.0032},
        }
        text = summarize(data)
        self.assertIn("6.266/7.089/8.478 ms", text)
        self.assertIn("5 hops", text)
        self.assertIn("No reply from hop(s) 3", text)
        self.assertIn("3.2 ms", text)


if __name__ == "__main__":
    unittest.main()
