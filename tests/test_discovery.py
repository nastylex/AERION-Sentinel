import struct
import unittest

from sentinel.discovery import parse_mdns_questions, parse_scan_hosts, validate_target


class DiscoveryTests(unittest.TestCase):
    def test_private_targets_accepted(self):
        self.assertEqual(str(validate_target("192.168.1.0/24")), "192.168.1.0/24")
        self.assertEqual(str(validate_target("10.0.0.5")), "10.0.0.5/32")

    def test_public_targets_rejected(self):
        for target in ("8.8.8.0/24", "1.1.1.1", "not-an-ip"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                validate_target(target)

    def test_oversized_range_rejected(self):
        with self.assertRaises(ValueError):
            validate_target("10.0.0.0/8")

    def test_parse_scan_hosts(self):
        output = "Starting Nmap\nNmap scan report for 192.168.1.5\nHost is up.\n"
        self.assertEqual(parse_scan_hosts(output), ["192.168.1.5"])

    def test_parse_mdns_questions(self):
        header = struct.pack("!HHHHHH", 0, 0, 2, 0, 0, 0)
        question = b"\x07printer\x05local\x00" + struct.pack("!HH", 1, 1)
        pointer = b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        self.assertEqual(parse_mdns_questions(header + question + pointer), ["printer.local", "printer.local"])

    def test_short_datagram_ignored(self):
        self.assertEqual(parse_mdns_questions(b"\x00"), [])


if __name__ == "__main__":
    unittest.main()

# Author: nastylex
