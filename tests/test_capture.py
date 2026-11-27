import tempfile
import unittest
from pathlib import Path

from sentinel.capture import parse_duration_args, parse_sniff_args, resolve_pcap


class CaptureTests(unittest.TestCase):
    def test_sniff_defaults(self):
        self.assertEqual(parse_sniff_args([]), ("any", 10, 200, ""))

    def test_sniff_filter_joining(self):
        self.assertEqual(
            parse_sniff_args(["eth0", "5", "tcp", "port", "443"]),
            ("eth0", 5, 200, "tcp port 443"),
        )

    def test_invalid_duration_rejected(self):
        for args in (["eth0", "0"], ["eth0", "61"], ["eth0", "abc"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                parse_sniff_args(args)

    def test_duration_args(self):
        self.assertEqual(parse_duration_args([]), 10)
        self.assertEqual(parse_duration_args(["3"]), 3)
        with self.assertRaises(ValueError):
            parse_duration_args(["999"])

    def test_resolve_pcap_rejects_other_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes.txt"
            path.write_text("not a capture", encoding="utf-8")
            with self.assertRaises(ValueError):
                resolve_pcap(str(path))

    def test_resolve_pcap_accepts_absolute_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcap"
            path.write_bytes(b"")
            self.assertEqual(resolve_pcap(str(path)), path.resolve())


if __name__ == "__main__":
    unittest.main()

# Author: nastylex
