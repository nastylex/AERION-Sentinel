import unittest

from sentinel.monitor import format_bytes


class MonitorTests(unittest.TestCase):
    def test_byte_format(self):
        self.assertEqual(format_bytes(0), "0.0 B")
        self.assertEqual(format_bytes(1024), "1.0 KB")
        self.assertEqual(format_bytes(1024 * 1024), "1.0 MB")

    def test_large_byte_format(self):
        self.assertEqual(format_bytes(1024**3), "1.0 GB")
        self.assertEqual(format_bytes(1024**4), "1.0 TB")


if __name__ == "__main__":
    unittest.main()

# Author: nastylex
