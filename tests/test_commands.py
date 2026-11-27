import unittest
from unittest.mock import patch

from sentinel.commands import COMMANDS, _dispatch, run_once


class CommandTests(unittest.TestCase):
    def test_risky_commands_require_confirmation(self):
        for name in ("sniff", "scan", "mdns"):
            self.assertTrue(COMMANDS[name].confirm)

    def test_one_shot_risky_command_blocked_without_authorization(self):
        with patch("sentinel.commands.log_event"), patch("sentinel.commands.console.print"):
            self.assertEqual(run_once("scan 192.168.1.0/24"), 2)

    def test_quoted_arguments_parsed(self):
        command, args = _dispatch('sniff eth0 3 "tcp port 443"', authorized=True)
        self.assertIs(command, COMMANDS["sniff"])
        self.assertEqual(args, ["eth0", "3", "tcp port 443"])


if __name__ == "__main__":
    unittest.main()

# Author: nastylex
