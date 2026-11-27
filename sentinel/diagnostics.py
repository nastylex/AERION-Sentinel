import platform
import socket
import subprocess

import psutil

from .platform_info import command_output


def network_info():
    hostname = socket.gethostname()
    addresses = []
    for name, items in psutil.net_if_addrs().items():
        for item in items:
            if item.family == socket.AF_INET and not item.address.startswith("127."):
                addresses.append(f"{name}: {item.address} / {item.netmask or 'unknown mask'}")
    if platform.system() == "Windows":
        details = command_output(["ipconfig"])
    else:
        details = command_output(["ip", "route"])
    return hostname, addresses, details



def routes():
    if platform.system() == "Windows":
        return command_output(["route", "print"])
    return command_output(["ip", "route", "show"])



def wifi_status():
    system = platform.system()
    if system == "Windows":
        return command_output(["netsh", "wlan", "show", "interfaces"])
    if system == "Linux":
        return command_output(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"])
    return "Wi-Fi details are not supported on this platform."


# Author: nastylex
