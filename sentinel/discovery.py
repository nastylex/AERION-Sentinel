import platform
from .platform_info import command_output



def neighbors():
    system = platform.system()
    if system == "Windows":
        return command_output(["arp", "-a"])
    if system == "Linux":
        return command_output(["ip", "neigh", "show"])
    return "Neighbor cache is not supported on this platform."


# Author: nastylex
