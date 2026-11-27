"""Local network discovery: neighbor cache, ping sweeps, and passive mDNS."""

import ipaddress
import platform
import socket
import struct
import time

from .platform_info import command_output, has_command


MAX_SCAN_ADDRESSES = 65536
MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353


def validate_target(value):
    """Only allow private, loopback, or link-local ranges, up to /16 sized."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except (ValueError, AttributeError) as exc:
        raise ValueError("Enter a valid CIDR such as 192.168.1.0/24.") from exc
    if not (network.is_private or network.is_loopback or network.is_link_local):
        raise ValueError("Only private, loopback, or link-local ranges are allowed.")
    if network.num_addresses > MAX_SCAN_ADDRESSES:
        raise ValueError("Range is too large. Use /16 or smaller.")
    return network


def neighbors():
    system = platform.system()
    if system == "Windows":
        return command_output(["arp", "-a"])
    if system == "Linux":
        return command_output(["ip", "neigh", "show"])
    return "Neighbor cache is not supported on this platform."


def scan_network(target, timeout=120):
    """Ping sweep a validated local range with nmap (no port scanning)."""
    if not has_command("nmap"):
        return "nmap is not installed. Install it to use 'scan'."
    network = validate_target(target)
    args = ["nmap", "-sn", "-n", "-T3", "--max-retries", "1", str(network)]
    return command_output(args, timeout=timeout, limit=20000)


def parse_scan_hosts(output):
    marker = "Nmap scan report for "
    return [line.split(marker, 1)[1].strip() for line in output.splitlines() if marker in line]


def _decode_name(payload, offset):
    labels = []
    seen = set()
    for _ in range(64):
        if offset >= len(payload) or offset in seen:
            break
        seen.add(offset)
        length = payload[offset]
        if length == 0:
            break
        if length & 0xC0:
            if offset + 1 >= len(payload):
                break
            offset = ((length & 0x3F) << 8) | payload[offset + 1]
            continue
        offset += 1
        labels.append(payload[offset : offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels)


def _skip_name(payload, offset):
    """Return the byte offset just after an encoded DNS name."""
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0:
            return offset + 2
        offset += length + 1
    return offset


def parse_mdns_questions(payload):
    """Extract queried names from the question section of an mDNS datagram."""
    if len(payload) < 12:
        return []
    questions = struct.unpack_from("!H", payload, 4)[0]
    offset = 12
    names = []
    for _ in range(min(questions, 32)):
        name = _decode_name(payload, offset)
        if not name:
            break
        names.append(name.rstrip("."))
        # Move past the encoded name, then skip QTYPE and QCLASS.
        offset = _skip_name(payload, offset) + 4
        if offset > len(payload):
            break
    return names


def listen_mdns(duration):
    """Passively listen for mDNS questions; no packets are sent."""
    duration = max(1, min(int(duration), 60))
    seen = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", MDNS_PORT))
        membership = struct.pack("=4s4s", socket.inet_aton(MDNS_GROUP), socket.inet_aton("0.0.0.0"))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
    except OSError as exc:
        return [], f"Could not open the mDNS listener: {exc}"

    try:
        deadline = time.monotonic() + duration
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(min(1.0, remaining))
            try:
                payload, address = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                return [], f"mDNS listener stopped: {exc}"
            for name in parse_mdns_questions(payload):
                key = (address[0], name)
                seen[key] = seen.get(key, 0) + 1
    finally:
        sock.close()

    rows = [(ip, name, count) for (ip, name), count in sorted(seen.items())]
    return rows, ""


# Author: nastylex
