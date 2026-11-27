"""Opt-in packet capture and offline pcap analysis.

All operations are local: capture files are written under ``data/captures`` and
never transmitted. No packets are injected, modified, or relayed.
"""

from datetime import datetime, timezone
from pathlib import Path

from .database import DATA_DIR
from .platform_info import command_output, has_command, is_privileged


CAPTURE_DIR = DATA_DIR / "captures"
PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}
DEFAULT_DURATION = 10
MAX_DURATION = 60
DEFAULT_PACKET_COUNT = 200
MAX_PACKET_COUNT = 5000


def parse_sniff_args(args):
    """Parse ``[interface] [duration] [bpf filter]`` into validated values."""
    interface = args[0] if args else "any"
    duration = DEFAULT_DURATION
    count = DEFAULT_PACKET_COUNT
    bpf_filter = ""

    if len(args) > 1:
        try:
            duration = int(args[1])
        except ValueError as exc:
            raise ValueError("Duration must be a whole number of seconds.") from exc
    if not 1 <= duration <= MAX_DURATION:
        raise ValueError(f"Duration must be between 1 and {MAX_DURATION} seconds.")
    if len(args) > 2:
        bpf_filter = " ".join(args[2:]).strip()

    return interface, duration, count, bpf_filter


def parse_duration_args(args, default=10, maximum=60):
    if not args:
        return default
    try:
        duration = int(args[0])
    except ValueError as exc:
        raise ValueError("Duration must be a whole number of seconds.") from exc
    if not 1 <= duration <= maximum:
        raise ValueError(f"Duration must be between 1 and {maximum} seconds.")
    return duration


def capture_tool():
    """Prefer tshark (better summaries), fall back to tcpdump."""
    for name in ("tshark", "tcpdump"):
        if has_command(name):
            return name
    return None


def capture_readiness():
    """Return (tool, message); message is non-empty when capture cannot run."""
    tool = capture_tool()
    if not tool:
        return None, "No capture tool found. Install tshark or tcpdump."
    if not is_privileged():
        return tool, (
            "Raw capture needs elevated privileges. On Linux/Kali run with sudo "
            "(or grant CAP_NET_RAW/CAP_NET_ADMIN); on Windows install Npcap as admin."
        )
    return tool, ""


def start_capture(interface, duration, count, bpf_filter=""):
    """Capture up to ``count`` packets for ``duration`` seconds into a local pcap."""
    tool, message = capture_readiness()
    if message:
        return message, None

    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = CAPTURE_DIR / f"capture-{stamp}.pcap"

    if tool == "tshark":
        args = ["tshark", "-i", interface, "-n", "-a", f"duration:{duration}", "-c", str(count)]
        if bpf_filter:
            args.extend(["-f", bpf_filter])
        args.extend(["-w", str(path), "-q"])
    else:
        args = ["tcpdump", "-i", interface, "-nn", "-c", str(count)]
        if bpf_filter:
            args.append(bpf_filter)
        args.extend(["-w", str(path)])

    result = command_output(args, timeout=duration + 15, limit=4000)
    if not path.exists() or path.stat().st_size == 0:
        path.unlink(missing_ok=True)
        return f"Capture produced no data. Details: {result}", None
    return f"Captured {path.stat().st_size} bytes with {tool} from {interface}.", path


def resolve_pcap(value):
    """Resolve a capture filename, allowing names inside data/captures or absolute paths."""
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = CAPTURE_DIR / candidate
    path = candidate.resolve()
    if path.suffix.lower() not in PCAP_SUFFIXES:
        raise ValueError("Expected a .pcap, .pcapng, or .cap file.")
    if not path.is_file():
        raise ValueError(f"Capture file not found: {path}")
    return path


def summarize(path):
    """Return protocol hierarchy and IPv4 conversation statistics for a pcap."""
    path = Path(path)
    if not has_command("tshark"):
        return "Install tshark to generate capture summaries."
    sections = []
    for topic, label in (("io,phs", "Protocol Hierarchy"), ("conv,ip", "IPv4 Conversations")):
        output = command_output(
            ["tshark", "-r", str(path), "-q", "-z", topic], timeout=30, limit=8000
        )
        sections.append(f"[{label}]\n{output}")
    return "\n\n".join(sections)


def list_captures():
    if not CAPTURE_DIR.exists():
        return []
    rows = []
    for path in sorted(CAPTURE_DIR.iterdir(), key=lambda item: item.stat().st_mtime, reverse=True):
        if path.is_file() and path.suffix.lower() in PCAP_SUFFIXES:
            stamp = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            rows.append((path.name, f"{path.stat().st_size / 1024:.1f} KB", stamp))
    return rows[:25]


# Author: nastylex
