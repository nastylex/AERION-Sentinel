import psutil
from rich import box
from rich.table import Table

from . import __version__
from . import diagnostics, discovery, monitor
from .database import log_event, recent_events
from .display import block, console, table
from .platform_info import system_summary



HELP = [
    ("help", "Show command list"),
    ("about", "Project overview"),
    ("status", "System and interface status"),
    ("interfaces", "List network interfaces and IP addresses"),
    ("netinfo", "Local addresses and routing overview"),
    ("routes", "Show system routing table"),
    ("wifi", "Show wireless connection details when available"),
    ("traffic", "Show network byte and packet counters"),
    ("neighbors", "Read the operating system neighbor cache"),
    ("history", "Show recent Sentinel events"),
    ("clear", "Clear screen"),
    (("exit", "quit"), "Exit Sentinel"),
]



def show_help():
    table("Sentinel Commands", ["Command", "Description"], [("exit / quit" if isinstance(c, tuple) else c, d) for c, d in HELP])


def show_status():
    rows = list(system_summary().items())
    rows.extend([("Interfaces", len(psutil.net_if_stats())), ("Active interfaces", sum(1 for item in psutil.net_if_stats().values() if item.isup))])
    table("System Status", ["Property", "Value"], rows)


def show_interfaces():
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    rows = []
    for name, info in stats.items():
        ips = ", ".join(a.address for a in addrs.get(name, []) if a.family.name in ("AF_INET", "AF_INET6"))
        rows.append((name, "UP" if info.isup else "DOWN", f"{info.speed} Mbps" if info.speed else "Unknown", ips or "None"))
    table("Network Interfaces", ["Interface", "State", "Speed", "Addresses"], rows)


def show_netinfo():
    host, addresses, route_text = diagnostics.network_info()
    block("Host and addresses", "\n".join([host, *addresses]))
    block("Route overview", route_text)


def show_traffic():
    rows = [(name, monitor.format_bytes(rx), monitor.format_bytes(tx), rxp, txp, errors, drops) for name, rx, tx, rxp, txp, errors, drops in monitor.traffic_snapshot()]
    table("Network Traffic Counters (since boot)", ["Interface", "RX", "TX", "RX packets", "TX packets", "Errors", "Drops"], rows)



def show_history():
    table("Recent Sentinel Events", ["Time", "Event"], recent_events())



def run():
    log_event("Sentinel session started")
    while True:
        try:
            command = console.input("[bold red]SENTINEL[/bold red] [dim]>[/dim] ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[red]Session closed.[/red]")
            log_event("Sentinel session closed")
            return
        if not command:
            continue
        log_event(f"Command: {command}")
        if command == "help":
            show_help()
        elif command == "about":
            block("About AERION Sentinel", "Cross-platform local network observability for authorized environments. Sentinel reads operating-system network state and counters; it does not inject packets or disrupt devices.")
        elif command == "status":
            show_status()
        elif command == "interfaces":
            show_interfaces()
        elif command == "netinfo":
            show_netinfo()
        elif command == "routes":
            block("Routing Table", diagnostics.routes())
        elif command == "wifi":
            block("Wi-Fi Status", diagnostics.wifi_status())
        elif command == "traffic":
            show_traffic()
        elif command == "neighbors":
            block("Neighbor Cache", discovery.neighbors())
        elif command == "history":
            show_history()
        elif command == "clear":
            console.clear()
        elif command in ("exit", "quit"):
            console.print("[red]Sentinel shutting down.[/red]")
            log_event("Sentinel session ended")
            return
        else:
            console.print("[yellow]Unknown command.[/yellow] Type 'help'.")


# Author: nastylex
