import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import psutil

from . import __version__, capture, diagnostics, discovery, monitor
from .database import DATA_DIR, log_event, recent_events
from .display import block, console, table
from .platform_info import has_command, system_summary


AUTHORIZATION_PHRASE = "AUTHORIZE"
_cli_authorized = False


@dataclass(frozen=True)
class Command:
    name: str
    description: str
    handler: Callable[[list[str]], None]
    group: str = "General"
    confirm: bool = False


def authorize(action, details):
    """Require explicit typed consent before any capture or active discovery."""
    block(
        f"Authorization required: {action}",
        f"{details}\n\nUse only on networks you own or are authorized to administer.\n"
        f"Type {AUTHORIZATION_PHRASE} to proceed; anything else cancels.",
    )
    if _cli_authorized:
        console.print("[red]Proceeding: explicit --authorize flag supplied.[/red]")
        log_event(f"Authorization granted via CLI: {action}")
        return True
    try:
        answer = console.input(f"Confirmation [{AUTHORIZATION_PHRASE}]: ").strip()
    except (KeyboardInterrupt, EOFError):
        console.print("[yellow]Cancelled.[/yellow]")
        return False
    if answer != AUTHORIZATION_PHRASE:
        console.print("[yellow]Cancelled. Nothing was executed.[/yellow]")
        log_event(f"Authorization declined: {action}")
        return False
    log_event(f"Authorization granted: {action}")
    return True


def show_help(_args):
    groups = {}
    for command in COMMANDS.values():
        groups.setdefault(command.group, []).append((command.name, command.description))
    for group in sorted(groups):
        table(f"Sentinel Commands - {group}", ["Command", "Description"], sorted(groups[group]))


def show_about(_args):
    block(
        "About AERION Sentinel",
        f"Local network visibility and diagnostics v{__version__}. Sentinel reads OS state, "
        "optionally captures packets or sweeps local ranges after explicit authorization, "
        "and never injects, spoofs, floods, or disrupts traffic. All output stays local.",
    )


def show_status(_args):
    stats = psutil.net_if_stats()
    rows = list(system_summary().items())
    rows.extend(
        [
            ("Interfaces", len(stats)),
            ("Active interfaces", sum(1 for item in stats.values() if item.isup)),
        ]
    )
    table("System Status", ["Property", "Value"], rows)


def show_interfaces(_args):
    stats = psutil.net_if_stats()
    rows = []
    for name, state, ips in show_interfaces_rows():
        speed = stats[name].speed
        rows.append((name, state, f"{speed} Mbps" if speed else "Unknown", ips))
    table("Network Interfaces", ["Interface", "State", "Speed", "Addresses"], rows)


def show_netinfo(_args):
    host, addresses, route_text = diagnostics.network_info()
    block("Host and addresses", "\n".join([host, *addresses]))
    block("Route overview", route_text)


def show_routes(_args):
    block("Routing Table", diagnostics.routes())


def show_wifi(_args):
    block("Wi-Fi Status", diagnostics.wifi_status())


def show_traffic(_args):
    rows = [
        (
            name,
            monitor.format_bytes(rx),
            monitor.format_bytes(tx),
            rxp,
            txp,
            errors,
            drops,
        )
        for name, rx, tx, rxp, txp, errors, drops in monitor.traffic_snapshot()
    ]
    table(
        "Network Traffic Counters (since boot)",
        ["Interface", "RX", "TX", "RX packets", "TX packets", "Errors", "Drops"],
        rows,
    )


def show_neighbors(_args):
    block("Neighbor Cache", discovery.neighbors())


def show_history(_args):
    table("Recent Sentinel Events", ["Time", "Event"], recent_events())


def show_tools(_args):
    rows = [(name, "installed" if has_command(name) else "not found") for name in ("ip", "nmcli", "netsh", "tshark", "tcpdump", "nmap")]
    table("Optional Tools", ["Tool", "Status"], rows)


def handle_captures(_args):
    rows = capture.list_captures()
    if rows:
        table("Saved Captures (data/captures)", ["File", "Size", "Modified"], rows)
    else:
        console.print("[dim]No captures saved yet.[/dim]")


def handle_analyze(args):
    if not args:
        console.print("[yellow]Usage: analyze <capture.pcap>[/yellow]")
        return
    try:
        path = capture.resolve_pcap(args[0])
    except ValueError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        return
    block(f"Capture Analysis: {path.name}", capture.summarize(path))


def handle_sniff(args):
    try:
        interface, duration, count, bpf_filter = capture.parse_sniff_args(args)
    except ValueError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        return
    _tool, message = capture.capture_readiness()
    if message:
        console.print(f"[yellow]{message}[/yellow]")
        return
    details = (
        f"Interface: {interface}\nDuration: up to {duration}s\nMaximum packets: {count}\n"
        f"BPF filter: {bpf_filter or 'none (all packets)'}\n"
        f"Output: local file under {capture.CAPTURE_DIR}"
    )
    if not authorize("live packet capture", details):
        return
    message, path = capture.start_capture(interface, duration, count, bpf_filter)
    console.print(message)
    if path:
        block(f"Capture Summary: {path.name}", capture.summarize(path))


def handle_scan(args):
    if not args:
        console.print("[yellow]Usage: scan <network>, e.g. scan 192.168.1.0/24[/yellow]")
        return
    try:
        target = str(discovery.validate_target(args[0]))
    except ValueError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        return
    if not has_command("nmap"):
        console.print("[yellow]nmap is not installed.[/yellow]")
        return
    details = f"Target: {target}\nMethod: nmap ping sweep (-sn), no port scanning\nTimeout: up to 120 seconds"
    if not authorize("local network discovery", details):
        return
    output = discovery.scan_network(target)
    hosts = discovery.parse_scan_hosts(output)
    console.print(f"Hosts responding: {len(hosts)}")
    block(f"Discovery Results: {target}", output)


def handle_mdns(args):
    try:
        duration = capture.parse_duration_args(args)
    except ValueError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        return
    details = (
        f"Listen for {duration}s on UDP {discovery.MDNS_PORT} (mDNS).\n"
        "Passive only: Sentinel does not send multicast queries or responses."
    )
    if not authorize("passive mDNS discovery", details):
        return
    rows, message = discovery.listen_mdns(duration)
    if message:
        console.print(f"[yellow]{message}[/yellow]")
        return
    if rows:
        table("mDNS Devices / Queries", ["Source IP", "Name", "Seen"], rows)
    else:
        console.print("[dim]No mDNS traffic observed.[/dim]")


def handle_report(_args):
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = report_dir / f"sentinel-report-{stamp}.txt"
    lines = [
        "AERION Sentinel diagnostics report",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        "",
        "[System]",
        *[f"{key}: {value}" for key, value in system_summary().items()],
        "",
        "[Interfaces]",
        "\n".join(str(row) for row in show_interfaces_rows()),
        "",
        "[Traffic]",
        "\n".join(str(row) for row in monitor.traffic_snapshot()),
        "",
        "[Neighbor cache]",
        discovery.neighbors(),
        "",
        "[Routes]",
        diagnostics.routes(),
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    log_event(f"Report written: {path.name}")
    console.print(f"Report saved to [bold red]{path}[/bold red]")


def show_interfaces_rows():
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    rows = []
    for name, info in stats.items():
        ips = ", ".join(
            item.address for item in addrs.get(name, []) if item.family.name in ("AF_INET", "AF_INET6")
        )
        rows.append((name, "UP" if info.isup else "DOWN", ips or "None"))
    return rows


COMMANDS = {
    "help": Command("help", "List commands", show_help, "General"),
    "about": Command("about", "Project summary and operating scope", show_about, "General"),
    "clear": Command("clear", "Clear the terminal", lambda _args: console.clear(), "General"),
    "tools": Command("tools", "Show which optional system tools are installed", show_tools, "General"),
    "status": Command("status", "System and interface overview", show_status, "Local state"),
    "interfaces": Command("interfaces", "Interfaces, state, speed, addresses", show_interfaces, "Local state"),
    "netinfo": Command("netinfo", "Local addresses and route overview", show_netinfo, "Local state"),
    "routes": Command("routes", "System routing table", show_routes, "Local state"),
    "wifi": Command("wifi", "Wireless connection status", show_wifi, "Local state"),
    "traffic": Command("traffic", "RX/TX counters, errors, drops", show_traffic, "Local state"),
    "neighbors": Command("neighbors", "Read OS neighbor cache (ARP/NDP)", show_neighbors, "Discovery"),
    "mdns": Command("mdns [seconds]", "Passively listen for mDNS devices", handle_mdns, "Discovery", True),
    "scan": Command("scan <network>", "nmap ping sweep of a private range", handle_scan, "Discovery", True),
    "sniff": Command("sniff [iface] [secs] [filter]", "Capture packets to a local pcap", handle_sniff, "Capture", True),
    "captures": Command("captures", "List saved capture files", handle_captures, "Capture"),
    "analyze": Command("analyze <file>", "Summarize a saved pcap offline", handle_analyze, "Capture"),
    "history": Command("history", "Recent Sentinel events", show_history, "General"),
    "report": Command("report", "Write a local text diagnostics report", handle_report, "General"),
    "exit": Command("exit / quit", "Exit Sentinel", lambda _args: None, "General"),
}
COMMANDS["quit"] = Command("quit", "Exit Sentinel", lambda _args: None, "General")


def _dispatch(raw, authorized=False):
    parts = shlex.split(raw)
    if not parts:
        return None, []
    name = parts[0].lower()
    command = COMMANDS.get(name)
    if not command:
        console.print("[yellow]Unknown command. Type 'help'.[/yellow]")
        return None, []
    if command.confirm and not authorized:
        console.print(
            f"[red]'{name}' changes network observation state and requires explicit confirmation. "
            "Run it interactively and type AUTHORIZE.[/red]"
        )
        return None, []
    return command, parts[1:]


def run():
    log_event("Sentinel session started")
    while True:
        try:
            raw = console.input("[bold red]SENTINEL[/bold red] [dim]>[/dim] ")
        except (KeyboardInterrupt, EOFError):
            console.print("\n[red]Session closed.[/red]")
            log_event("Sentinel session closed")
            return
        if not raw.strip():
            continue
        if raw.strip().lower() in ("exit", "quit"):
            console.print("[red]Sentinel shutting down.[/red]")
            log_event("Sentinel session ended")
            return
        log_event(f"Command: {raw}")
        try:
            command, args = _dispatch(raw, authorized=True)
            if command:
                command.handler(args)
        except (ValueError, OSError) as exc:
            console.print(f"[red]Command failed: {exc}[/red]")
            log_event(f"Command failed: {exc}")


def run_once(raw, authorized=False):
    """Run one command for the CLI; interactive confirmation is required for risky commands."""
    global _cli_authorized
    log_event(f"Command: {raw}")
    command, args = _dispatch(raw, authorized=authorized)
    if not command:
        return 2
    _cli_authorized = authorized
    try:
        command.handler(args)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Command failed: {exc}[/red]")
        log_event(f"Command failed: {exc}")
        return 1
    finally:
        _cli_authorized = False
    return 0


# Author: nastylex
