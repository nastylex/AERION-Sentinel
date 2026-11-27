import psutil



def traffic_snapshot():
    counters = psutil.net_io_counters(pernic=True)
    rows = []
    for interface, stats in counters.items():
        rows.append((interface, stats.bytes_recv, stats.bytes_sent, stats.packets_recv, stats.packets_sent, stats.errin + stats.errout, stats.dropin + stats.dropout))
    return rows



def format_bytes(value):
    units = ("B", "KB", "MB", "GB", "TB")
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.1f} {unit}"
        size /= 1024


# Author: nastylex
