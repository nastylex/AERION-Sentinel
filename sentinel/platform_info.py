import platform
import socket
import subprocess

import psutil


def system_summary():
    return {
        "OS": platform.system(),
        "Release": platform.release(),
        "Host": socket.gethostname(),
        "Python": platform.python_version(),
        "CPU": platform.processor() or "Unknown",
        "Memory": f"{psutil.virtual_memory().total / (1024 ** 3):.1f} GB",
    }


def command_output(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)
        return result.stdout.strip() or result.stderr.strip() or "No output."
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"Unavailable: {exc}"


# Author: nastylex
