import os
import platform
import shutil
import socket
import subprocess

import psutil


DEFAULT_TIMEOUT = 10
MAX_OUTPUT_CHARS = 20000


def system_summary():
    return {
        "OS": platform.system(),
        "Release": platform.release(),
        "Host": socket.gethostname(),
        "Python": platform.python_version(),
        "CPU": platform.processor() or "Unknown",
        "Memory": f"{psutil.virtual_memory().total / (1024 ** 3):.1f} GB",
    }


def has_command(name):
    """Return True when an external utility is installed."""
    return shutil.which(name) is not None


def is_privileged():
    """Best-effort administrator/root check for raw capture operations."""
    if platform.system() == "Windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return getattr(os, "geteuid", lambda: -1)() == 0


def command_output(args, timeout=DEFAULT_TIMEOUT, limit=MAX_OUTPUT_CHARS):
    """Run a command without a shell and return bounded text output."""
    if isinstance(args, str):
        raise TypeError("command_output expects an argument list, not a string")
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return f"Unavailable: {args[0]} is not installed."
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"Unavailable: {exc}"

    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    if not output:
        return "No output."
    if len(output) > limit:
        return output[:limit] + f"\n[output truncated at {limit} characters]"
    return output


# Author: nastylex
