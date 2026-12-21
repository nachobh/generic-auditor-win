"""Read only the state of local Windows WLAN interfaces."""

import codecs
import ctypes
from pathlib import Path
import re
import subprocess
import sys


_MISSING = (2, "dependency_missing")
_INSUFFICIENT = (3, "evidence_insufficient")
_HEADER = re.compile(r"There (?:is 1 interface|are ([0-9]{1,6}) interfaces) on the system:")
_FIELD = re.compile(r"\s+([^:]+?)\s*:\s*(.*?)\s*")
_RADIO_CONTINUATION = re.compile(r"\s+Software (?:On|Off)")


def _get_system_directory():
    if sys.platform != "win32":
        return None
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    path = ctypes.create_unicode_buffer(32768)
    length = kernel.GetSystemDirectoryW(path, len(path))
    if not 0 < length < len(path):
        return None
    directory = Path(path.value)
    return directory if directory.is_absolute() else None


def _native_encodings():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    return tuple(dict.fromkeys(f"cp{cp}" for cp in (
        kernel.GetConsoleOutputCP(), kernel.GetOEMCP(), kernel.GetACP(),
    ) if cp))


def _parse(text):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    header = _HEADER.fullmatch(lines[0].strip())
    if header is None:
        return None
    count = int(header[1]) if header[1] else 1
    if count < 1:
        return None

    records = []
    current = None
    previous = None
    for line in lines[1:]:
        if _RADIO_CONTINUATION.fullmatch(line.rstrip()) and previous == "Radio status":
            previous = None
            continue
        field = _FIELD.fullmatch(line)
        if field is None:
            return None
        key, value = field.groups()
        if key == "Name":
            if not value.isprintable() or not value:
                return None
            current = {"name": value}
            records.append(current)
        elif key == "State":
            if current is None or "state" in current or value not in ("connected", "disconnected"):
                return None
            current["state"] = value
        elif key == "Hosted network status":
            # Some Windows releases append this global field after the interface list.
            if current is None or len(records) != count or "state" not in current:
                return None
            current = None
        elif current is None or key not in _ANCILLARY_FIELDS:
            return None
        previous = key

    if len(records) != count or any("state" not in item for item in records):
        return None
    if len({item["name"].casefold() for item in records}) != count:
        return None
    return {"interfaces": records}


# Recognize, but never export or log, ordinary ancillary netsh fields.
_ANCILLARY_FIELDS = frozenset({
    "Description", "GUID", "Physical address", "Interface type", "Radio status",
    "SSID", "AP BSSID", "BSSID", "Network type", "Radio type", "Authentication",
    "Cipher", "Connection mode", "Band", "Channel", "Receive rate (Mbps)",
    "Transmit rate (Mbps)", "Signal", "Profile", "QoS MSCS Configured",
    "QoS Map Configured", "QoS Map Allowed by Policy", "Rssi", "RSSI",
})


def _decode_status(raw, encodings):
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encodings = ("utf-16",)
    elif raw.startswith(codecs.BOM_UTF8):
        encodings = ("utf-8-sig",)
    elif raw.isascii():
        encodings = ("ascii",)
    else:
        encodings = encodings()

    result = None
    for encoding in encodings:
        try:
            candidate = _parse(raw.decode(encoding, errors="strict"))
        except (UnicodeError, LookupError):
            return None
        if candidate is None or (result is not None and candidate != result):
            return None
        result = candidate
    return result


def wifi_status():
    """Return (rc, cause, data) without exposing the raw command output."""
    directory = _get_system_directory()
    if directory is None:
        return (*_MISSING, {})
    try:
        result = subprocess.run(
            [str(directory / "netsh.exe"), "wlan", "show", "interfaces"],
            shell=False, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=10, check=False,
        )
    except (FileNotFoundError, NotADirectoryError):
        return (*_MISSING, {})
    except (OSError, subprocess.TimeoutExpired):
        return (*_INSUFFICIENT, {})
    if result.returncode or result.stderr.strip():
        return (*_INSUFFICIENT, {})
    data = _decode_status(result.stdout, _native_encodings)
    return (0, "ok", data) if data is not None else (*_INSUFFICIENT, {})
