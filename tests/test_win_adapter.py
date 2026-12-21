"""Portable Windows adapter tests: netsh is never run."""

import codecs
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from core import extras_plataforma_win as adapter


ENGLISH = b"""\r
There are 2 interfaces on the system:\r
\r
    Name                   : Wi-Fi\r
    Description            : Fixture wireless adapter\r
    State                  : connected\r
    SSID                   : test-private-ssid\r
    AP BSSID               : 01:23:45:67:89:ab\r
    Band                   : 5 GHz\r
    Profile                : private profile\r
\r
    Name                   : Wi-Fi 2\r
    State                  : disconnected\r
    Radio status           : Hardware On\r
                             Software On\r
\r
    Hosted network status  : Not available\r
"""
EXPECTED = {"interfaces": [{"name": "Wi-Fi", "state": "connected"},
                           {"name": "Wi-Fi 2", "state": "disconnected"}]}
INSUFFICIENT = (3, "evidence_insufficient", {})
MISSING = (2, "dependency_missing", {})


class WifiStatusTest(unittest.TestCase):
    def setUp(self):
        directory = Path.cwd().resolve() / "fake Windows System32"
        self.exe = directory / "netsh.exe"
        self.enterContext(patch.object(adapter, "_get_system_directory", return_value=directory))
        self.run_netsh = self.enterContext(patch.object(adapter.subprocess, "run"))
        self.encodings = self.enterContext(patch.object(adapter, "_native_encodings", return_value=("cp850", "cp1252")))

    def reply(self, output=ENGLISH, stderr=b"", rc=0):
        self.run_netsh.return_value = subprocess.CompletedProcess([], rc, output, stderr)
        return adapter.wifi_status()

    def test_allowed_argv_and_only_name_and_state(self):
        self.assertEqual(self.reply(), (0, "ok", EXPECTED))
        self.run_netsh.assert_called_once_with(
            [str(self.exe), "wlan", "show", "interfaces"], shell=False,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False,
        )
        self.encodings.assert_not_called()

    def test_localized_restricted_unknown_and_partial_fail_closed(self):
        for output in (
            b"Hay 1 interfaz en el sistema:\n    Nombre : Wi-Fi\n    Estado : conectado\n",
            b"There is 1 interface on the system:\n    Name : Wi-Fi\n    State : disconnected\n"
            b"Access is denied.\n",
            b"There are 0 interfaces on the system:\n",
            b"There is no wireless interface on the system.\n",
            b"The Wireless AutoConfig Service (wlansvc) is not running.\n",
            b"There is 1 interface on the system:\n    Name : Wi-Fi\n",
            ENGLISH.replace(b"disconnected", b"associating"),
            ENGLISH.replace(b"    Profile", b"    State : disconnected\r\n    Profile"),
            ENGLISH.replace(b"Name                   : Wi-Fi 2", b"Name                   : Wi-Fi"),
            ENGLISH.replace(b"    SSID", b"    Warning : access denied\r\n    SSID"),
        ):
            with self.subTest(output=output):
                self.assertEqual(self.reply(output), INSUFFICIENT)
        self.assertEqual(self.reply(rc=1), INSUFFICIENT)
        self.assertEqual(self.reply(stderr=b"Location permission required"), INSUFFICIENT)

    def test_tool_missing_and_failed_start(self):
        for error, expected in (
            (FileNotFoundError(), MISSING),
            (PermissionError(), INSUFFICIENT),
            (subprocess.TimeoutExpired(str(self.exe), 10), INSUFFICIENT),
        ):
            with self.subTest(error=type(error)):
                self.run_netsh.side_effect = error
                self.assertEqual(adapter.wifi_status(), expected)
        with patch.object(adapter, "_get_system_directory", return_value=None):
            self.run_netsh.reset_mock()
            self.assertEqual(adapter.wifi_status(), MISSING)
            self.run_netsh.assert_not_called()

    def test_bom_and_native_encoding_agreement(self):
        text = ENGLISH.decode("ascii").replace("Wi-Fi 2", "Wi-Fi español")
        expected = {"interfaces": [EXPECTED["interfaces"][0],
                                   {"name": "Wi-Fi español", "state": "disconnected"}]}
        for data in (codecs.BOM_UTF8 + text.encode("utf-8"), text.encode("utf-16")):
            self.assertEqual(self.reply(data), (0, "ok", expected))
        # The OEM and ANSI decoders disagree about the exported name.
        self.assertEqual(self.reply(text.encode("cp850")), INSUFFICIENT)
        self.encodings.return_value = ("cp850",)
        self.assertEqual(self.reply(text.encode("cp850")), (0, "ok", expected))
        # Differences confined to redacted values need not hide a proven state.
        self.encodings.return_value = ("cp850", "cp1252")
        private_data = ENGLISH.replace(b"test-private-ssid", "privé".encode("cp850"))
        self.assertEqual(self.reply(private_data), (0, "ok", EXPECTED))


class NetshExecutableFixture(unittest.TestCase):
    @unittest.skipIf(os.name == 'nt', 'POSIX executable fixture; native adapter tests mock subprocess')
    def test_absolute_path_resolved_from_fixture_path(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp).resolve()
            stub = folder / 'netsh.exe'
            stub.write_text('#!/bin/sh\n[ "$#:$*" = "3:wlan show interfaces" ] || exit 99\n'
                            "printf '%s\\n' 'There is 1 interface on the system:' '    Name : Wi-Fi' '    State : disconnected'\n",
                            encoding='utf-8')
            stub.chmod(0o700)
            with patch.dict(os.environ, {'PATH': str(folder)}):
                self.assertEqual(shutil.which('netsh.exe'), str(stub))
                with patch.object(adapter, '_get_system_directory', return_value=folder):
                    self.assertEqual(adapter.wifi_status(), (0, 'ok', {'interfaces': [
                        {'name': 'Wi-Fi', 'state': 'disconnected'}]}))


if __name__ == "__main__":
    unittest.main()
