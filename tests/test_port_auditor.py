import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from core import cli_auditor as cli

ROOT = Path(__file__).resolve().parents[1]
ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'


class PortTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name).resolve()
        self.filename = 'café & echo NO_EJECUTAR !(x) ^ 75%.bin'
        self.file = self.cwd / self.filename
        self.file.write_bytes(b'abc')
        self.env = {k: v for k, v in os.environ.items()
                    if k not in {'AUDITOR_IDIOMA', 'AUDITOR_I18N_DIR'}}

    def run_cli(self, *args, input=None):
        return subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'core/cli_auditor.py'), *args],
                              cwd=self.cwd, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              input=input, stdin=subprocess.DEVNULL if input is None else None,
                              encoding='utf-8', timeout=15, check=False)

    def assert_result(self, result, rc, cause, mode):
        self.assertEqual(result.returncode, rc, (result.stdout, result.stderr))
        body = json.loads(result.stdout)
        self.assertEqual(set(body), {'schema_version', 'mode', 'rc', 'cause', 'data'})
        self.assertEqual((body['schema_version'], body['mode'], body['rc'], body['cause']), (1, mode, rc, cause))
        self.assertEqual(bool(result.stderr), bool(rc))
        return body['data']

    def test_metadata_with_literal_metacharacters(self):
        data = self.assert_result(self.run_cli('--tipo', 'fichero-info', self.filename, '--json'), 0, 'ok', 'fichero-info')
        self.assertEqual(data, {'type': 'regular', 'size_bytes': 3, 'extension': '.bin'})

    def test_checksum_compare_and_compute(self):
        for expected, rc, cause, match in [(None, 0, 'ok', None), (ABC.upper(), 0, 'ok', True),
                                            ('0' * 64, 1, 'checksum_mismatch', False)]:
            with self.subTest(expected=expected):
                flags = ['--esperado', expected] if expected else []
                data = self.assert_result(self.run_cli('checksum', '--archivo', self.filename,
                                                       '--json', *flags), rc, cause, 'checksum')
                self.assertEqual(data, {'algorithm': 'sha256', 'digest': ABC, 'matches': match})

    def test_checksum_multi_chunk(self):
        data = b'abcd' * (800 * 1024)
        self.file.write_bytes(data)
        result = self.run_cli('--modo', 'checksum', '--ruta', self.filename, '--json')
        self.assertEqual(self.assert_result(result, 0, 'ok', 'checksum')['digest'], hashlib.sha256(data).hexdigest())

    def test_osint_campana_offline(self):
        eml = self.cwd / 'phish.eml'
        eml.write_text(
            'From: phish@x.test\r\nTo: victim@y.test\r\n'
            'Subject: Paquete\r\nDate: Mon, 21 Dec 2026 10:00:00 +0000\r\n'
            'Message-ID: <1797000000000.1.2@x.test>\r\n'
            'Received: from x ([203.0.113.9]) by y; Mon, 21 Dec 2026 10:00:00 +0000\r\n'
            '\r\n'
            'https://landing.example/?839GH120LK=78QWErT\r\n', encoding='utf-8')
        data = self.assert_result(self.run_cli('--tipo', 'osint-campana', eml.name, '--json'),
                                  0, 'ok', 'osint-campana')
        self.assertEqual(data['schema_version'], 1)
        self.assertEqual(len(data['mensajes']), 1)
        self.assertEqual(data['mensajes'][0]['ips_relay'], ['203.0.113.9'])
        self.assertEqual(data['mensajes'][0]['message_id_patron'], 'postfix_numeric_triple')
        self.assertIn('839GH120LK=78QWErT', data['mensajes'][0]['tokens_consulta'])
        self.assertNotIn('enriquecimiento', data)

    def test_closed_registry_and_all_aliases(self):
        codes = {'pendiente': 'mode_pending', 'fuera-de-alcance': 'mode_out_of_scope'}
        handlers = {name for name, row in cli.MODES.items() if row['status'] in cli.AVAILABLE}
        self.assertEqual(handlers, {'fichero-info', 'checksum', 'wifi-estado', 'osint-campana'})
        self.assertEqual(len(cli.REGISTRY['modes']), len(cli.MODES))
        self.assertFalse(set(cli.ALIASES) & cli.MODES.keys())
        for name, target in {**{k: k for k in cli.MODES.keys() - handlers},
                             **{k: v for k, v in cli.ALIASES.items() if v not in handlers}}.items():
            with self.subTest(name=name), patch.object(cli, '_snapshot', side_effect=AssertionError), patch.object(
                    cli, 'wifi_status', side_effect=AssertionError), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(cli.run_mode(name, 'ignored', as_json=True), 2)
                self.assertEqual(json.loads(out.getvalue())['mode'], target)
                self.assertEqual(json.loads(out.getvalue())['cause'], codes[cli.MODES[target]['status']])

    def test_mode_causes_and_languages(self):
        result = self.run_cli('--modo', 'escanear', '--json')
        self.assert_result(result, 2, 'mode_pending', 'wifi-escanear')
        self.assertIn('pendiente', result.stderr)
        result = self.run_cli('--lang', 'en', '--tipo', 'hash', '--json')
        self.assert_result(result, 2, 'mode_out_of_scope', 'hash')
        self.assertIn('outside', result.stderr)
        for flags, text in [(['--idioma', 'es'], 'desconocido'), (['--lang=en'], 'Unknown')]:
            result = self.run_cli(*flags, '--tipo', 'checksumm', '--json')
            self.assert_result(result, 2, 'mode_unknown', 'checksumm')
            self.assertIn(text, result.stderr)

    def test_wifi_causes_and_no_network_during_dry_run(self):
        cases = [(2, 'dependency_missing', {}), (3, 'evidence_insufficient', {}),
                 (0, 'ok', {'interfaces': [{'name': 'Wi-Fi', 'state': 'disconnected'}]})]
        for rc, cause, data in cases:
            with self.subTest(cause=cause), patch.object(cli, 'wifi_status', return_value=(rc, cause, data)) as wifi, \
                    redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(cli.run_mode('wifi-estado', as_json=True), rc)
                self.assertEqual(json.loads(out.getvalue())['cause'], cause)
                wifi.assert_called_once_with()
        with patch.object(cli, 'wifi_status', side_effect=AssertionError):
            with redirect_stdout(StringIO()):
                self.assertEqual(cli.run_mode('wifi-estado', dry_run=True), 0)
        self.assert_result(self.run_cli('--tipo', 'wifi-estado', '--dry-run', '--json'), 0, 'planned', 'wifi-estado')

    def test_validation_and_dry_run(self):
        for flags, mode, cause in [(['--tipo', 'checksum', '--esperado', 'bad', self.filename], 'checksum', 'invalid_arguments'),
                                   (['--tipo', 'checksum'], 'checksum', 'invalid_arguments'),
                                   (['--tipo', 'fichero-info', '.'], 'fichero-info', 'invalid_file'),
                                   (['--tipo', 'fichero-info', 'missing'], 'fichero-info', 'invalid_file'),
                                   (['--che'], None, 'invalid_arguments')]:
            with self.subTest(flags=flags):
                self.assert_result(self.run_cli('--json', *flags), 2, cause, mode)
        with patch.object(cli, '_checksum', side_effect=AssertionError), redirect_stdout(StringIO()):
            self.assertEqual(cli.run_mode('checksum', str(self.file), dry_run=True), 0)

    def test_symlink_leaf_and_parent(self):
        link = self.cwd / 'link'
        try:
            link.symlink_to(self.file)
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) == 1314:
                self.skipTest('Windows account cannot create symlinks')
            raise
        self.assert_result(self.run_cli('checksum', str(link), '--json'), 2, 'invalid_file', 'checksum')
        sub = self.cwd / 'sub'
        sub.mkdir()
        (sub / 'sample').write_bytes(b'abc')
        parent = self.cwd / 'other'
        parent.symlink_to(sub, target_is_directory=True)
        self.assert_result(self.run_cli('fichero-info', str(parent / 'sample'), '--json'), 2, 'invalid_file', 'fichero-info')

    def test_file_changes_before_open(self):
        before = self.file.stat()
        self.file.write_bytes(b'different size')
        with self.assertRaises(OSError):
            cli._checksum(self.file, before)

    def test_menu_help_version(self):
        result = self.run_cli('--lang', 'en', '--menu', input=f'1\n{self.filename}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Generic Auditor modes', result.stdout)
        self.assertIn('"size_bytes": 3', result.stdout)
        result = self.run_cli('--idioma=es', '--help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Uso:', result.stdout)
        version = self.assert_result(self.run_cli('--version', '--json'), 0, 'ok', None)
        self.assertEqual(version, {'version': '0.1.0'})

    def test_catalogs_match_ui(self):
        keys = {k: v for k, v in [*cli.MESSAGES.values(), *cli.LABELS.values()]}
        tree = ast.parse((ROOT / 'core/cli_auditor.py').read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 't' and len(node.args) >= 2:
                keys[ast.literal_eval(node.args[0])] = ast.literal_eval(node.args[1])
        es = json.loads((ROOT / 'vendor/i18n/es.json').read_text(encoding='utf-8'))
        en = json.loads((ROOT / 'vendor/i18n/en.json').read_text(encoding='utf-8'))
        self.assertEqual(keys, es)
        self.assertEqual(set(en), set(es))
