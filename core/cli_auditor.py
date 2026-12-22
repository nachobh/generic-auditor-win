#!/usr/bin/env python3
"""Shared defensive CLI for the Windows and macOS ports."""

import argparse
import hashlib
import json
import ntpath
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vendor.i18n import t
from core.extras_osint_campana import main as _campana_main

VERSION = "0.1.0"
REGISTRY = json.loads(Path(__file__).with_name("modos.json").read_text(encoding="utf-8"))
MODES = {row["name"]: row for row in REGISTRY["modes"]}
ALIASES = REGISTRY["aliases"]
AVAILABLE = {"portado", "adaptado"}
MESSAGES = {
    "ok": ("port.result.ok", "Consulta completada."),
    "planned": ("port.result.planned", "Plan válido; no se ejecutó la operación."),
    "checksum_mismatch": ("port.result.mismatch", "El SHA-256 no coincide con el digest esperado."),
    "mode_pending": ("port.result.pending", "Este modo está pendiente en este port."),
    "mode_out_of_scope": ("port.result.out_of_scope", "Este modo está fuera del alcance defensivo del port."),
    "mode_unknown": ("port.result.unknown", "Modo desconocido."),
    "dependency_missing": ("port.result.dependency", "No está disponible la utilidad de Wi-Fi del sistema."),
    "evidence_insufficient": ("port.result.insufficient", "No hay evidencia suficiente para verificar el resultado."),
    "invalid_arguments": ("port.result.arguments", "Argumentos no válidos; consulta --help."),
    "invalid_file": ("port.result.file", "Se requiere un fichero regular local, sin enlaces ni puntos de reanálisis."),
}
LABELS = {
    "portado": ("port.state.ported", "portado"),
    "adaptado": ("port.state.adapted", "adaptado"),
    "pendiente": ("port.state.pending", "pendiente"),
    "fuera-de-alcance": ("port.state.out_of_scope", "fuera de alcance"),
}


def emit(mode, rc, cause, data, as_json):
    message = t(*MESSAGES[cause])
    if as_json:
        print(json.dumps({"schema_version": 1, "mode": mode, "rc": rc,
                          "cause": cause, "data": data}, ensure_ascii=True))
    if rc or not as_json:
        output = sys.stderr if rc else sys.stdout
        print(message, file=output)
        if data and not as_json:
            print(json.dumps(data, ensure_ascii=True), file=output)
    return rc


class InvalidFile(Exception):
    pass


def _linked(st):
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _version_of(st):
    # st_ctime_ns is excluded: creation time is identical across views only for
    # files Windows itself wrote; handle vs path views disagree under Wine and
    # for metadata written by foreign tools. Replacement is already caught by
    # st_ino/st_size/st_mtime_ns.
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def _snapshot(path):
    for parent in reversed(path.parents):
        st = parent.lstat()
        if _linked(st) or not stat.S_ISDIR(st.st_mode):
            raise InvalidFile
    st = path.lstat()
    if _linked(st) or not stat.S_ISREG(st.st_mode):
        raise InvalidFile
    return st


def _file_path(value):
    if not value or "\0" in value:
        raise InvalidFile
    if os.name == "nt":
        raw = value.replace("/", "\\")
        drive, rest = ntpath.splitdrive(raw)
        if raw.startswith("\\\\") or (drive and not rest.startswith("\\")):
            raise InvalidFile
        if any(ntpath.isreserved(part) for part in rest.split("\\") if part not in {"", ".", ".."}):
            raise InvalidFile
    return Path(value).absolute()


def _checksum(path, before):
    flags = os.O_RDONLY
    for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, flag, 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size != before.st_size:
            raise OSError("file changed")
        # Windows flushes directory metadata lazily after the last close, so the
        # pre-open snapshot can lag behind the handle on mtime alone. Size above
        # is authoritative; only reject a version mismatch the fresh view denies.
        if _version_of(opened) != _version_of(before) and _version_of(opened) != _version_of(_snapshot(path)):
            raise OSError("file changed")
        version = _version_of(opened)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if _version_of(os.fstat(stream.fileno())) != version:
            raise OSError("file changed")
        # Size is consistent across handle and directory-entry views; mtime is not.
        if _snapshot(path).st_size != opened.st_size:
            raise OSError("file changed")
    return digest


def wifi_status():
    if sys.platform == "win32":
        from core.extras_plataforma_win import wifi_status as native
    elif sys.platform == "darwin":
        from core.extras_plataforma_mac import wifi_status as native
    else:
        return 2, "dependency_missing", {}
    return native()


def run_mode(requested, path=None, expected=None, dry_run=False, as_json=False):
    mode = ALIASES.get(requested, requested)
    row = MODES.get(mode)
    if row is None:
        return emit(mode, 2, "mode_unknown", {}, as_json)
    if row["status"] not in AVAILABLE:
        cause = "mode_pending" if row["status"] == "pendiente" else "mode_out_of_scope"
        return emit(mode, 2, cause, {}, as_json)
    if (path is None) != (mode == "wifi-estado") or (expected is not None and (
            mode != "checksum" or not re.fullmatch(r"[0-9a-fA-F]{64}", expected))):
        return emit(mode, 2, "invalid_arguments", {}, as_json)
    if mode == "wifi-estado":
        if dry_run:
            return emit(mode, 0, "planned", {"dry_run": True}, as_json)
        return emit(mode, *wifi_status(), as_json)
    if mode == "osint-campana":
        target = Path(str(path))
        if not target.exists():
            return emit(mode, 2, "invalid_file", {}, as_json)
        if dry_run:
            return emit(mode, 0, "planned", {"dry_run": True}, as_json)
        if as_json:
            import contextlib
            import io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _campana_main([str(target), "--json"])
            try:
                doc = json.loads(buf.getvalue())
            except json.JSONDecodeError:
                doc = {"raw": buf.getvalue()[:2000]}
            cause = {0: "ok", 2: "invalid_arguments",
                     3: "evidence_insufficient"}.get(rc, "evidence_insufficient")
            return emit(mode, rc, cause, doc, as_json)
        return _campana_main([str(target)])
    try:
        path = _file_path(path)
        before = _snapshot(path)
    except (InvalidFile, FileNotFoundError, NotADirectoryError, ValueError):
        return emit(mode, 2, "invalid_file", {}, as_json)
    except OSError:
        return emit(mode, 3, "evidence_insufficient", {}, as_json)
    if dry_run:
        return emit(mode, 0, "planned", {"dry_run": True}, as_json)
    if mode == "fichero-info":
        return emit(mode, 0, "ok", {"type": "regular", "size_bytes": before.st_size,
                                    "extension": path.suffix}, as_json)
    try:
        digest = _checksum(path, before)
    except (OSError, InvalidFile):
        return emit(mode, 3, "evidence_insufficient", {}, as_json)
    matches = None if expected is None else digest == expected.lower()
    data = {"algorithm": "sha256", "digest": digest, "matches": matches}
    return emit(mode, 1, "checksum_mismatch", data, as_json) if matches is False else emit(
        mode, 0, "ok", data, as_json)


def menu():
    print(t("port.menu.title", "Modos de Generic Auditor"))
    rows = sorted(MODES.values(), key=lambda row: row["status"] not in AVAILABLE)
    for index, row in enumerate(rows, 1):
        print(f"{index}) {row['name']} [{t(*LABELS[row['status']])}]")
    print("0) " + t("menu.main.exit", "Salir"))
    try:
        choice = input(t("port.menu.choice", "Elige un número:") + " ").strip()
        if choice == "0":
            return 0
        if not choice.isascii() or not choice.isdigit() or len(choice) > len(str(len(rows))):
            raise ValueError
        number = int(choice)
        if not 1 <= number <= len(rows):
            raise ValueError
        row = rows[number - 1]
        mode = row["name"]
        if row["status"] not in AVAILABLE or mode == "wifi-estado":
            return run_mode(mode)
        path = input(t("port.menu.path", "Ruta del fichero:") + " ")
        expected = input(t("port.menu.digest", "SHA-256 esperado (opcional):") + " ").strip() or None if mode == "checksum" else None
        return run_mode(mode, path, expected)
    except EOFError:
        return 0
    except (KeyboardInterrupt, ValueError):
        return emit(None, 2, "invalid_arguments", {}, False)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def arguments():
    parser = Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("--tipo", "--modo", dest="mode")
    parser.add_argument("--idioma", "--lang", choices=("es", "en"))
    parser.add_argument("--archivo", "--ruta", dest="file")
    parser.add_argument("--esperado", dest="expected")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--menu", action="store_true")
    parser.add_argument("--help", "-h", action="store_true")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("positional", nargs="*")
    return parser


def _presentation(argv):
    """Resolve language and output format for malformed CLI input too."""
    language = os.environ.get("AUDITOR_IDIOMA", "es")
    as_json = False
    for i, arg in enumerate(argv):
        if arg == "--":
            break
        option, sep, value = arg.partition("=")
        if option in {"--idioma", "--lang"}:
            candidate = value if sep else (argv[i + 1] if i + 1 < len(argv) else "")
            if candidate in {"es", "en"}:
                language = candidate
        as_json |= arg == "--json"
    os.environ["AUDITOR_IDIOMA"] = language
    return as_json


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    as_json = _presentation(argv)
    try:
        args = arguments().parse_args(argv)
        if args.idioma:
            os.environ["AUDITOR_IDIOMA"] = args.idioma
        as_json = args.json
        actions = sum((args.help, args.version, args.menu))
        has_mode_args = bool(args.mode is not None or args.positional or args.file is not None
                             or args.expected is not None or args.dry_run)
        if actions > 1 or (actions and has_mode_args) or (args.menu and as_json):
            raise ValueError
        if args.version:
            if as_json:
                return emit(None, 0, "ok", {"version": VERSION}, True)
            print(f"Generic Auditor {VERSION}")
            return 0
        if args.help:
            help_text = t("port.cli.help", "Uso: auditor_generico --tipo MODO [--archivo RUTA] [--esperado SHA256] [--dry-run] [--json]{nl}Modos disponibles: fichero-info, checksum, wifi-estado, osint-campana (--archivo = .eml o carpeta). --menu lista todos los modos; --idioma/--lang es|en cambia el idioma.", nl="\n")
            if as_json:
                return emit(None, 0, "ok", {"help": help_text}, True)
            print(help_text)
            return 0
        if args.menu or (not has_mode_args and not as_json and sys.stdin.isatty()):
            return menu()
        if args.mode is None and args.positional:
            args.mode = args.positional.pop(0)
        if len(args.positional) > 1 or (args.positional and args.file is not None) or args.mode is None:
            raise ValueError
        path = args.file if args.file is not None else (args.positional or [None])[0]
        return run_mode(args.mode, path, args.expected, args.dry_run, as_json)
    except ValueError:
        return emit(None, 2, "invalid_arguments", {}, as_json)


if __name__ == "__main__":
    raise SystemExit(main())
