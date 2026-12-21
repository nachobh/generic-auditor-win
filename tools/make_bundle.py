#!/usr/bin/env python3
"""Build Windows bundles from Python.org's pinned embeddable distributions."""

import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tempfile
from urllib.request import urlopen
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[1]
VERSION = "3.13.14"
# SHA-256 values published at https://www.python.org/downloads/release/python-31314/.
SHA256 = {
    "win32": "dfa69c8fe09c10a725a8f7311d5ce2bb24cddfabcae660cca9d70539ff0b3dab",
    "amd64": "90b4e5b9898b72d744650524bff92377c367f44bd5fbd09e3148656c080ad907",
}
RUNTIME = "runtime/python/"
RUNTIME_REQUIRED = {"python.exe", "python313.zip", "python313._pth", "LICENSE.txt"}
PTH = b"python313.zip\r\n.\r\n..\\..\r\n..\\..\\vendor\r\n"
MAX_DOWNLOAD = 32 * 1024 * 1024

REQUIRED = (
    "LICENSE", "NOTICE", "auditor_generico.cmd", "auditor_generico.ps1",
    "core/cli_auditor.py", "core/extras_plataforma_win.py", "core/modos.json",
    "tests/__init__.py", "tests/test_port_auditor.py", "tests/test_win_adapter.py",
    "tests/test_win_launcher.ps1",
)
OPTIONAL = ("README.md", "README_es.md", "CHANGELOG.md", "upstream.lock")


def app_sources():
    """Collect only application code, tests, localization and notices."""
    files = set(REQUIRED)
    files.update(name for name in OPTIONAL if (ROOT / name).is_file())
    for scope in ("core", "vendor", "tests"):
        for path in (ROOT / scope).rglob("*"):
            relative = path.relative_to(ROOT)
            if any(part.startswith(".") or part == "__pycache__" for part in relative.parts):
                continue
            if path.is_file() and (path.suffix in {".py", ".json"} or path.name in {"LICENSE", "NOTICE"}):
                files.add(relative.as_posix())
    for name in sorted(files):
        path = ROOT / name
        if not path.is_file():
            raise FileNotFoundError(f"required bundle source missing: {name}")
        if any(part.is_symlink() for part in (path, *path.parents) if part != ROOT):
            raise ValueError(f"bundle source must not be a symlink: {name}")
        # cmd.exe expects DOS batch line endings, independently of git settings.
        content = path.read_bytes()
        if path.suffix in {".cmd", ".ps1"}:
            content = content.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        yield name, content


def download(arch):
    name = f"python-{VERSION}-embed-{arch}.zip"
    url = f"https://www.python.org/ftp/python/{VERSION}/{name}"
    with urlopen(url, timeout=45) as response:
        content = response.read(MAX_DOWNLOAD + 1)
    if len(content) > MAX_DOWNLOAD or sha256(content).hexdigest() != SHA256[arch]:
        raise ValueError(f"unexpected size or SHA-256 for {url}")
    return BytesIO(content)


def write_runtime(output, payload):
    with ZipFile(payload) as runtime:
        names = runtime.namelist()
        if not RUNTIME_REQUIRED.issubset(names) or len({name.casefold() for name in names}) != len(names):
            raise ValueError("unexpected Python embeddable ZIP manifest")
        if any(not name or name in {".", ".."} or any(c in name for c in r"\/:") for name in names):
            raise ValueError("unexpected path in Python embeddable ZIP")
        for name in names:
            output.writestr(RUNTIME + name, PTH if name == "python313._pth" else runtime.read(name))


def build(arch, out_dir, sources):
    payload = download(arch)
    out_dir.mkdir(parents=True, exist_ok=True)
    destination = out_dir / f"generic-auditor-{arch}-py{VERSION}.zip"
    with tempfile.NamedTemporaryFile(dir=out_dir, prefix=".bundle-", suffix=".tmp", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as output:
            for name, content in sources:
                output.writestr(name, content)
            write_runtime(output, payload)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("all", *SHA256), default="all")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        sources = list(app_sources())
        for arch in SHA256 if args.arch == "all" else (args.arch,):
            print(build(arch, args.output_dir, sources))
    except (OSError, ValueError, BadZipFile) as exc:
        print(f"bundle failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
