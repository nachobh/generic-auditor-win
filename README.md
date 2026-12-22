# Generic Auditor — Windows
[Español](README_es.md) · [English](README.md)

## Sister projects

| Family | Platform | Repository |
| --- | --- | --- |
| Generic Auditor | Linux | [generic-auditor](https://github.com/nachobh/generic-auditor/blob/main/README.md) |
| Generic Auditor | macOS | [generic-auditor-mac](https://github.com/nachobh/generic-auditor-mac/blob/main/README.md) |
| Forge Media | Linux | [forge-media](https://github.com/nachobh/forge-media/blob/main/README.md) |
| Forge Media | Windows | [forge-media-win](https://github.com/nachobh/forge-media-win/blob/main/README.md) |
| Forge Media | macOS | [forge-media-mac](https://github.com/nachobh/forge-media-mac/blob/main/README.md) |

## Scope

Local, read-only diagnostics. No scanning nearby networks, capture, credential recovery or fallback to the Linux engine.

| Mode | Aliases | Status |
| --- | --- | --- |
| `fichero-info` | — | Ported |
| `checksum` | — | Ported |
| `wifi-estado` | — | Adapted |
| `osint-campana` | `campana-phishing`, `phishing-campana` | Adapted |
| `ble-recon` | `ble` | Out of scope |
| `bt-audit` | — | Pending |
| `bt-gatt` | — | Out of scope |
| `bt-probe` | — | Out of scope |
| `bt-scan` | — | Out of scope |
| `captura-wifi` | `captura` | Out of scope |
| `captura-wps` | — | Out of scope |
| `cert-crack` | — | Out of scope |
| `cred-scan` | `cred` | Out of scope |
| `demo` | — | Out of scope |
| `dni-utils` | `dni` | Pending |
| `eventos` | `bitacora` | Pending |
| `firmware-yara` | `firmware` | Pending |
| `ftp-brute` | `ftp` | Out of scope |
| `java-audit` | `java`, `jvm` | Pending |
| `litellm-check` | `litellm` | Out of scope |
| `live-scan` | `escaneo-vivo`, `vivo` | Out of scope |
| `mascara-larga` | — | Out of scope |
| `mitm-arp` | `mitm` | Out of scope |
| `node2shell` | `brotli`, `node` | Out of scope |
| `osint` | `osint-url`, `url-osint` | Out of scope |
| `pdf-permisos` | — | Out of scope |
| `php-audit` | `php` | Out of scope |
| `php-checklist` | — | Pending |
| `php-cve` | `cve`, `php2shell` | Out of scope |
| `php-static` | `estatico` | Pending |
| `reaver-largo` | — | Out of scope |
| `sdr-check` | `sdr` | Out of scope |
| `ssh-brute` | `ssh` | Out of scope |
| `sshole` | `asshole` | Out of scope |
| `test` | — | Out of scope |
| `variantes` | — | Out of scope |
| `wasm` | — | Out of scope |
| `web-basic` | — | Out of scope |
| `web-login` | — | Out of scope |
| `web-owasp` | `owasp` | Out of scope |
| `web-sqli` | — | Out of scope |
| `wifi-conectar` | `conectar` | Out of scope |
| `wifi-deauth` | `deauth` | Out of scope |
| `wifi-enterprise` | `enterprise` | Out of scope |
| `wifi-escanear` | `escanear` | Pending |
| `wifi-evil-capture` | `evil-capture` | Out of scope |
| `wifi-evil-twin` | `evil-twin` | Out of scope |
| `wifi-kr00k` | — | Out of scope |
| `wifi-krack` | `krack` | Out of scope |
| `wifi-mac` | `mac` | Out of scope |
| `wifi-monitor` | `monitor` | Out of scope |
| `wifi-multi` | `multi` | Out of scope |
| `wifi-pmkid` | `pmkid` | Out of scope |
| `wifi-reset` | `reset` | Out of scope |
| `wifi-super` | `super`, `super-multiattack`, `supermultiattack` | Out of scope |
| `wifi-validas` | `validas` | Out of scope |
| `wifi-wep` | `wep` | Out of scope |
| `wifi-wpa3` | `wpa3` | Out of scope |
| `wifi-wps-pin` | `wps` | Out of scope |
| `wifi-wps-scan` | `wps-scan` | Out of scope |
| `wifi-wpsplinter` | `wpsplinter` | Out of scope |
| `wps-pins` | `pins` | Out of scope |
| `wpsplinter-probar` | `probe` | Out of scope |
| `zip-conocido` | — | Out of scope |
| `archivo` | — | Out of scope |
| `auto` | — | Out of scope |
| `externo` | — | Out of scope |
| `hash` | — | Out of scope |
| `office` | — | Out of scope |
| `wifi` | — | Out of scope |

`fichero-info` returns type, size and extension without reading contents. `checksum` streams SHA-256: `--esperado HEX` compares it with a trusted digest; otherwise it only computes it. Use regular local paths without symlinks. Capture files are not decoded.

`wifi-estado` runs only `netsh wlan show interfaces`. It returns interface names and recognized states without SSIDs or BSSIDs. Localized, restricted or unrecognized output is inconclusive (exit 3).

`osint-campana` correlates phishing campaigns from saved `.eml` files (a file or a folder as `--archivo`): per-message IOCs (relay IPs, DKIM, Feedback-ID, Message-ID pattern, defanged URLs, query tokens) plus values shared by more than one message — the infrastructure that survives rotating compromised sender domains. Offline by default; `python3 core/extras_osint_campana.py RUTA --enriquecer` adds passive RDAP/crt.sh/rDNS enrichment (rdap.org and crt.sh see your IP). JSON output embeds the full document under `data` (`schema_version: 1`).

## Usage

Build with Python 3.13: `python3 tools/make_bundle.py` (requires internet). It writes separate `win32` and `amd64` ZIPs to `dist/`; use `--arch` to select one. Extract the entire ZIP: `runtime/python/` holds embedded CPython 3.13.14 and is not tracked. No universal or ARM64 bundle. Use `amd64` on x64; `win32` is for x86 and can also run under WOW64.

The `.cmd` tries the Windows PowerShell 5.1 facade without changing ExecutionPolicy; if unavailable or blocked it runs Python directly. Quote paths containing spaces or metacharacters according to your shell. The caller’s shell still interprets its own syntax.

```powershell
.\auditor_generico.cmd --tipo fichero-info --archivo "sample file.bin" --json
.\auditor_generico.cmd --lang en --tipo wifi-estado
```

Target: Windows 10 Enterprise LTSC 2021 (21H2, build 19044) x86/x64, only while applicable updates are available. Windows 11 is the preferred x64 route. To update CPython, pin a new 3.13 patch with official embedded archives for both architectures, review the SHA-256 values and rerun the matrix; source releases alone do not update existing bundles.

In a terminal, no arguments opens the menu. `--menu` also opens it. `--tipo` and `--modo` accept registry names; `--idioma` / `--lang` select `es` or `en`, with Spanish the default. `--dry-run` validates without reading file contents or querying the network.

Exit codes: 0 verified operation (or valid plan); 1 digest mismatch; 2 usage or unavailable mode/dependency; 3 insufficient evidence. `--json` emits one object with `schema_version`, `mode`, `rc`, `cause` and `data`; diagnostics go to stderr.

## Validation

Native cells certified on 2026-12-21 in headless QEMU/KVM with Windows 10 Enterprise LTSC 2021 (build 19044): the win32 bundle on native x86 and the AMD64 bundle on native x64 — Python unittest suite OK, `.cmd` launcher `--version` and checksum rc 0 with valid JSON, unknown modes rc 2, `wifi-estado` rc 3 (`evidence_insufficient`) on a VM without WLAN, as designed. The x86 cell also grounded the anti-TOCTOU fixes (no `st_ctime_ns`; lazy NTFS mtime flush). Linux runs portable tests with a `netsh` test double; no network is queried. Both embedded architectures and the direct `.cmd` fallback were also exercised under Wine, which does not certify Windows PowerShell or Windows itself. Windows 11/WOW64 remain uncertified.

On Windows, run `runtime\python\python.exe -X utf8 -m unittest discover -s tests` from the extracted bundle. Also run `tests\test_win_launcher.ps1` in Windows PowerShell 5.1 under the existing policy (if the policy blocks the test script itself, paste its contents into an interactive session; do not change the policy).

Apache-2.0 · [LICENSE](LICENSE) · [NOTICE](NOTICE)
