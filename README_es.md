# Generic Auditor — Windows
[Español](README_es.md) · [English](README.md)

## Proyectos hermanos

| Familia | Plataforma | Repositorio |
| --- | --- | --- |
| Generic Auditor | Linux | [generic-auditor](https://github.com/nachobh/generic-auditor/blob/main/README_es.md) |
| Generic Auditor | macOS | [generic-auditor-mac](https://github.com/nachobh/generic-auditor-mac/blob/main/README_es.md) |
| Forge Media | Linux | [forge-media](https://github.com/nachobh/forge-media/blob/main/README_es.md) |
| Forge Media | Windows | [forge-media-win](https://github.com/nachobh/forge-media-win/blob/main/README_es.md) |
| Forge Media | macOS | [forge-media-mac](https://github.com/nachobh/forge-media-mac/blob/main/README_es.md) |

## Alcance

Diagnóstico local y de solo lectura. Sin escaneo de redes vecinas, captura, recuperación de credenciales ni reenvío al motor Linux.

| Modo | Alias | Estado |
| --- | --- | --- |
| `fichero-info` | — | Portado |
| `checksum` | — | Portado |
| `wifi-estado` | — | Adaptado |
| `osint-campana` | `campana-phishing`, `phishing-campana` | Adaptado |
| `ble-recon` | `ble` | Fuera de alcance |
| `bt-audit` | — | Pendiente |
| `bt-gatt` | — | Fuera de alcance |
| `bt-probe` | — | Fuera de alcance |
| `bt-scan` | — | Fuera de alcance |
| `captura-wifi` | `captura` | Fuera de alcance |
| `captura-wps` | — | Fuera de alcance |
| `cert-crack` | — | Fuera de alcance |
| `cred-scan` | `cred` | Fuera de alcance |
| `demo` | — | Fuera de alcance |
| `dni-utils` | `dni` | Pendiente |
| `eventos` | `bitacora` | Pendiente |
| `firmware-yara` | `firmware` | Pendiente |
| `ftp-brute` | `ftp` | Fuera de alcance |
| `java-audit` | `java`, `jvm` | Pendiente |
| `litellm-check` | `litellm` | Fuera de alcance |
| `live-scan` | `escaneo-vivo`, `vivo` | Fuera de alcance |
| `mascara-larga` | — | Fuera de alcance |
| `mitm-arp` | `mitm` | Fuera de alcance |
| `node2shell` | `brotli`, `node` | Fuera de alcance |
| `osint` | `osint-url`, `url-osint` | Fuera de alcance |
| `pdf-permisos` | — | Fuera de alcance |
| `php-audit` | `php` | Fuera de alcance |
| `php-checklist` | — | Pendiente |
| `php-cve` | `cve`, `php2shell` | Fuera de alcance |
| `php-static` | `estatico` | Pendiente |
| `reaver-largo` | — | Fuera de alcance |
| `sdr-check` | `sdr` | Fuera de alcance |
| `ssh-brute` | `ssh` | Fuera de alcance |
| `sshole` | `asshole` | Fuera de alcance |
| `test` | — | Fuera de alcance |
| `variantes` | — | Fuera de alcance |
| `wasm` | — | Fuera de alcance |
| `web-basic` | — | Fuera de alcance |
| `web-login` | — | Fuera de alcance |
| `web-owasp` | `owasp` | Fuera de alcance |
| `web-sqli` | — | Fuera de alcance |
| `wifi-conectar` | `conectar` | Fuera de alcance |
| `wifi-deauth` | `deauth` | Fuera de alcance |
| `wifi-enterprise` | `enterprise` | Fuera de alcance |
| `wifi-escanear` | `escanear` | Pendiente |
| `wifi-evil-capture` | `evil-capture` | Fuera de alcance |
| `wifi-evil-twin` | `evil-twin` | Fuera de alcance |
| `wifi-kr00k` | — | Fuera de alcance |
| `wifi-krack` | `krack` | Fuera de alcance |
| `wifi-mac` | `mac` | Fuera de alcance |
| `wifi-monitor` | `monitor` | Fuera de alcance |
| `wifi-multi` | `multi` | Fuera de alcance |
| `wifi-pmkid` | `pmkid` | Fuera de alcance |
| `wifi-reset` | `reset` | Fuera de alcance |
| `wifi-super` | `super`, `super-multiattack`, `supermultiattack` | Fuera de alcance |
| `wifi-validas` | `validas` | Fuera de alcance |
| `wifi-wep` | `wep` | Fuera de alcance |
| `wifi-wpa3` | `wpa3` | Fuera de alcance |
| `wifi-wps-pin` | `wps` | Fuera de alcance |
| `wifi-wps-scan` | `wps-scan` | Fuera de alcance |
| `wifi-wpsplinter` | `wpsplinter` | Fuera de alcance |
| `wps-pins` | `pins` | Fuera de alcance |
| `wpsplinter-probar` | `probe` | Fuera de alcance |
| `zip-conocido` | — | Fuera de alcance |
| `archivo` | — | Fuera de alcance |
| `auto` | — | Fuera de alcance |
| `externo` | — | Fuera de alcance |
| `hash` | — | Fuera de alcance |
| `office` | — | Fuera de alcance |
| `wifi` | — | Fuera de alcance |

`fichero-info` devuelve tipo, tamaño y extensión sin leer el contenido. `checksum` calcula SHA-256 en streaming: con `--esperado HEX` compara con un digest de confianza; sin él solo calcula. Usa rutas locales regulares sin enlaces. Los archivos de captura no se decodifican.

`wifi-estado` solo ejecuta `netsh wlan show interfaces`. Devuelve nombres de interfaz y estados reconocidos, sin SSID ni BSSID. Una salida localizada, restringida o no reconocida es inconcluyente (código 3).

`osint-campana` correlaciona campañas de phishing desde correos `.eml` guardados (un fichero o una carpeta como `--archivo`): IOCs por mensaje (IPs de rebote, DKIM, Feedback-ID, patrón de Message-ID, URLs des-armadas, tokens de consulta) más los valores compartidos por más de un mensaje — la infraestructura que sobrevive a la rotación de dominios remitentes comprometidos. Offline por defecto; `python3 core/extras_osint_campana.py RUTA --enriquecer` añade el enriquecimiento pasivo RDAP/crt.sh/rDNS (rdap.org y crt.sh ven tu IP). Con `--json` el documento completo viaja en `data` (`schema_version: 1`).

## Uso

Construye en Python 3.13 con `python3 tools/make_bundle.py` (requiere internet). Produce ZIP separados `win32` y `amd64` en `dist/`; `--arch` permite elegir uno. Extrae el ZIP completo: `runtime/python/` contiene CPython embebible 3.13.14 y no se versiona. No hay bundle universal ni ARM64. Usa `amd64` en x64; `win32` es para x86 y puede usarse bajo WOW64.

El `.cmd` intenta usar la fachada de Windows PowerShell 5.1 sin cambiar ExecutionPolicy; si no está disponible o se bloquea, ejecuta Python directamente. Pon entre comillas las rutas con espacios o metacaracteres según tu shell. El shell del llamador todavía interpreta su propia sintaxis.

```powershell
.\auditor_generico.cmd --tipo fichero-info --archivo "sample file.bin" --json
.\auditor_generico.cmd --lang en --tipo wifi-estado
```

Objetivo Windows 10 Enterprise LTSC 2021 (21H2, compilación 19044) x86/x64, solo con actualizaciones aplicables. Windows 11 es la vía x64 preferida. Para actualizar CPython, fija otra revisión 3.13 con embebibles oficiales de ambas arquitecturas, revisa los SHA-256 y repite la matriz; las publicaciones de código por sí solas no actualizan ZIP existentes.

En una terminal, sin argumentos se muestra el menú. También puedes usar `--menu`. `--tipo` y `--modo` aceptan nombres del registro; `--idioma` / `--lang` eligen `es` o `en`, con español por defecto. `--dry-run` valida sin leer contenido ni consultar la red.

Códigos: 0 operación verificada (o plan válido); 1 digest distinto; 2 uso o modo/dependencia no disponible; 3 evidencia insuficiente. `--json` emite un objeto con `schema_version`, `mode`, `rc`, `cause` y `data`; los diagnósticos van a stderr.

## Validación

Celdas nativas certificadas el 21-12-2026 en QEMU/KVM headless con Windows 10 Enterprise LTSC 2021 (build 19044): el ZIP win32 en x86 nativo y el ZIP AMD64 en x64 nativo — suite unittest Python OK, `--version` y checksum del lanzador `.cmd` rc 0 con JSON válido, modos desconocidos rc 2, `wifi-estado` rc 3 (`evidence_insufficient`) en una VM sin WLAN, como toca. La celda x86 además asentó los arreglos anti-TOCTOU (sin `st_ctime_ns`; flush perezoso de mtime en NTFS). En Linux se ejecutan pruebas portables con un doble de `netsh`; no se consulta ninguna red. Los dos intérpretes embebidos y la ruta directa del `.cmd` se probaron además con Wine, lo que no certifica Windows PowerShell ni Windows. Siguen sin certificar Windows 11/WOW64.

En Windows, desde el bundle, ejecuta `runtime\python\python.exe -X utf8 -m unittest discover -s tests`. Ejecuta también `tests\test_win_launcher.ps1` en Windows PowerShell 5.1 con la política vigente (si la política bloquea el propio archivo de pruebas, pega su contenido en una sesión interactiva, no cambies la política).

Apache-2.0 · [LICENSE](LICENSE) · [NOTICE](NOTICE)
