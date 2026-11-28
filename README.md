# PAN-Hunter-Script

A tool for **finding possible PANs** (*Primary Account Numbers*, i.e. payment card numbers) stored in files on servers and workstations. It supports **PCI DSS** compliance and sensitive-data discovery: it shows where card numbers exist that shouldn't, so they can be deleted, encrypted or taken out of scope.

The project ships three versions that behave the same way and have equivalent options:

| Version | File | Platform | Best for |
|---|---|---|---|
| **PowerShell** | `PAN_Hunter_Script.ps1` | Windows (PowerShell 5.1 / 7+) | Windows hosts, with nothing extra to install |
| **Bash** | `PAN_Hunter_Script.sh` | Linux | Linux servers with the standard GNU tools |
| **Go** | `pan-hunter` (binary) | Windows, Linux and macOS (amd64 / arm64) | Large scans, cross-platform use, parallel scanning |

> **Current version: v1.2.0** (November 2026). See the [changelog](#changelog) for the differences from v1.1.4.

---

## Contents

- [Features](#features)
- [What gets detected](#what-gets-detected)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Options table](#options-table)
  - [PowerShell](#powershell-windows)
  - [Bash](#bash-linux)
  - [Go](#go-cross-platform)
- [Reports](#reports)
- [Verifying report integrity](#verifying-report-integrity)
- [Exit codes](#exit-codes)
- [Security](#security)
- [Known limitations](#known-limitations)
- [Testing](#testing)
- [Repository layout](#repository-layout)
- [Changelog](#changelog)
- [Author](#author)

---

## Features

- Detects **AMEX, VISA and Mastercard** (including the 2-series range) with **Luhn validation**.
- Accepts numbers written **without separators, with dashes or with spaces**.
- Scans **text** (UTF-8, ASCII, Latin-1 and UTF-16), **modern Office documents** (`.docx`, `.xlsx`, `.pptx` and variants) and, on a best-effort basis, **legacy Office** (`.doc`, `.xls`, `.ppt`).
- **Masked PANs** in every report. Optionally shows the BIN (first 6 digits), which PCI DSS allows.
- **Configurable limit on the PANs shown per file** (20 by default). The real total is always counted and reported.
- **LOG, CSV and HTML reports**: one or several formats in the same run.
- **Integrity file** with the SHA-256 or **HMAC-SHA256** of each report.
- A list of **unscanned paths** (permissions, size, damaged files), so a "clean" result can be trusted.
- **Path exclusion**: excluded folders are never traversed.
- **Safe Ctrl+C interruption**: reports are closed properly and marked as partial.
- **Parallel scanning**: several files at once in the Bash and Go versions.

---

## What gets detected

| Brand | Prefix | Length | Accepted formats |
|---|---|---|---|
| AMEX | 34, 37 | 15 digits | `378282246310005` · `3782 822463 10005` · `3782-822463-10005` |
| VISA | 4 | 16 digits | `4111111111111111` · `4111 1111 1111 1111` · `4111-1111-1111-1111` |
| Mastercard | 51–55, 2221–2720 | 16 digits | Same as VISA |

Rules applied to every match:

1. **The same separator throughout the number**: `4111-1111 1111-1111` (mixed) is discarded.
2. **It can't be part of a longer number**: nothing is detected in `94111111111111111`.
3. **It must pass the Luhn check**: this removes about 90% of random matches.

Reference regular expression (PCRE), used by the PowerShell and Bash versions. The Go version implements the same rules with its own matcher, because Go's regex engine doesn't support lookbehind or backreferences:

```
(?<![0-9])(?:3[47][0-9]{2}([- ]?)[0-9]{6}\1[0-9]{5}|(?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)([- ]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4})(?![0-9])
```

Out of scope: Discover, JCB, Diners, UnionPay, 13- or 19-digit VISA, and numbers separated by dots, underscores or tabs.

---

## Requirements

### PowerShell
- Windows PowerShell **5.1** or PowerShell **7+**.
- Read access to the paths being scanned (running as administrator is recommended to cover the whole disk).

### Bash
- **bash 4+**, **GNU find**, **GNU grep with `-P` (PCRE) support**, `xargs`, `awk` (gawk or mawk), `sed`, `sha256sum`, `realpath` and `mktemp`.
- Optional: **`unzip`** for Office documents (without it, they're reported as unscanned) and **`iconv`** for UTF-16 files.
- Running as root is recommended, or with an account that has the `CAP_DAC_READ_SEARCH` capability.

### Go
- **Nothing to run it**: the binary is self-contained and has no external dependencies.
- To build it: **Go 1.21 or later**.

---

## Installation

### PowerShell

```powershell
# Unblock the downloaded script and allow it to run in the current session
Unblock-File .\Tekium_PAN_Hunter_Script.ps1
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

> The file is saved as **UTF-8 with BOM**. Keep that encoding if you edit it: without the BOM, Windows PowerShell 5.1 garbles accented characters.
>
> In production, **sign the script** (`Set-AuthenticodeSignature`) and use the `AllSigned` execution policy.

### Bash

```bash
chmod 700 Tekium_PAN_Hunter_Script.sh
```

### Go

You can use the prebuilt binaries in the `bin/` folder. Check their integrity first against `SHA256SUMS.txt`:

```bash
sha256sum -c SHA256SUMS.txt          # Linux
shasum -a 256 -c SHA256SUMS.txt      # macOS
```

```powershell
Get-FileHash .\tekium-pan-hunter-windows-amd64.exe -Algorithm SHA256
```

Or build from source (recommended for production):

```bash
cd Go
go test ./...
go build -trimpath -ldflags="-s -w" -o tekium-pan-hunter .

# Cross-compiling
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o tekium-pan-hunter.exe .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o tekium-pan-hunter-linux-arm64 .
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o tekium-pan-hunter-macos-arm64 .
```

> The prebuilt binaries aren't signed, so **Windows SmartScreen** and **macOS Gatekeeper** will show a warning. To distribute them internally, sign them with your organization's certificate.

---

## Usage

### Options table

| Purpose | PowerShell | Bash | Go | Default |
|---|---|---|---|---|
| Search path | `-search_path` | `-p` | `-p` / `-search_path` | `C:\` (Windows) · `/` (Linux/macOS) |
| File extensions | `-filters` | `-f` | `-f` / `-filters` | `txt,csv,log` |
| Excluded paths | `-exclude_path` | `-e` | `-e` / `-exclude_path` | — |
| Max PANs shown per file (0 = all) | `-max_pans_per_file` | `-m` | `-m` / `-max_pans_per_file` | `20` |
| Report formats (`log`, `csv`, `html`) | `-report_format` | `-r` | `-r` / `-report_format` | `log` |
| Output folder | `-output_path` | `-o` | `-o` / `-output_path` | current folder |
| Max file size in MB (0 = no limit) | `-max_file_size_mb` | `-s` | `-s` / `-max_file_size_mb` | `0` |
| Show BIN (first 6 digits) | `-show_bin` | `-b` | `-b` / `-show_bin` | no |
| CSV delimiter | `-csv_delimiter` | `-d` | `-d` / `-csv_delimiter` | `,` |
| HMAC key | `-hmac_key` (SecureString) | `-k FILE` | `-k FILE` / `-k -` (stdin) | — |
| Files scanned in parallel | — | `-j` | `-j` / `-threads` | available cores |
| Don't cross file systems | — | `-x` | `-x` / `-one_file_system` | no |
| Don't restrict report permissions | `-no_acl` | — | `-no_acl` | no |
| Help | `Get-Help .\script.ps1 -Full` | `-h` | `-h` | — |

The Bash and Go versions also accept the **v1.1 positional syntax**:

```
script PATH FILTERS EXCLUSIONS
```

### PowerShell (Windows)

```powershell
# Basic scan of C:\Users
.\Tekium_PAN_Hunter_Script.ps1 -search_path "C:\Users"

# Include Office documents, exclude a folder and generate all three reports
.\Tekium_PAN_Hunter_Script.ps1 -search_path "C:\Users" `
    -filters '*.txt','*.csv','*.log','*.docx','*.xlsx' `
    -exclude_path "C:\Users\Public" `
    -max_pans_per_file 10 `
    -report_format log,csv,html `
    -output_path "C:\Audit"

# Sign the reports with HMAC
$k = Read-Host -AsSecureString "HMAC key"
.\Tekium_PAN_Hunter_Script.ps1 -search_path "D:\" -report_format csv,html -hmac_key $k
```

### Bash (Linux)

```bash
# Basic scan of /home
sudo ./Tekium_PAN_Hunter_Script.sh -p /home

# Office documents, exclusions, 10 PANs per file and all three reports
sudo ./Tekium_PAN_Hunter_Script.sh -p /home -f txt,csv,log,docx,xlsx \
     -e /home/shared,/home/backup -m 10 -r log,csv,html -o /root/audit

# Whole system without entering NFS/CIFS mounts, 8 processes, HMAC-signed reports
sudo ./Tekium_PAN_Hunter_Script.sh -p / -x -j 8 -r csv,html -k /root/.pan_hunter_key
```

### Go (cross-platform)

```powershell
# Windows: put lists IN QUOTES. Without quotes, PowerShell passes them as separate arguments.
.\tekium-pan-hunter-windows-amd64.exe -p "D:\Data" -f "txt,csv,log,docx,xlsx" `
    -e "D:\Data\Backup" -m 10 -r "log,csv,html" -o "C:\Audit"
```

```bash
# Linux
sudo ./tekium-pan-hunter-linux-amd64 -p /srv -f txt,csv,log,docx -e /srv/backup -r log,csv,html -j 8

# macOS
sudo ./tekium-pan-hunter-macos-arm64 -p /Users -f txt,csv,docx,xlsx -r html

# HMAC key from standard input (it stays out of shell history and the process list)
printf '%s' "$KEY" | ./tekium-pan-hunter-linux-amd64 -p /srv -r csv,html -k -
```

---

## Reports

> The console output and the report contents are in **Spanish**.

### Location

| Version | Where they're saved |
|---|---|
| PowerShell | In `-output_path`, named `tekium_pan_hunter_<HOST>_<DATE>.log/.csv/.html`, `..._no_escaneados.csv` and `.integridad.txt` |
| Bash and Go | In a new folder `tekium_pan_hunter_<HOST>_<DATE>.<RANDOM>/` inside `-o`, containing `reporte.log`, `reporte.csv`, `no_escaneados.csv` (unscanned paths), `reporte.html` and `integridad.txt` (integrity file) |

Every run creates new files and never overwrites earlier reports.

### Formats

**LOG**: the same text shown on the console, with a header, findings per file, a summary and the list of unscanned paths.

```
Possible PAN's found in: /home/ana/My Documents/customer payments.csv
  línea 1                        VISA        XXXX XXXX XXXX 1111
  línea 2                        MASTERCARD  XXXXXXXXXXXX4444
  línea 3                        AMEX        XXXX-XXXXXX-X0005
  Total possible PAN's: 3 (únicos: 3)
```

**CSV**: one row per PAN shown. It's encoded as UTF-8 with BOM, so Excel displays accented characters correctly, and it's protected against formula injection.

| Hostname | Archivo (file) | Ubicacion (location) | Marca (brand) | PAN_Enmascarado (masked PAN) | Total_PANs_Archivo | PANs_Unicos_Archivo | Fecha_Escaneo (scan date) |
|---|---|---|---|---|---|---|---|

If any paths couldn't be scanned, `no_escaneados.csv` is also created with the columns `Hostname, Ruta (path), Motivo (reason), Fecha_Escaneo`.

> If your Excel expects a semicolon as the separator (regional settings), use `-d ";"`.

**HTML**: a self-contained report with no JavaScript and a Content Security Policy. It includes summary cards, the scan parameters, one section per file with findings (marked "+N not shown" when the limit applies) and the details of unscanned paths.

**Location of each PAN**:
- `línea N` (line N) in text files.
- `UTF-16 línea N` in UTF-16 files (the PowerShell version shows just `línea N`).
- `word/document.xml línea N` (the internal part of the document) in modern Office files.
- `binario línea N` in legacy Office files (in PowerShell: `binario (ASCII) línea N` or `binario (UTF-16) línea N`).

---

## Verifying report integrity

`integridad.txt` contains one line per report:

```
SHA256  cc919d636910ae24b60e3b67890411d199513471c1772c8ca00e7991c31b3eba  reporte.log
```

Without a key, **SHA-256** is used. That detects accidental corruption but not deliberate tampering, because whoever modifies a report can recompute its hash. For real integrity evidence, use an **HMAC** key that people with access to the reports don't know, or send `integridad.txt` to an external system (SIEM, remote syslog).

```bash
# SHA-256
sha256sum reporte.log                                  # Linux
shasum -a 256 reporte.log                              # macOS
```

```powershell
Get-FileHash .\reporte.log -Algorithm SHA256           # Windows (the hash is printed in uppercase)
```

```bash
# HMAC-SHA256 (do this on a trusted machine: the key is visible as an openssl argument)
openssl dgst -sha256 -hmac "$(cat key.txt)" reporte.log
```

All three versions compute the HMAC the same way `openssl` does. A trailing newline in the key file is ignored.

---

## Exit codes

Available in the **Bash and Go** versions, useful for automating with cron, Task Scheduler or pipelines:

| Code | Meaning |
|---|---|
| `0` | No PANs found |
| `1` | PANs found |
| `2` | Usage or configuration error |
| `130` | Scan interrupted (Ctrl+C); the reports are partial and marked **INTERRUMPIDO** (interrupted) |

---

## Security

This tool usually runs with elevated privileges, and its reports, even though masked, show **where card data is stored**. That's why it applies these measures:

| Measure | PowerShell | Bash | Go |
|---|:-:|:-:|:-:|
| Masked PANs in every report | ✓ | ✓ | ✓ |
| Restricted report permissions (ACL on Windows, 0700/0600 on Linux/macOS) | ✓ | ✓ | ✓ |
| Randomly named output folder and exclusive file creation (prevents symlink attacks) | — | ✓ | ✓ |
| Optional HMAC-SHA256 | ✓ | ✓ | ✓ |
| The HMAC key is never passed as a process argument | ✓ | ✓ | ✓ |
| Doesn't follow symbolic links or junctions | ✓ | ✓ | ✓ |
| Zip bomb protection (256 MB per document) | ✓ | ✓ | ✓ |
| CSV protected against formula injection | ✓ | ✓ | ✓ |
| HTML with escaped content and a Content Security Policy | ✓ | ✓ | ✓ |
| Control characters in file names escaped (console and log) | — | — | ✓ |
| Unscanned paths reported (no silenced errors) | ✓ | ✓ | ✓ |
| Full PANs are held in memory only while each file is being scanned | ✓ | ✓ | ✓ |

Operating recommendations:

- **Least privilege**: instead of a domain admin or root account, use a dedicated service account with read-only access to the paths being scanned.
- **Store reports in a controlled location** and delete them once they're no longer needed: they show where sensitive data is.
- **Sign the scripts and binaries** before distributing them.
- **Don't test with real data**: use the public test numbers in the [Testing](#testing) section.

---

## Known limitations

- **Legacy Office** (`.doc`, `.xls`, `.ppt`): scanning is best-effort, because these binary formats can fragment text.
- **PDFs, images and archives** (`.zip`, `.7z`, `.rar` and similar) aren't scanned.
- **Excel** stores numbers with 15 digits of precision, so a 16-digit PAN typed as a number in a cell gets altered and can't be detected. It is detected when stored as text.
- **Bash**: files whose name contains a newline aren't scanned, but they're reported as unscanned. The Go version does scan them.
- **PowerShell**: doesn't scan in parallel, has no `-x` and doesn't return exit codes. For large scans on Windows, use the Go version.
- **Go on Windows**: `-x` has no effect, because the traversal already doesn't follow junctions or links to other volumes.

---

## Testing

Use **public test numbers** (they don't belong to real cards):

| Number | Brand |
|---|---|
| `4111111111111111` · `4012888888881881` | VISA |
| `5555555555554444` · `5105105105105100` · `2223003122003222` | Mastercard |
| `378282246310005` | AMEX |

Quick test on Linux:

```bash
mkdir -p /tmp/pan_test
printf 'payment 4111 1111 1111 1111\namex 3782-822463-10005\nbad 4111111111111112\n' > /tmp/pan_test/data.txt
./Tekium_PAN_Hunter_Script.sh -p /tmp/pan_test -r log,html -o /tmp
# Expected result: 2 PANs (the third one fails Luhn)
```

The Go version includes unit tests for the matcher. They cover a PAN split across read buffers, UTF-16, Office XML and false positives:

```bash
cd Go && go test -v ./...
```

---

## Repository layout

```
PAN-Hunter-Script/
├── README.md
├── Windows/
│   └── Tekium_PAN_Hunter_Script.ps1
├── Linux/
│   └── Tekium_PAN_Hunter_Script.sh
└── Go/
    ├── go.mod
    ├── main.go               # options, traversal and orchestration
    ├── scanner.go            # detection, Luhn, masking and format readers
    ├── report.go             # console, LOG, CSV, HTML and integrity
    ├── platform_unix.go      # Linux / macOS
    ├── platform_windows.go   # console colors and ACL on Windows
    ├── scanner_test.go
    ├── README.md
    └── bin/                  # prebuilt binaries and SHA256SUMS.txt
```

---

## Changelog

### v1.2.0 (November 2026)

**New Go version**: cross-platform, with parallel scanning and no external dependencies.

**Detection fixes**:
- AMEX is now detected correctly (15 digits, prefixes 34/37). It used to look for 16 digits starting with 3, which mistook JCB and Diners cards for AMEX.
- Added the Mastercard 2221–2720 range and narrowed the 5 range to 51–55.
- No more false positives inside longer numbers or from numbers with mixed separators.
- **PowerShell**: fixed the path shown in the log (`"$_.FullName"` ⇒ `"$($_.FullName)"`).
- **Bash**: files with spaces in their names are now scanned, and excluded folders are no longer reported as files.
- Files containing NUL bytes and UTF-16 files are now scanned; before, they were silently skipped.
- `.docx`, `.xlsx` and `.pptx` documents are now actually scanned by reading their XML content.
- The "No PAN's found" message now appears when it should.

**New options**:
- Limit on the PANs shown per file (`-max_pans_per_file` / `-m`, 20 by default).
- **CSV and HTML** reports, in addition to the LOG.
- Max file size, visible BIN, CSV delimiter, HMAC key and parallel processes.
- Named options in Bash (`getopts`), while keeping the old positional syntax.

**Performance**:
- One regular expression instead of nine, and no external processes per match.
- Excluded folders, `/proc`, `/sys`, `/dev` and `/run` are no longer traversed.
- Buffered report writing, instead of reopening the file for every line.
- The progress bar updates every 500 ms instead of on every file.
- Bash scans in parallel with `xargs -P`. Go scans in parallel with a worker pool and was about 6 times faster than Bash in testing.

**Security**:
- Fixed a **symlink attack** vulnerability in Bash: the log and `hash.txt` had predictable names in the current directory.
- Restricted report permissions and exclusive file creation.
- Optional HMAC-SHA256, and one hash per report with a name unique to each run.
- Unscanned paths are reported instead of errors being silenced.
- Protection against zip bombs, CSV formula injection and malicious content in the HTML.

### v1.1.4 (February 2024)
- Previous release for Windows (PowerShell) and Linux (Bash).

---

## Author

**Erick Roberto Rodríguez Rodríguez**
- Email: erodriguez@tekium.mx · erickrr.tbd93@gmail.com
- GitHub: [erickrr-bd/PAN-Hunter-Script](https://github.com/erickrr-bd/PAN-Hunter-Script)

> This tool identifies **possible** PANs. Review the results before taking any remediation action: there may be false positives (numbers that pass Luhn without being cards) and false negatives (unsupported formats). Using it doesn't replace a formal PCI DSS compliance assessment.
