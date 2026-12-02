# PAN-Hunter-Script (Go) v1.3.0

Cross-platform version (Windows, Linux and macOS) of PAN-Hunter-Script. It has the same
options and behavior as the PowerShell and Bash versions, and scans several files in
parallel.

It has no external dependencies: it only uses the Go standard library.

## Build

Requires Go 1.21 or later.

```bash
go test ./...                                   # matcher tests
go build -trimpath -ldflags="-s -w" -o pan-hunter .

# Cross-compiling (from any operating system)
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o pan-hunter.exe .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o pan-hunter-linux-arm64 .
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o pan-hunter-macos-arm64 .
```

In PowerShell: `$env:GOOS="linux"; $env:GOARCH="amd64"; go build ...`

## Usage

```
pan-hunter -h
```

| Short | Long | Description | Default |
|---|---|---|---|
| `-p` | `-search_path` | Path or paths to search, comma-separated | `C:\` on Windows, `/` on Linux/macOS |
| `-f` | `-filters` | Comma-separated extensions | `txt,csv,log` |
| `-e` | `-exclude_path` | Comma-separated paths to exclude | — |
| `-m` | `-max_pans_per_file` | Max PANs shown per file (0 = all) | `20` |
| `-r` | `-report_format` | `log`, `csv`, `html` (one or more) | `log` |
| `-o` | `-output_path` | Folder where the reports folder is created | current folder |
| `-s` | `-max_file_size_mb` | Max file size in MB (0 = no limit) | `0` |
| `-b` | `-show_bin` | Show the BIN (first 6 digits) | no |
| `-d` | `-csv_delimiter` | CSV delimiter | `,` |
| `-k` | `-hmac_key_file` | File with the HMAC key (`-` = standard input) | — |
| `-j` | `-threads` | Files scanned in parallel | available cores |
| `-x` | `-one_file_system` | Don't cross into other file systems (Linux/macOS) | no |
| | `-no_acl` | Don't restrict the permissions of the reports folder | no |

It also accepts the v1.1 positional syntax: `pan-hunter PATHS FILTERS EXCLUSIONS`.

### Multiple search paths

`-p` accepts one path or several comma-separated paths. Before scanning:

- duplicate paths are removed;
- a path nested inside another search path is skipped (`/srv/data/sub` is already covered by `/srv/data`), so no file is reported twice;
- a path inside an excluded path is skipped with a warning. The program only stops with an error when every path is excluded;
- on Windows, `D:` means the root of the drive.

**In PowerShell, quote lists** (`-p "C:\Users,D:\Data"`, `-r "log,html"`). Without quotes,
PowerShell passes them as separate arguments.

### Examples

```powershell
.\pan-hunter-windows-amd64.exe -p "C:\Users,D:\Data" -f "txt,csv,log,docx,xlsx" -e "D:\Data\Backup" -m 10 -r "log,csv,html" -o "C:\Audit"
```

```bash
sudo ./pan-hunter-linux-amd64 -p /home,/srv/data -f txt,csv,log,docx -e /srv/data/backup -r log,csv,html -j 8
printf '%s' "$KEY" | ./pan-hunter-linux-amd64 -p /srv -r csv,html -k -
```

## Reports

Every run creates a new folder `pan_hunter_<HOST>_<DATE>.<RANDOM>/` inside `-o` containing:

| File | Contents |
|---|---|
| `report.log` | Console output: header, findings per file, summary and unscanned paths |
| `report.csv` | One row per PAN shown: `Hostname, File, Location, Brand, Masked_PAN, Total_PANs_In_File, Unique_PANs_In_File, Scan_Date` |
| `unscanned.csv` | Paths that couldn't be scanned: `Hostname, Path, Reason, Scan_Date` |
| `report.html` | Self-contained HTML report (no JavaScript, with a Content Security Policy) |
| `integrity.txt` | SHA-256 or HMAC-SHA256 of each report |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No PANs found |
| 1 | PANs found |
| 2 | Usage or configuration error |
| 130 | Scan interrupted with Ctrl+C (partial reports, marked INTERRUPTED) |

## What gets scanned

- **Text** (UTF-8, ASCII, Latin-1 and UTF-16 with a BOM), read in blocks: memory use stays constant even for huge files or files that are a single line.
- **Office Open XML** (`.docx/.docm/.dotx/.xlsx/.xlsm/.xltx/.pptx/.pptm`): the internal XML parts are read. There's protection against zip bombs (at most 256 MB uncompressed per document).
- **Legacy Office** (`.doc/.xls/.ppt`): best effort, looking for ASCII and UTF-16 text inside the binary file.
- **Brands detected**: AMEX (34/37, 15 digits), VISA (4, 16 digits) and Mastercard (51–55 and 2221–2720, 16 digits). Numbers can be written without separators, with dashes or with spaces (the same separator throughout), and every number is validated with Luhn.

## Security

- Reports are saved in a new, randomly named folder. On Linux/macOS it has 0700 permissions and the files 0600; on Windows it gets a protected ACL that grants access only to SYSTEM, Administrators and the current user.
- Report files are created exclusively (`O_EXCL`), so their writes can't be hijacked with a symbolic link.
- Symbolic links and junctions aren't followed, and `/proc`, `/sys`, `/dev` and `/run` are skipped.
- Full PANs are kept in memory only while each file is being scanned. Reports contain only masked PANs.
- File names with control characters are escaped on the console and in the log. The CSV is protected against formula injection, and the HTML uses a Content Security Policy.
- The HMAC key is read from a file or standard input, never from an argument (which would be visible in the process list).
- Anything that couldn't be scanned (permissions, size, damaged files) is listed in the report as "unscanned".
