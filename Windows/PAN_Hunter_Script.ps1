<#
.SYNOPSIS
PowerShell script that searches for possible PANs (payment card numbers) on Windows systems.

.DESCRIPTION
PAN-Hunter-Script searches one or more paths for possible PANs using a compiled regular
expression and Luhn validation. It supports text files, Office Open XML documents
(.docx/.xlsx/.pptx and their macro-enabled variants) and, on a best-effort basis,
legacy binary Office documents (.doc/.xls/.ppt).

It generates LOG, CSV and/or HTML reports, plus an integrity file with the SHA-256
hash (or HMAC-SHA256 when a key is provided) of each report.

.PARAMETER search_path
One or more paths to search. Accepts a single path, a comma-separated list in one
string ("C:\Users,D:\Data") or a PowerShell array ('C:\Users','D:\Data').
Default: C:\

.PARAMETER filters
File patterns to scan (wildcards). Accepts a comma-separated list or an array.
Default: '*.txt','*.csv','*.log'

.PARAMETER exclude_path
One or more paths to exclude from the search (they are not traversed).
Accepts a comma-separated list or an array.

.PARAMETER max_pans_per_file
Maximum number of PANs shown per file in the reports. Default: 20.
Use 0 to show all of them. The real total is always counted and reported.

.PARAMETER report_format
Report formats to generate: log, csv, html (one or more). Default: log

.PARAMETER output_path
Folder where the reports are saved. Default: current folder.

.PARAMETER max_file_size_mb
Maximum size (MB) of a file to scan. 0 = no limit (default).
Larger files are listed as "unscanned".

.PARAMETER show_bin
Shows the first 6 digits (BIN) in addition to the last 4, as PCI DSS allows.
By default only the last 4 digits are shown.

.PARAMETER csv_delimiter
CSV delimiter. Default ','. Use ';' if your Excel expects semicolons.

.PARAMETER hmac_key
Key (SecureString) used to sign the reports with HMAC-SHA256 instead of plain SHA-256.

.PARAMETER no_acl
Do not restrict the permissions (ACL) of the generated reports.

.EXAMPLE
PS> .\PAN_Hunter_Script.ps1 -search_path "C:\Users"

.EXAMPLE
PS> .\PAN_Hunter_Script.ps1 -search_path "C:\Users,D:\Data,E:\Shares" -filters "*.txt,*.csv,*.log,*.docx,*.xlsx" -exclude_path "D:\Data\Backup" -report_format "log,csv,html"

.EXAMPLE
PS> .\PAN_Hunter_Script.ps1 -search_path 'C:\Users','D:\Data' -max_pans_per_file 50 -report_format html -output_path "C:\Audit"

.EXAMPLE
PS> $k = Read-Host -AsSecureString "HMAC key"
PS> .\PAN_Hunter_Script.ps1 -search_path "D:\" -report_format csv,html -hmac_key $k

.EXAMPLE
C:\> powershell.exe -ExecutionPolicy Bypass -File .\PAN_Hunter_Script.ps1 -search_path "C:\Users,D:\Data" -report_format "log,html"

.LINK
https://github.com/erickrr-bd/PAN-Hunter-Script
#>
[CmdletBinding()]
Param(
    [ValidateNotNullOrEmpty()]
    [string[]] $search_path = @('C:\'),

    [ValidateNotNullOrEmpty()]
    [string[]] $filters = @('*.txt', '*.csv', '*.log'),

    [string[]] $exclude_path,

    [ValidateRange(0, [int]::MaxValue)]
    [int]      $max_pans_per_file = 20,

    [string[]] $report_format = @('log'),

    [string]   $output_path = (Get-Location).Path,

    [ValidateRange(0, [int]::MaxValue)]
    [int]      $max_file_size_mb = 0,

    [switch]   $show_bin,

    [char]     $csv_delimiter = ',',

    [System.Security.SecureString] $hmac_key,

    [switch]   $no_acl
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$PROJECT = 'PAN-Hunter-Script'
$VERSION = 'v1.3.0'
$VERSION_DATE = 'November 2026'
$PROJECT_URL = 'https://github.com/erickrr-bd/PAN-Hunter-Script'

# Limit for what is fully loaded into memory (ZIP entries and legacy binary files).
# Protects against "zip bombs" and huge files.
$MAX_IN_MEMORY_BYTES = 256MB

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

#region ---------------------------------------------------------------- Helpers

# Splits values that may come as an array, as a comma-separated string, or both.
# Allows -search_path "C:\a,D:\b" (also from cmd.exe / -File) and -search_path 'C:\a','D:\b'.
function Split-List {
    param([AllowNull()][string[]] $Values)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Values)) {
        if ($null -eq $v) { continue }
        foreach ($part in $v.Split(',')) {
            $t = $part.Trim().Trim('"', "'")
            if ($t) { $out.Add($t) }
        }
    }
    return $out.ToArray()   # callers wrap the call in @() to always get an array
}

# Full path without a trailing separator ("C:\" -> "C:"), used for comparisons.
function Get-NormalizedPath {
    param([Parameter(Mandatory = $true)][string] $Path)
    if ($Path -match '^[A-Za-z]:$') { $Path += '\' }   # "D:" would otherwise mean "current folder on D:"
    return [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
}

# True if $Child is $Parent or is inside it (both normalized).
function Test-IsWithin {
    param([string] $Child, [string] $Parent)
    return $Child.Equals($Parent, [System.StringComparison]::OrdinalIgnoreCase) -or
    $Child.StartsWith($Parent + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-InnermostMessage {
    param($Exception)
    $ex = $Exception
    while ($null -ne $ex.InnerException) { $ex = $ex.InnerException }
    return $ex.Message
}

#endregion

#region ---------------------------------------------------------------- Detection

# A single compiled regex:
#  - AMEX: 15 digits, 34/37, 4-6-5 format
#  - VISA: 16 digits, starts with 4
#  - Mastercard: 16 digits, 51-55 or 2221-2720
#  - The separator (none, '-' or ' ') must be the same across the whole number (\1, \2)
#  - (?<![0-9]) / (?![0-9]) avoid matches inside longer numbers
#  - [0-9] instead of \d: in .NET, \d also matches Unicode digits (Arabic, etc.)
$PanRegex = [regex]::new(
    '(?<![0-9])(?:' +
    '3[47][0-9]{2}([- ]?)[0-9]{6}\1[0-9]{5}' +
    '|(?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)' +
    '([- ]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4}' +
    ')(?![0-9])',
    [System.Text.RegularExpressions.RegexOptions]::Compiled)

$NonDigitRegex = [regex]::new('[^0-9]', [System.Text.RegularExpressions.RegexOptions]::Compiled)

# Office XML to text: end of paragraph/cell/row => line break; every other tag is
# removed (this rejoins the "runs" Word sometimes splits a number into).
$XmlBlockEndRegex = [regex]::new('</(?:w:p|a:p|si|c|row|w:tc)>|<w:(?:tab|br|cr)\s*/>',
    [System.Text.RegularExpressions.RegexOptions]::Compiled)
$XmlTagRegex = [regex]::new('<[^>]*>', [System.Text.RegularExpressions.RegexOptions]::Compiled)

$OOXML_EXT = @('.docx', '.docm', '.dotx', '.xlsx', '.xlsm', '.xltx', '.pptx', '.pptm')
$LEGACY_EXT = @('.doc', '.xls', '.ppt')

function Test-Luhn {
    param([Parameter(Mandatory = $true)][string] $Digits)
    $sum = 0
    $alt = $false
    for ($i = $Digits.Length - 1; $i -ge 0; $i--) {
        $n = [int]$Digits[$i] - 48
        if ($alt) {
            $n *= 2
            if ($n -gt 9) { $n -= 9 }
        }
        $sum += $n
        $alt = -not $alt
    }
    return ($sum % 10) -eq 0
}

function Get-PanBrand {
    param([Parameter(Mandatory = $true)][string] $Digits)
    switch ($Digits[0]) {
        '3' { 'AMEX' }
        '4' { 'VISA' }
        default { 'MASTERCARD' }   # 2 or 5
    }
}

function Get-MaskedPan {
    # Masks digits while keeping separators. Shows the last 4
    # (and the first 6 when -show_bin is used).
    param([Parameter(Mandatory = $true)][string] $Raw, [int] $TotalDigits, [bool] $KeepBin)
    $sb = [System.Text.StringBuilder]::new($Raw.Length)
    $seen = 0
    foreach ($c in $Raw.ToCharArray()) {
        if ($c -ge '0' -and $c -le '9') {
            $seen++
            if ($seen -gt ($TotalDigits - 4) -or ($KeepBin -and $seen -le 6)) { [void]$sb.Append($c) }
            else { [void]$sb.Append('X') }
        }
        else { [void]$sb.Append($c) }
    }
    return $sb.ToString()
}

function Register-Match {
    # Validates a match and adds it to the file context.
    param($Ctx, [System.Text.RegularExpressions.Match] $M, [string] $Location)
    $digits = $NonDigitRegex.Replace($M.Value, '')
    if (-not (Test-Luhn -Digits $digits)) { return }

    $Ctx.Total++
    [void]$Ctx.Unique.Add($digits)
    if ($max_pans_per_file -eq 0 -or $Ctx.Shown.Count -lt $max_pans_per_file) {
        $Ctx.Shown.Add([pscustomobject]@{
                Location = $Location
                Brand    = Get-PanBrand -Digits $digits
                Masked   = Get-MaskedPan -Raw $M.Value -TotalDigits $digits.Length -KeepBin $show_bin.IsPresent
            })
    }
}

function Find-PansInText {
    # For text already loaded in memory (Office XML, binary files). Numbers lines within the block.
    param($Ctx, [string] $Text, [string] $LocationPrefix)
    $lineNo = 0
    foreach ($line in $Text.Split("`n")) {
        $lineNo++
        $m = $PanRegex.Match($line)
        while ($m.Success) {
            Register-Match -Ctx $Ctx -M $m -Location "$LocationPrefix line $lineNo"
            $m = $m.NextMatch()
        }
    }
}

function Open-SharedRead {
    # FileShare.ReadWrite|Delete: allows reading logs that another application keeps open.
    param([string] $Path)
    return [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete), 65536)
}

function Search-TextFile {
    param($Ctx, [string] $Path)
    $fs = Open-SharedRead -Path $Path
    try {
        # Detects BOM (UTF-8/UTF-16/UTF-32); without a BOM it uses UTF-8 (ASCII digits read the same in Latin-1).
        $sr = [System.IO.StreamReader]::new($fs, [System.Text.Encoding]::UTF8, $true, 65536)
        try {
            $lineNo = 0
            while ($null -ne ($line = $sr.ReadLine())) {
                $lineNo++
                $m = $PanRegex.Match($line)      # fast path: most lines don't match
                while ($m.Success) {
                    Register-Match -Ctx $Ctx -M $m -Location "line $lineNo"
                    $m = $m.NextMatch()
                }
            }
        }
        finally { $sr.Dispose() }
    }
    finally { $fs.Dispose() }
}

function Search-OoxmlFile {
    param($Ctx, [string] $Path)
    $fs = Open-SharedRead -Path $Path
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Read)
        try {
            foreach ($entry in $zip.Entries) {
                if ($entry.FullName -notlike '*.xml' -or $entry.FullName -like '*_rels/*') { continue }
                if ($entry.Length -gt $MAX_IN_MEMORY_BYTES) {
                    throw "Part '$($entry.FullName)' exceeds $([int]($MAX_IN_MEMORY_BYTES/1MB)) MB uncompressed (possible zip bomb)"
                }
                $sr = [System.IO.StreamReader]::new($entry.Open(), [System.Text.Encoding]::UTF8, $true)
                try { $xml = $sr.ReadToEnd() } finally { $sr.Dispose() }

                $text = $XmlBlockEndRegex.Replace($xml, "`n")
                $text = $XmlTagRegex.Replace($text, '')
                $text = [System.Net.WebUtility]::HtmlDecode($text)
                Find-PansInText -Ctx $Ctx -Text $text -LocationPrefix $entry.FullName
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $fs.Dispose() }
}

function Search-LegacyBinaryFile {
    # Best effort: .doc/.xls/.ppt store text as ASCII/Latin-1 or UTF-16LE inside the
    # OLE container. The content is decoded both ways and searched in both.
    param($Ctx, [string] $Path, [long] $Length)
    if ($Length -gt $MAX_IN_MEMORY_BYTES) {
        throw "Binary file larger than $([int]($MAX_IN_MEMORY_BYTES/1MB)) MB; not analyzed in memory"
    }
    $fs = Open-SharedRead -Path $Path
    try {
        $bytes = New-Object byte[] $Length
        $read = 0
        while ($read -lt $Length) {
            $n = $fs.Read($bytes, $read, $Length - $read)
            if ($n -le 0) { break }
            $read += $n
        }
    }
    finally { $fs.Dispose() }

    $latin1 = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes, 0, $read)
    Find-PansInText -Ctx $Ctx -Text $latin1 -LocationPrefix 'binary (ASCII)'
    $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes, 0, $read)
    Find-PansInText -Ctx $Ctx -Text $utf16 -LocationPrefix 'binary (UTF-16)'
}

#endregion

#region ---------------------------------------------------------------- Reports

function New-ProtectedFile {
    # Creates the empty file and restricts its ACL BEFORE any sensitive content is written.
    param([string] $Path)
    [System.IO.File]::WriteAllBytes($Path, [byte[]]@())
    if ($no_acl) { return }
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)   # no inheritance
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $sids = @(
            (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'),  # Administrators
            (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'),      # SYSTEM
            $me
        )
        foreach ($sid in $sids) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    catch {
        Write-Warning "Could not restrict the ACL of '$Path': $($_.Exception.Message)"
    }
}

function ConvertTo-CsvField {
    param([AllowNull()][object] $Value)
    $s = if ($null -eq $Value) { '' } else { [string]$Value }
    # Prevents formula injection in Excel (=, +, -, @, tab, CR)
    if ($s.Length -gt 0 -and "=+-@`t`r".IndexOf($s[0]) -ge 0) { $s = "'" + $s }
    return '"' + $s.Replace('"', '""') + '"'
}

function Write-CsvRow {
    param([System.IO.StreamWriter] $Writer, [object[]] $Fields)
    $Writer.WriteLine((($Fields | ForEach-Object { ConvertTo-CsvField $_ }) -join $csv_delimiter))
}

function HtmlEnc([AllowNull()][object] $v) {
    if ($null -eq $v) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$v)
}

function Write-HtmlReport {
    param([string] $Path, $Summary, $Results, $Unscanned)

    $sb = [System.Text.StringBuilder]::new()
    $statusClass = if ($Summary.Completed) { 'ok' } else { 'warn' }
    $statusText = if ($Summary.Completed) { 'Completed' } else { 'INTERRUPTED (partial results)' }

    $pathRows = [System.Text.StringBuilder]::new()
    foreach ($p in $Summary.SearchPaths) { [void]$pathRows.Append("$(HtmlEnc $p)<br>") }

    [void]$sb.Append(@"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$PROJECT - $(HtmlEnc $Summary.Hostname) - $(HtmlEnc $Summary.Start)</title>
<style>
 :root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#5d6778;--line:#e3e6eb;--accent:#1f6feb;--bad:#c62828;--warn:#b26a00;--ok:#2e7d32}
 *{box-sizing:border-box} body{margin:0;font:14px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--fg)}
 header{background:#141a26;color:#fff;padding:24px 32px} header h1{margin:0 0 4px;font-size:22px} header p{margin:0;color:#aab3c2}
 main{max-width:1200px;margin:0 auto;padding:24px 32px}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px}
 .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}
 .card .n{font-size:28px;font-weight:600} .card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
 .card.bad .n{color:var(--bad)} .card.warn .n{color:var(--warn)}
 section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin-bottom:20px}
 h2{font-size:16px;margin:0 0 12px} table{width:100%;border-collapse:collapse}
 th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
 th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
 td.mono,.mono{font-family:Consolas,"Cascadia Mono",monospace} .meta td:first-child{color:var(--muted);width:220px}
 details{border:1px solid var(--line);border-radius:6px;margin-bottom:10px} summary{cursor:pointer;padding:10px 14px;font-weight:600;word-break:break-all}
 summary .pill{float:right;background:#fdecea;color:var(--bad);border-radius:999px;padding:0 10px;font-size:12px;margin-left:8px}
 details table{margin:0 0 6px} .note{color:var(--warn);padding:6px 14px 12px;font-size:13px}
 .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px}
 .badge.ok{background:#e8f5e9;color:var(--ok)} .badge.warn{background:#fff4e5;color:var(--warn)}
 .empty{color:var(--ok);font-weight:600} footer{color:var(--muted);font-size:12px;text-align:center;padding:16px}
</style>
</head>
<body>
<header>
 <h1>$PROJECT - PAN Search Report</h1>
 <p>$(HtmlEnc $VERSION) &middot; Host: $(HtmlEnc $Summary.Hostname) &middot; Status: <span class="badge $statusClass">$statusText</span></p>
</header>
<main>
<div class="cards">
 <div class="card"><div class="n">$($Summary.FilesScanned)</div><div class="l">Files scanned</div></div>
 <div class="card$(if($Summary.FilesWithPans){' bad'})"><div class="n">$($Summary.FilesWithPans)</div><div class="l">Files with PANs</div></div>
 <div class="card$(if($Summary.TotalPans){' bad'})"><div class="n">$($Summary.TotalPans)</div><div class="l">PANs found</div></div>
 <div class="card$(if($Summary.TotalUnique){' bad'})"><div class="n">$($Summary.TotalUnique)</div><div class="l">Unique PANs (per file)</div></div>
 <div class="card$(if($Unscanned.Count){' warn'})"><div class="n">$($Unscanned.Count)</div><div class="l">Unscanned paths</div></div>
</div>
<section>
 <h2>Scan parameters</h2>
 <table class="meta">
  <tr><td>Start</td><td>$(HtmlEnc $Summary.Start)</td></tr>
  <tr><td>End</td><td>$(HtmlEnc $Summary.End)</td></tr>
  <tr><td>Duration</td><td>$(HtmlEnc $Summary.Duration)</td></tr>
  <tr><td>Search paths</td><td class="mono">$($pathRows.ToString())</td></tr>
  <tr><td>Filters</td><td class="mono">$(HtmlEnc $Summary.Filters)</td></tr>
  <tr><td>Exclusions</td><td class="mono">$(HtmlEnc $Summary.Exclude)</td></tr>
  <tr><td>Max PANs shown per file</td><td>$(HtmlEnc $Summary.MaxShown)</td></tr>
  <tr><td>User</td><td class="mono">$(HtmlEnc $Summary.User)</td></tr>
 </table>
</section>
<section>
 <h2>Files with possible PANs</h2>
"@)

    if ($Results.Count -eq 0) {
        [void]$sb.Append(' <p class="empty">No possible PANs were found.</p>')
    }
    foreach ($r in $Results) {
        [void]$sb.Append(" <details open><summary><span class=`"pill`">$($r.Total) PAN(s) &middot; $($r.Unique) unique</span>$(HtmlEnc $r.File)</summary>`n")
        [void]$sb.Append("  <table><tr><th>Location</th><th>Brand</th><th>Masked PAN</th></tr>`n")
        foreach ($f in $r.Shown) {
            [void]$sb.Append("   <tr><td>$(HtmlEnc $f.Location)</td><td>$(HtmlEnc $f.Brand)</td><td class=`"mono`">$(HtmlEnc $f.Masked)</td></tr>`n")
        }
        [void]$sb.Append("  </table>`n")
        $hidden = $r.Total - $r.Shown.Count
        if ($hidden -gt 0) {
            [void]$sb.Append("  <div class=`"note`">+ $hidden more PAN(s) not shown (limit: $max_pans_per_file per file)</div>`n")
        }
        [void]$sb.Append(" </details>`n")
    }
    [void]$sb.Append("</section>`n")

    [void]$sb.Append("<section>`n <h2>Unscanned paths ($($Unscanned.Count))</h2>`n")
    if ($Unscanned.Count -eq 0) {
        [void]$sb.Append(' <p class="empty">All paths were scanned successfully.</p>')
    }
    else {
        [void]$sb.Append(" <details><summary>Show details</summary><table><tr><th>Path</th><th>Reason</th></tr>`n")
        foreach ($u in $Unscanned) {
            [void]$sb.Append("  <tr><td class=`"mono`">$(HtmlEnc $u.Path)</td><td>$(HtmlEnc $u.Reason)</td></tr>`n")
        }
        [void]$sb.Append(" </table></details>`n")
    }
    [void]$sb.Append(@"
</section>
</main>
<footer>$PROJECT $(HtmlEnc $VERSION) &middot; Author: Erick Roberto Rodriguez Rodriguez &middot; $PROJECT_URL</footer>
</body>
</html>
"@)

    $w = [System.IO.StreamWriter]::new($Path, $false, [System.Text.UTF8Encoding]::new($false))
    try { $w.Write($sb.ToString()) } finally { $w.Dispose() }
}

function Get-ReportDigest {
    param([string] $Path, [byte[]] $Key)
    if ($Key) {
        $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
        $fs = [System.IO.File]::OpenRead($Path)
        try { $h = $hmac.ComputeHash($fs) } finally { $fs.Dispose(); $hmac.Dispose() }
        return 'HMAC-SHA256', (($h | ForEach-Object { $_.ToString('X2') }) -join '')
    }
    return 'SHA256', (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

#endregion

#region ---------------------------------------------------------------- Setup

# Search paths: one or more, comma-separated and/or as an array.
$requestedPaths = @(Split-List $search_path)
if ($requestedPaths.Count -eq 0) { throw 'Specify at least one search path with -search_path.' }

$rootCandidates = [System.Collections.Generic.List[string]]::new()
foreach ($p in $requestedPaths) {
    if (-not (Test-Path -LiteralPath $p -PathType Container)) {
        throw "Search path does not exist or is not a folder: $p"
    }
    $rootCandidates.Add((Get-NormalizedPath -Path $p))
}

# Exclusions: normalized full paths, case-insensitive comparison.
$excludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($p in @(Split-List $exclude_path)) {
    [void]$excludeSet.Add((Get-NormalizedPath -Path $p))
}

# Remove duplicates, paths nested inside another search path (so no file is scanned
# twice) and paths that fall inside an excluded path.
$roots = [System.Collections.Generic.List[string]]::new()
foreach ($candidate in ($rootCandidates | Sort-Object Length, { $_ })) {
    $excludedBy = $null
    foreach ($ex in $excludeSet) { if (Test-IsWithin -Child $candidate -Parent $ex) { $excludedBy = $ex; break } }
    if ($excludedBy) {
        Write-Warning "Search path '$candidate' is inside excluded path '$excludedBy'; it will be skipped."
        continue
    }
    $coveredBy = $null
    foreach ($r in $roots) { if (Test-IsWithin -Child $candidate -Parent $r) { $coveredBy = $r; break } }
    if ($coveredBy) {
        if (-not $candidate.Equals($coveredBy, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Warning "Search path '$candidate' is already covered by '$coveredBy'; it will not be scanned twice."
        }
        continue
    }
    $roots.Add($candidate)
}
if ($roots.Count -eq 0) { throw 'No search paths left to scan (all of them are excluded).' }
# Display form: "C:" -> "C:\"
$rootsDisplay = @($roots | ForEach-Object { if ($_ -match '^[A-Za-z]:$') { "$_\" } else { $_ } })

# Filters: if every pattern is '*.ext', a HashSet of extensions is used (fast);
# otherwise they are evaluated as wildcards.
$filterList = @(Split-List $filters)
if ($filterList.Count -eq 0) { throw 'Specify at least one filter with -filters.' }
$extSet = $null
$wildcards = $null
if (@($filterList | Where-Object { $_ -notmatch '^\*\.[^*?\\/]+$' }).Count -eq 0) {
    $extSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $filterList) { [void]$extSet.Add($f.Substring(1)) }
}
else {
    $wildcards = @($filterList | ForEach-Object {
            [System.Management.Automation.WildcardPattern]::new($_, [System.Management.Automation.WildcardOptions]::IgnoreCase) })
}

# Report formats
$formats = @(@(Split-List $report_format) | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
foreach ($f in $formats) {
    if ($f -notin @('log', 'csv', 'html')) { throw "Invalid report format: '$f' (valid: log, csv, html)" }
}
if ($formats.Count -eq 0) { throw 'Specify at least one report format with -report_format.' }

if (-not (Test-Path -LiteralPath $output_path -PathType Container)) {
    New-Item -ItemType Directory -Path $output_path -Force | Out-Null
}
$output_path = [System.IO.Path]::GetFullPath($output_path)

$maxFileBytes = [long]$max_file_size_mb * 1MB
$hostname = [System.Environment]::MachineName
$startTime = Get-Date
$baseName = "pan_hunter_{0}_{1}" -f $hostname, $startTime.ToString('yyyy_MM_dd_HHmmss')

$paths = @{
    log       = Join-Path $output_path "$baseName.log"
    csv       = Join-Path $output_path "$baseName.csv"
    csvSkip   = Join-Path $output_path "${baseName}_unscanned.csv"
    html      = Join-Path $output_path "$baseName.html"
    integrity = Join-Path $output_path "$baseName.integrity.txt"
}
# The reports themselves are never scanned.
$ownFiles = [System.Collections.Generic.HashSet[string]]::new([string[]]$paths.Values, [System.StringComparer]::OrdinalIgnoreCase)

$hmacBytes = $null
if ($hmac_key) {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($hmac_key)
    try { $hmacBytes = [System.Text.Encoding]::UTF8.GetBytes([System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$results = [System.Collections.Generic.List[object]]::new()
$unscanned = [System.Collections.Generic.List[object]]::new()
$filesScanned = 0
$totalPans = 0
$totalUnique = 0
$completed = $false
$logW = $null
$csvW = $null
$generated = [System.Collections.Generic.List[string]]::new()

$filtersText = $filterList -join ', '
$excludeText = if ($excludeSet.Count) { @($excludeSet) -join ', ' } else { '(none)' }
$maxShownText = if ($max_pans_per_file -eq 0) { 'All' } else { "$max_pans_per_file" }
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$banner = @(
    '-------------------------------------------------------------------------------------',
    "$PROJECT for Windows $VERSION - $VERSION_DATE",
    'Author: Erick Roberto Rodriguez Rodriguez',
    'Email: erickrr.tbd93@gmail.com',
    "GitHub: $PROJECT_URL",
    '-------------------------------------------------------------------------------------'
)
$header = @(
    "Hostname: $hostname",
    "User: $currentUser",
    "Scan start date: $startTime",
    "Search paths: $($rootsDisplay -join ', ')",
    "Filters: $filtersText",
    "Exclusions: $excludeText",
    "Max PANs shown per file: $maxShownText",
    "Report formats: $($formats -join ', ')",
    "Reports folder: $output_path"
)

Write-Host ($banner[0]) -ForegroundColor Yellow
$banner[1..4] | ForEach-Object { Write-Host $_ -ForegroundColor Green }
Write-Host ($banner[5]) -ForegroundColor Yellow
$header | ForEach-Object { Write-Host $_ }
Write-Host ''

#endregion

#region ---------------------------------------------------------------- Scan

try {
    if ($formats -contains 'log') {
        New-ProtectedFile -Path $paths.log
        $logW = [System.IO.StreamWriter]::new($paths.log, $true, [System.Text.UTF8Encoding]::new($true))
        $banner + $header + '' | ForEach-Object { $logW.WriteLine($_) }
        $logW.Flush()
        $generated.Add($paths.log)
    }
    if ($formats -contains 'csv') {
        New-ProtectedFile -Path $paths.csv
        # UTF-8 BOM so Excel displays non-ASCII characters correctly.
        $csvW = [System.IO.StreamWriter]::new($paths.csv, $true, [System.Text.UTF8Encoding]::new($true))
        Write-CsvRow -Writer $csvW -Fields @('Hostname', 'File', 'Location', 'Brand', 'Masked_PAN', 'Total_PANs_In_File', 'Unique_PANs_In_File', 'Scan_Date')
        $csvW.Flush()
        $generated.Add($paths.csv)
    }

    Write-Host 'Searching for possible PANs (this may take several minutes)...' -ForegroundColor Cyan
    $progressTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $scanStamp = $startTime.ToString('yyyy-MM-dd HH:mm:ss')

    # All search paths share the same traversal stack.
    $stack = [System.Collections.Generic.Stack[System.IO.DirectoryInfo]]::new()
    for ($i = $roots.Count - 1; $i -ge 0; $i--) {
        $rootPath = $roots[$i]
        if ($rootPath -match '^[A-Za-z]:$') { $rootPath += '\' }
        $stack.Push([System.IO.DirectoryInfo]::new($rootPath))
    }

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()

        # List the whole folder first: if it fails (access denied), record it and move on.
        $entries = $null
        try { $entries = @($dir.EnumerateFileSystemInfos()) }
        catch {
            $unscanned.Add([pscustomobject]@{ Path = $dir.FullName; Reason = "Folder: $(Get-InnermostMessage $_.Exception)" })
            continue
        }

        foreach ($e in $entries) {
            if ($e -is [System.IO.DirectoryInfo]) {
                # Don't follow junctions/symlinks: avoids loops and scanning the same thing twice.
                if ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                if ($excludeSet.Contains($e.FullName.TrimEnd('\', '/'))) { continue }
                $stack.Push($e)
                continue
            }

            $file = [System.IO.FileInfo]$e
            $include = $false
            if ($extSet) { $include = $extSet.Contains($file.Extension) }
            else { foreach ($wp in $wildcards) { if ($wp.IsMatch($file.Name)) { $include = $true; break } } }
            if (-not $include -or $ownFiles.Contains($file.FullName)) { continue }

            if ($progressTimer.ElapsedMilliseconds -ge 500) {
                Write-Progress -Activity 'Searching for PANs' -Status "$filesScanned files scanned - $($results.Count) with PANs - $totalPans PANs" -CurrentOperation $file.FullName
                $progressTimer.Restart()
            }

            if ($maxFileBytes -gt 0 -and $file.Length -gt $maxFileBytes) {
                $unscanned.Add([pscustomobject]@{ Path = $file.FullName; Reason = "Exceeds maximum size ($max_file_size_mb MB)" })
                continue
            }

            $ctx = @{
                Total  = 0
                Unique = [System.Collections.Generic.HashSet[string]]::new()
                Shown  = [System.Collections.Generic.List[object]]::new()
            }
            try {
                $ext = $file.Extension.ToLowerInvariant()
                if ($OOXML_EXT -contains $ext) { Search-OoxmlFile -Ctx $ctx -Path $file.FullName }
                elseif ($LEGACY_EXT -contains $ext) { Search-LegacyBinaryFile -Ctx $ctx -Path $file.FullName -Length $file.Length }
                else { Search-TextFile -Ctx $ctx -Path $file.FullName }
                $filesScanned++
            }
            catch {
                $unscanned.Add([pscustomobject]@{ Path = $file.FullName; Reason = (Get-InnermostMessage $_.Exception) })
                continue
            }

            if ($ctx.Total -eq 0) { continue }

            $r = [pscustomobject]@{
                File   = $file.FullName
                Total  = $ctx.Total
                Unique = $ctx.Unique.Count
                Shown  = $ctx.Shown
            }
            $ctx.Unique.Clear()   # don't keep full PANs in memory longer than needed
            $results.Add($r)
            $totalPans += $r.Total
            $totalUnique += $r.Unique
            $hidden = $r.Total - $r.Shown.Count

            # Console
            Write-Host "`nPossible PANs found in: $($r.File)" -ForegroundColor Green
            foreach ($f in $r.Shown) { Write-Host ("  {0,-30} {1,-11} {2}" -f $f.Location, $f.Brand, $f.Masked) }
            if ($hidden -gt 0) { Write-Host "  ... and $hidden more not shown" -ForegroundColor DarkYellow }
            Write-Host "  Total: $($r.Total) (unique: $($r.Unique))" -ForegroundColor Green

            # LOG
            if ($logW) {
                $logW.WriteLine("Possible PANs found in: $($r.File)")
                foreach ($f in $r.Shown) { $logW.WriteLine(("  {0,-30} {1,-11} {2}" -f $f.Location, $f.Brand, $f.Masked)) }
                if ($hidden -gt 0) { $logW.WriteLine("  ... and $hidden more not shown (limit: $max_pans_per_file)") }
                $logW.WriteLine("  Total possible PANs: $($r.Total) (unique: $($r.Unique))")
                $logW.WriteLine('')
                $logW.Flush()
            }
            # CSV
            if ($csvW) {
                foreach ($f in $r.Shown) {
                    Write-CsvRow -Writer $csvW -Fields @($hostname, $r.File, $f.Location, $f.Brand, $f.Masked, $r.Total, $r.Unique, $scanStamp)
                }
                $csvW.Flush()
            }
        }
    }
    $completed = $true
}
finally {
    # Also runs on Ctrl+C: reports are closed properly and marked as partial.
    Write-Progress -Activity 'Searching for PANs' -Completed
    $endTime = Get-Date
    $duration = $endTime - $startTime
    $summary = [pscustomobject]@{
        Hostname      = $hostname
        User          = $currentUser
        Start         = $startTime.ToString('yyyy-MM-dd HH:mm:ss')
        End           = $endTime.ToString('yyyy-MM-dd HH:mm:ss')
        Duration      = '{0:00}:{1:mm\:ss}' -f [math]::Floor($duration.TotalHours), $duration
        SearchPaths   = $rootsDisplay
        Filters       = $filtersText
        Exclude       = $excludeText
        MaxShown      = $maxShownText
        FilesScanned  = $filesScanned
        FilesWithPans = $results.Count
        TotalPans     = $totalPans
        TotalUnique   = $totalUnique
        Completed     = $completed
    }
    $statusLine = if ($completed) { 'Status: Completed' } else { 'Status: INTERRUPTED (partial results)' }

    $summaryLines = @(
        '=================================== SUMMARY ===================================',
        $statusLine,
        "Scan end date: $endTime",
        "Duration: $($summary.Duration)",
        "Files scanned: $filesScanned",
        "Files with possible PANs: $($results.Count)",
        "Total possible PANs: $totalPans (unique per file: $totalUnique)",
        "Unscanned paths: $($unscanned.Count)"
    )
    if ($results.Count -eq 0) { $summaryLines += 'No PANs found' }

    if ($logW) {
        try {
            $summaryLines | ForEach-Object { $logW.WriteLine($_) }
            if ($unscanned.Count) {
                $logW.WriteLine('')
                $logW.WriteLine('=============================== UNSCANNED PATHS ===============================')
                foreach ($u in $unscanned) { $logW.WriteLine("$($u.Path) | $($u.Reason)") }
            }
        }
        finally { $logW.Dispose() }
    }
    if ($csvW) {
        $csvW.Dispose()
        if ($unscanned.Count) {
            New-ProtectedFile -Path $paths.csvSkip
            $w = [System.IO.StreamWriter]::new($paths.csvSkip, $true, [System.Text.UTF8Encoding]::new($true))
            try {
                Write-CsvRow -Writer $w -Fields @('Hostname', 'Path', 'Reason', 'Scan_Date')
                foreach ($u in $unscanned) { Write-CsvRow -Writer $w -Fields @($hostname, $u.Path, $u.Reason, $summary.Start) }
            }
            finally { $w.Dispose() }
            $generated.Add($paths.csvSkip)
        }
    }
    if ($formats -contains 'html') {
        New-ProtectedFile -Path $paths.html
        Write-HtmlReport -Path $paths.html -Summary $summary -Results $results -Unscanned $unscanned
        $generated.Add($paths.html)
    }

    # Integrity: one hash (or HMAC) per report, named after this run.
    if ($generated.Count) {
        New-ProtectedFile -Path $paths.integrity
        $w = [System.IO.StreamWriter]::new($paths.integrity, $true, [System.Text.UTF8Encoding]::new($false))
        try {
            foreach ($g in $generated) {
                $alg, $digest = Get-ReportDigest -Path $g -Key $hmacBytes
                $w.WriteLine("$alg  $digest  $([System.IO.Path]::GetFileName($g))")
            }
        }
        finally { $w.Dispose() }
    }
    if ($hmacBytes) { [Array]::Clear($hmacBytes, 0, $hmacBytes.Length) }

    Write-Host ''
    $color = if ($results.Count) { 'Red' } else { 'Green' }
    $summaryLines | ForEach-Object { Write-Host $_ -ForegroundColor $color }
    if ($unscanned.Count) {
        Write-Host "Warning: $($unscanned.Count) paths could not be scanned (see the report)." -ForegroundColor DarkYellow
    }
    Write-Host "`nGenerated reports:" -ForegroundColor Cyan
    $generated | ForEach-Object { Write-Host "  $_" }
    if ($generated.Count) { Write-Host "  $($paths.integrity)" }
}

#endregion
