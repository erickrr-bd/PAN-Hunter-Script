#!/usr/bin/env bash
#
# PAN-Hunter-Script for Linux v1.3.0
#
# Searches one or more paths for possible PANs (AMEX, VISA and Mastercard card numbers)
# in text files, Office Open XML documents (.docx/.xlsx/.pptx...) and, on a best-effort
# basis, legacy binary documents (.doc/.xls/.ppt). Every match is validated with Luhn,
# and LOG, CSV and/or HTML reports are generated with an integrity file
# (SHA-256 or HMAC-SHA256).
#
# Author: Erick Roberto Rodriguez Rodriguez
# GitHub: https://github.com/erickrr-bd/PAN-Hunter-Script
#
# Requirements: bash >= 4, GNU find, GNU grep with -P (PCRE), xargs, awk, sed, sha256sum.
# Optional: unzip (Office documents), iconv (UTF-16 files).
#
# Exit codes: 0 = no PANs, 1 = PANs found, 2 = usage error,
#             130 = scan interrupted (partial results).

set -uo pipefail
export LC_ALL=C          # much faster grep/awk and predictable behavior

PROJECT="PAN-Hunter-Script"
VERSION="v1.3.0"
VERSION_DATE="November 2026"
PROJECT_URL="https://github.com/erickrr-bd/PAN-Hunter-Script"
MAX_ZIP_BYTES=$((256 * 1024 * 1024))   # uncompressed content limit per Office document

die() { printf 'Error: %s\n' "$*" >&2; exit 2; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
trim() { local s=$1; s=${s#"${s%%[![:space:]]*}"}; s=${s%"${s##*[![:space:]]}"}; printf '%s' "$s"; }

usage() {
    cat <<'EOF'
Usage: PAN_Hunter_Script.sh [options]
       PAN_Hunter_Script.sh PATHS [FILTERS] [EXCLUSIONS]     (v1.1 compatibility)

  -p PATHS      Path or paths to search, comma-separated (default: /)
                E.g.: /home,/srv/data,/var/www
  -f FILTERS    Comma-separated extensions (default: txt,csv,log)
                E.g.: txt,csv,log,docx,xlsx,doc,xls
  -e PATHS      Comma-separated paths to exclude (they are not traversed)
  -m N          Max PANs shown per file (default: 20; 0 = all)
  -r FORMATS    Report formats: log,csv,html (one or more; default: log)
  -o FOLDER     Folder where the reports folder is created (default: current)
  -s MB         Max file size to scan, in MB (default: 0 = no limit)
  -b            Show the BIN (first 6 digits) in addition to the last 4
  -d CHAR       CSV delimiter (default: ,)
  -k FILE       File containing the key used to sign reports with HMAC-SHA256
  -j N          Parallel processes (default: available cores)
  -x            Don't cross into other file systems (NFS, CIFS, other disks)
  -h            Show this help

Example:
  sudo ./PAN_Hunter_Script.sh -p /home,/srv/data -f txt,csv,log,docx,xlsx \
       -e /home/shared,/srv/data/backup -m 10 -r log,csv,html -o /root/audit
EOF
}

#region ------------------------------------------------------------------ Options

search_path="/"
filters="txt,csv,log"
exclude_path=""
max_pans=20
report_format="log"
output_path="."
max_size_mb=0
show_bin=0
csv_delim=","
key_file=""
jobs=$(nproc 2>/dev/null || echo 2)
xdev=0

# v1.1 compatibility: ./script PATHS FILTERS EXCLUSIONS
if [[ $# -gt 0 && $1 != -* ]]; then
    search_path=$1
    [[ $# -ge 2 && -n $2 ]] && filters=$2
    [[ $# -ge 3 ]] && exclude_path=$3
    shift $(( $# < 3 ? $# : 3 ))
fi

while getopts ':p:f:e:m:r:o:s:bd:k:j:xh' opt; do
    case $opt in
        p) search_path=$OPTARG ;;
        f) filters=$OPTARG ;;
        e) exclude_path=$OPTARG ;;
        m) max_pans=$OPTARG ;;
        r) report_format=$OPTARG ;;
        o) output_path=$OPTARG ;;
        s) max_size_mb=$OPTARG ;;
        b) show_bin=1 ;;
        d) csv_delim=$OPTARG ;;
        k) key_file=$OPTARG ;;
        j) jobs=$OPTARG ;;
        x) xdev=1 ;;
        h) usage; exit 0 ;;
        :) die "Option -$OPTARG requires a value (use -h for help)" ;;
        \?) die "Invalid option: -$OPTARG (use -h for help)" ;;
    esac
done

[[ $max_pans =~ ^[0-9]+$ ]]    || die "-m must be an integer >= 0"
[[ $max_size_mb =~ ^[0-9]+$ ]] || die "-s must be an integer >= 0"
[[ $jobs =~ ^[1-9][0-9]*$ ]]   || die "-j must be an integer >= 1"
[[ ${#csv_delim} -eq 1 && $csv_delim != '"' ]] || die "-d must be a single character other than a double quote"

want_log=0; want_csv=0; want_html=0
IFS=',' read -ra fmts <<< "$report_format"
for f in "${fmts[@]}"; do
    f=$(trim "$f")
    case ${f,,} in
        log) want_log=1 ;; csv) want_csv=1 ;; html) want_html=1 ;;
        '') ;;
        *) die "Invalid report format: '$f' (valid: log, csv, html)" ;;
    esac
done
(( want_log + want_csv + want_html > 0 )) || die "Specify at least one report format with -r"

for cmd in find grep xargs awk sed sha256sum realpath mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done
printf '4111\n' | grep -qP '(?<![0-9])4111' 2>/dev/null || die "grep doesn't support -P (PCRE). Install GNU grep with PCRE support."
HAVE_UNZIP=0; command -v unzip >/dev/null 2>&1 && HAVE_UNZIP=1
HAVE_ICONV=0; command -v iconv >/dev/null 2>&1 && HAVE_ICONV=1

# Filters -> -iname expression for find
names=(); ext_list=()
IFS=',' read -ra exts <<< "$filters"
for e in "${exts[@]}"; do
    e=${e//[[:space:]]/}; e=${e#\*}; e=${e#.}
    [[ -z $e ]] && continue
    [[ $e =~ ^[A-Za-z0-9_-]+$ ]] || die "Invalid extension in -f: '$e'"
    names+=( -o -iname "*.$e" ); ext_list+=( "$e" )
done
(( ${#names[@]} )) || die "Specify at least one extension with -f"
names=( "${names[@]:1}" )

# within CHILD PARENT: true if CHILD is PARENT or is inside it
within() { [[ $1 == "$2" || $2 == / || $1 == "$2"/* ]]; }

# Exclusions (normalized)
ex_norm=()
IFS=',' read -ra exs <<< "$exclude_path"
for p in "${exs[@]}"; do
    p=$(trim "$p")
    [[ -z $p ]] && continue
    ex_norm+=( "$(realpath -m -- "$p")" )
done

# Search paths: one or more, comma-separated. Duplicates, paths nested inside another
# search path (so no file is scanned twice) and excluded paths are removed.
candidates=()
IFS=',' read -ra req_paths <<< "$search_path"
for p in "${req_paths[@]}"; do
    p=$(trim "$p")
    [[ -z $p ]] && continue
    rp=$(realpath -e -- "$p" 2>/dev/null) || die "Search path does not exist: $p"
    [[ -d $rp ]] || die "Search path is not a folder: $rp"
    candidates+=( "$rp" )
done
(( ${#candidates[@]} )) || die "Specify at least one search path with -p"

roots=()
while IFS= read -r cand; do
    skip=0
    for ex in ${ex_norm[@]+"${ex_norm[@]}"}; do
        if within "$cand" "$ex"; then warn "Search path '$cand' is inside excluded path '$ex'; it will be skipped."; skip=1; break; fi
    done
    (( skip )) && continue
    for r in ${roots[@]+"${roots[@]}"}; do
        if within "$cand" "$r"; then
            [[ $cand != "$r" ]] && warn "Search path '$cand' is already covered by '$r'; it will not be scanned twice."
            skip=1; break
        fi
    done
    (( skip )) && continue
    roots+=( "$cand" )
done < <(printf '%s\n' "${candidates[@]}" | awk '{ print length($0) "\t" $0 }' | sort -t $'\t' -k1,1n -k2 | cut -f2-)
(( ${#roots[@]} )) || die "No search paths left to scan (all of them are excluded)"

# HMAC key: read through stdin (od) so it never appears as a process argument (visible in ps).
KEY_HEX=""
if [[ -n $key_file ]]; then
    [[ -f $key_file && -r $key_file ]] || die "Cannot read the key file: $key_file"
    perms=$(stat -c '%a' -- "$key_file" 2>/dev/null || echo 600)
    (( (8#$perms & 8#077) == 0 )) || warn "key file $key_file is readable by other users (permissions $perms). Use chmod 600."
    KEY_HEX=$(od -An -tx1 -v < "$key_file" | tr -d ' \n')
    KEY_HEX=${KEY_HEX%0a}; KEY_HEX=${KEY_HEX%0d}          # ignore a trailing newline
    [[ -n $KEY_HEX ]] || die "The key file is empty"
    if (( ${#KEY_HEX} > 128 )); then                      # keys > 64 bytes are hashed with SHA-256 (RFC 2104)
        kbin=""; for ((i = 0; i < ${#KEY_HEX}; i += 2)); do kbin+="\\x${KEY_HEX:i:2}"; done
        KEY_HEX=$(printf "$kbin" | sha256sum); KEY_HEX=${KEY_HEX%% *}; unset kbin
    fi
    while (( ${#KEY_HEX} < 128 )); do KEY_HEX+="00"; done
fi

#endregion

#region ------------------------------------------------------------------ Output folder (secure)

# umask 077: everything the script creates is readable only by its owner.
# mktemp -d: a new folder with a random name and 0700 permissions. Nobody can have
# planted symbolic links in it, which rules out a symlink attack on the reports.
umask 077
[[ -d $output_path ]] || mkdir -p -- "$output_path" || die "Could not create the output folder: $output_path"
output_path=$(realpath -e -- "$output_path")
host=${HOSTNAME:-$(uname -n)}
start_epoch=$(date +%s)
start_human=$(date '+%Y-%m-%d %H:%M:%S')
out_dir=$(mktemp -d -- "$output_path/pan_hunter_${host}_$(date +%Y_%m_%d_%H%M%S).XXXXXX") \
    || die "Could not create the reports folder in $output_path"
tmp="$out_dir/.tmp"
mkdir -- "$tmp" || die "Could not create the temporary folder"
set -o noclobber   # '>' fails if a file already exists

log_file="$out_dir/report.log"
csv_file="$out_dir/report.csv"
csv_skip_file="$out_dir/unscanned.csv"
html_file="$out_dir/report.html"
integrity_file="$out_dir/integrity.txt"
uns_file="$tmp/unscanned.tsv"
body_file="$tmp/html_body.html"
sum_file="$tmp/summary.txt"
: > "$uns_file"; : > "$body_file"

# Virtual file systems and the reports folder are always pruned.
prune=()
for p in /proc /sys /dev /run "$out_dir" ${ex_norm[@]+"${ex_norm[@]}"}; do prune+=( -o -path "$p" ); done
prune=( "${prune[@]:1}" )

#endregion

#region ------------------------------------------------------------------ Detection

# A single regex (PCRE):
#  AMEX 15 digits 34/37 (4-6-5) | VISA 16 (4) | Mastercard 16 (51-55, 2221-2720)
#  The separator (none, '-' or ' ') must be the same across the whole number (\1, \2).
#  (?<![0-9]) and (?![0-9]) avoid matches inside longer numbers.
PAN_RE='(?<![0-9])(?:3[47][0-9]{2}([- ]?)[0-9]{6}\1[0-9]{5}|(?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)([- ]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4})(?![0-9])'

# Office XML -> text: end of paragraph/cell/row = line break; every other tag is removed
# (this rejoins the "runs" Word sometimes splits a number into).
XML_SED='s#</(w:p|a:p|si|c|row|w:tc)>|<w:(tab|br|cr) */>#\n#g;s/<[^>]*>//g'

# Protocol between the scanner (bash) and each process's awk:
#   B<TAB>file          file start            Z<TAB>location   location prefix
#   N:match             grep -on output       E                file scanned
#   U<TAB>reason        file not scanned
scan_ooxml() {
    local f=$1 info size=0 part
    if [[ $HAVE_UNZIP != 1 ]]; then printf 'U\tunzip is not installed\n'; return 1; fi
    info=$(unzip -Zt "$f" 2>/dev/null) || { printf 'U\tNot a valid Office/ZIP document\n'; return 1; }
    [[ $info =~ ([0-9]+)\ bytes\ uncompressed ]] && size=${BASH_REMATCH[1]}
    if (( size > MAX_ZIP_BYTES )); then
        printf 'U\tUncompressed content (%s bytes) exceeds the limit (possible zip bomb)\n' "$size"; return 1
    fi
    while IFS= read -r part; do
        [[ $part == *.xml && $part != *_rels/* ]] || continue
        printf 'Z\t%s\n' "$part"
        unzip -p "$f" "$part" 2>/dev/null | head -c "$MAX_ZIP_BYTES" | sed -E "$XML_SED" | grep -aonP -- "$PAN_RE"
    done < <(unzip -Z1 "$f" 2>/dev/null)
    return 0
}

scan_batch() {
    local f ext bom st rc
    for f in "$@"; do
        printf 'B\t%s\n' "$f"
        if [[ ! -r $f ]]; then printf 'U\tPermission denied\n'; continue; fi
        ext=${f##*.}; ext=${ext,,}
        case $ext in
            docx|docm|dotx|xlsx|xlsm|xltx|pptx|pptm)
                scan_ooxml "$f" || continue ;;
            doc|xls|ppt)
                # Best effort: text is stored as ASCII or UTF-16LE inside the OLE container;
                # removing NUL bytes turns UTF-16 digits into ASCII.
                printf 'Z\tbinary\n'
                tr -d '\000' < "$f" 2>/dev/null | grep -aonP -- "$PAN_RE"; st=( "${PIPESTATUS[@]}" )
                if (( st[0] != 0 )); then printf 'U\tRead error\n'; continue; fi ;;
            *)
                bom=""
                IFS= read -r -n2 -d '' bom < "$f" 2>/dev/null
                if [[ $bom == $'\xff\xfe' || $bom == $'\xfe\xff' ]]; then
                    if [[ $HAVE_ICONV != 1 ]]; then printf 'U\tUTF-16 file and iconv is not installed\n'; continue; fi
                    printf 'Z\tUTF-16\n'
                    iconv -f UTF-16 -t UTF-8 < "$f" 2>/dev/null | grep -aonP -- "$PAN_RE"; st=( "${PIPESTATUS[@]}" )
                    if (( st[0] != 0 )); then printf 'U\tUTF-16 conversion error (partial results)\n'; continue; fi
                else
                    # -a: don't treat as binary (otherwise grep >= 3.5 hides the matches)
                    grep -aonP -- "$PAN_RE" "$f" 2>/dev/null; rc=$?
                    if (( rc > 1 )); then printf 'U\tRead error\n'; continue; fi
                fi ;;
        esac
        printf 'E\n'
    done
}

# Per-process awk: Luhn, brand, masking and per-file counting. Full PANs never leave
# this stage and are discarded when each file is finished.
read -r -d '' WORKER_AWK <<'AWK'
function luhn(d,   i, s, n, a) {
    s = 0; a = 0
    for (i = length(d); i > 0; i--) {
        n = substr(d, i, 1) + 0
        if (a) { n *= 2; if (n > 9) n -= 9 }
        s += n; a = !a
    }
    return (s % 10) == 0
}
function brand(d,   c) {
    c = substr(d, 1, 1)
    if (c == "3") return "AMEX"
    if (c == "4") return "VISA"
    return "MASTERCARD"
}
function mask(raw, nd,   i, c, seen, o) {
    o = ""; seen = 0
    for (i = 1; i <= length(raw); i++) {
        c = substr(raw, i, 1)
        if (c ~ /[0-9]/) {
            seen++
            if (seen > nd - 4 || (bin && seen <= 6)) o = o c; else o = o "X"
        } else o = o c
    }
    return o
}
function flush_file(   i) {
    if (total > 0) {
        for (i = 1; i <= nshown; i++) print "P\t" shown[i] "\t" file
        print "F\t" total "\t" nuniq "\t" file
    }
    split("", uniq); split("", shown); total = 0; nshown = 0; nuniq = 0
}
BEGIN { max = ENVIRON["MAX_PANS"] + 0; bin = ENVIRON["SHOW_BIN"] + 0 }
/^B\t/ { file = substr($0, 3); loc = ""; total = 0; nshown = 0; nuniq = 0; next }
/^Z\t/ { loc = substr($0, 3); next }
/^E$/  { flush_file(); print "S\t" file; fflush(); next }
/^U\t/ { flush_file(); print "U\t" substr($0, 3) "\t" file; fflush(); next }
/^[0-9]+:/ {
    p = index($0, ":"); ln = substr($0, 1, p - 1); raw = substr($0, p + 1)
    d = raw; gsub(/[^0-9]/, "", d)
    if (!luhn(d)) next
    total++
    if (!(d in uniq)) { uniq[d] = 1; nuniq++ }
    if (max == 0 || nshown < max) {
        where = (loc == "") ? "line " ln : loc " line " ln
        shown[++nshown] = where "\t" brand(d) "\t" mask(raw, length(d))
    }
    next
}
AWK

# Central awk: console, LOG, CSV and HTML body, streamed.
read -r -d '' CENTRAL_AWK <<'AWK'
function after(s, n,   i, p) { for (i = 0; i < n; i++) { p = index(s, "\t"); s = substr(s, p + 1) } return s }
function esc(s) {
    gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s)
    gsub(/"/, "\\&quot;", s); gsub(/'/, "\\&#39;", s); return s
}
function csv(s,   c) {
    c = substr(s, 1, 1)
    if (c != "" && index("=+-@\t\r", c) > 0) s = "'" s     # prevents formula injection in Excel
    gsub(/"/, "\"\"", s)
    return "\"" s "\""
}
function progress() {
    if (prog) printf "\r\033[KFiles scanned: %d | with PANs: %d | PANs: %d", scanned, withp, tp > "/dev/stderr"
}
function emit(f, total, uniq,   n, k, hidden, line) {
    n = cnt[f] + 0; hidden = total - n
    withp++; tp += total; tu += uniq
    if (prog) printf "\r\033[K" > "/dev/stderr"
    printf "\n%sPossible PANs found in: %s%s\n", G, f, R
    for (k = 1; k <= n; k++) printf "  %-30s %-11s %s\n", L[f, k], B[f, k], M[f, k]
    if (hidden > 0) printf "  %s... and %d more not shown%s\n", Y, hidden, R
    printf "  %sTotal: %d (unique: %d)%s\n", G, total, uniq, R
    fflush()
    if (logf != "") {
        print "Possible PANs found in: " f >> logf
        for (k = 1; k <= n; k++) printf "  %-30s %-11s %s\n", L[f, k], B[f, k], M[f, k] >> logf
        if (hidden > 0) printf "  ... and %d more not shown (limit: %d)\n", hidden, max >> logf
        printf "  Total possible PANs: %d (unique: %d)\n\n", total, uniq >> logf
        fflush(logf)
    }
    if (csvf != "") {
        for (k = 1; k <= n; k++)
            print csv(host) d csv(f) d csv(L[f, k]) d csv(B[f, k]) d csv(M[f, k]) d csv(total) d csv(uniq) d csv(stamp) >> csvf
        fflush(csvf)
    }
    if (bodyf != "") {
        printf " <details open><summary><span class=\"pill\">%d PAN(s) &middot; %d unique</span>%s</summary>\n", total, uniq, esc(f) >> bodyf
        print "  <table><tr><th>Location</th><th>Brand</th><th>Masked PAN</th></tr>" >> bodyf
        for (k = 1; k <= n; k++)
            print "   <tr><td>" esc(L[f, k]) "</td><td>" esc(B[f, k]) "</td><td class=\"mono\">" esc(M[f, k]) "</td></tr>" >> bodyf
        print "  </table>" >> bodyf
        if (hidden > 0) printf "  <div class=\"note\">+ %d more PAN(s) not shown (limit: %d per file)</div>\n", hidden, max >> bodyf
        print " </details>" >> bodyf
        fflush(bodyf)
    }
    for (k = 1; k <= n; k++) { delete L[f, k]; delete B[f, k]; delete M[f, k] }
    delete cnt[f]
}
BEGIN {
    max = ENVIRON["MAX_PANS"] + 0; d = ENVIRON["CSV_DELIM"]; host = ENVIRON["HOST"]; stamp = ENVIRON["START_HUMAN"]
    logf = ENVIRON["LOG_OUT"]; csvf = ENVIRON["CSV_OUT"]; bodyf = ENVIRON["BODY_OUT"]
    unsf = ENVIRON["UNS_OUT"]; sumf = ENVIRON["SUM_OUT"]; prog = ENVIRON["PROGRESS"] + 0
    if (ENVIRON["COLOR"] + 0) { G = "\033[32m"; Y = "\033[33m"; R = "\033[0m" } else { G = ""; Y = ""; R = "" }
    scanned = 0; withp = 0; tp = 0; tu = 0
}
/^S\t/ { scanned++; if (scanned % 200 == 0) progress(); next }
/^U\t/ { rest = after($0, 1); p = index(rest, "\t")
         print substr(rest, 1, p - 1) "\t" substr(rest, p + 1) >> unsf; fflush(unsf); next }
/^P\t/ { rest = after($0, 1); split(rest, a, "\t"); f = after(rest, 3)
         k = ++cnt[f]; L[f, k] = a[1]; B[f, k] = a[2]; M[f, k] = a[3]; next }
/^F\t/ { rest = after($0, 1); split(rest, a, "\t"); emit(after(rest, 2), a[1] + 0, a[2] + 0); next }
END {
    progress(); if (prog) printf "\n" > "/dev/stderr"
    print scanned, withp, tp, tu > sumf
}
AWK

#endregion

#region ------------------------------------------------------------------ Header

COLOR=0; [[ -t 1 ]] && COLOR=1
PROGRESS=0; [[ -t 2 ]] && PROGRESS=1
c() { if (( COLOR )); then printf '\033[%sm%s\033[0m\n' "$1" "$2"; else printf '%s\n' "$2"; fi; }
join_by() { local sep=$1; shift; local out="" x; for x in "$@"; do out+="${out:+$sep}$x"; done; printf '%s' "$out"; }

filters_text=$(join_by ", " "${ext_list[@]}")
roots_text=$(join_by ", " "${roots[@]}")
exclude_text="(none)"; (( ${#ex_norm[@]} )) && exclude_text=$(join_by ", " "${ex_norm[@]}")
max_text=$max_pans; (( max_pans == 0 )) && max_text="All"
formats_text=""; (( want_log )) && formats_text+="log,"; (( want_csv )) && formats_text+="csv,"; (( want_html )) && formats_text+="html,"
formats_text=${formats_text%,}
run_user=$(id -un 2>/dev/null || echo "?")

banner=(
    "-------------------------------------------------------------------------------"
    "$PROJECT for Linux $VERSION - $VERSION_DATE"
    "Author: Erick Roberto Rodriguez Rodriguez"
    "Email: erickrr.tbd93@gmail.com"
    "GitHub: $PROJECT_URL"
    "-------------------------------------------------------------------------------"
)
header=(
    "Hostname: $host"
    "User: $run_user"
    "Scan start date: $start_human"
    "Search paths: $roots_text"
    "Filters: $filters_text"
    "Exclusions: $exclude_text"
    "Max PANs shown per file: $max_text"
    "Report formats: $formats_text"
    "Parallel processes: $jobs"
    "Reports folder: $out_dir"
)

c 33 "${banner[0]}"; for l in "${banner[@]:1:4}"; do c 32 "$l"; done; c 33 "${banner[5]}"
printf '%s\n' "${header[@]}" ""
(( HAVE_UNZIP )) || c 33 "Note: unzip is not installed; Office documents will be reported as unscanned."
(( EUID == 0 )) || c 33 "Note: not running as root; paths without read permission will be reported as unscanned."

if (( want_log )); then
    { printf '%s\n' "${banner[@]}" "${header[@]}" ""; } > "$log_file"
fi
if (( want_csv )); then
    # UTF-8 BOM so Excel displays non-ASCII characters correctly
    { printf '\xef\xbb\xbf'; printf '"Hostname"%s"File"%s"Location"%s"Brand"%s"Masked_PAN"%s"Total_PANs_In_File"%s"Unique_PANs_In_File"%s"Scan_Date"\n' \
        "$csv_delim" "$csv_delim" "$csv_delim" "$csv_delim" "$csv_delim" "$csv_delim" "$csv_delim"; } > "$csv_file"
fi

#endregion

#region ------------------------------------------------------------------ Scan

c 36 "Searching for possible PANs (this may take several minutes)..."

find_opts=(); (( xdev )) && find_opts+=( -xdev )
size_expr=()
if (( max_size_mb > 0 )); then
    size_expr=( -size "+${max_size_mb}M" -fprintf "$tmp/big.tsv" "Exceeds maximum size (${max_size_mb} MB)\t%p\n" -o )
fi

export -f scan_batch scan_ooxml
export PAN_RE XML_SED WORKER_AWK MAX_ZIP_BYTES HAVE_UNZIP HAVE_ICONV
export MAX_PANS=$max_pans SHOW_BIN=$show_bin CSV_DELIM=$csv_delim HOST=$host START_HUMAN=$start_human
export COLOR PROGRESS UNS_OUT=$uns_file SUM_OUT=$sum_file
export LOG_OUT="" CSV_OUT="" BODY_OUT=""
(( want_log ))  && LOG_OUT=$log_file
(( want_csv ))  && CSV_OUT=$csv_file
(( want_html )) && BODY_OUT=$body_file

interrupted=0
trap 'interrupted=1' INT TERM

# find (all search paths, NUL-separated) -> xargs in parallel -> bash+grep+awk per
# batch -> central awk. The central awk ignores Ctrl+C: when the rest of the pipeline
# stops it receives EOF and closes the reports cleanly.
find "${roots[@]}" ${find_opts[@]+"${find_opts[@]}"} \( "${prune[@]}" \) -prune -o \
     -type f \( "${names[@]}" \) \
     \( -name $'*\n*' -fprintf "$tmp/newline.txt" 'x\n' -o ${size_expr[@]+"${size_expr[@]}"} -print0 \) \
     2> "$tmp/find_err.txt" \
  | xargs -0 -r -n 64 -P "$jobs" bash -c 'scan_batch "$@" | awk "$WORKER_AWK"' _ \
  | ( trap '' INT; exec awk "$CENTRAL_AWK" )

trap - INT TERM

#endregion

#region ------------------------------------------------------------------ Summary and reports

# Unscanned paths: find errors, large files, names containing a newline.
sed -e "s/^find: '\(.*\)': \(.*\)\$/\2\t\1/;t" -e 's/^\(.*\)$/\1\t-/' "$tmp/find_err.txt" >> "$uns_file"
[[ -s $tmp/big.tsv ]] && cat -- "$tmp/big.tsv" >> "$uns_file"
if [[ -s $tmp/newline.txt ]]; then
    printf 'File name contains a newline (not supported)\t(%s files)\n' "$(wc -l < "$tmp/newline.txt")" >> "$uns_file"
fi
uns_total=$(wc -l < "$uns_file")

files_scanned=0; files_with=0; total_pans=0; total_uniq=0
[[ -s $sum_file ]] && read -r files_scanned files_with total_pans total_uniq < "$sum_file"

end_epoch=$(date +%s); end_human=$(date '+%Y-%m-%d %H:%M:%S')
secs=$(( end_epoch - start_epoch ))
duration=$(printf '%02d:%02d:%02d' $((secs / 3600)) $((secs % 3600 / 60)) $((secs % 60)))
if (( interrupted )); then status="INTERRUPTED (partial results)"; else status="Completed"; fi

summary=(
    "=================================== SUMMARY ==================================="
    "Status: $status"
    "Scan end date: $end_human"
    "Duration: $duration"
    "Files scanned: $files_scanned"
    "Files with possible PANs: $files_with"
    "Total possible PANs: $total_pans (unique per file: $total_uniq)"
    "Unscanned paths: $uns_total"
)
(( total_pans == 0 )) && summary+=( "No PANs found" )

generated=()
if (( want_log )); then
    {
        printf '%s\n' "${summary[@]}"
        if (( uns_total > 0 )); then
            printf '\n=============================== UNSCANNED PATHS ===============================\n'
            awk -F'\t' '{ p = index($0, "\t"); print substr($0, p + 1) " | " substr($0, 1, p - 1) }' "$uns_file"
        fi
    } >> "$log_file"
    generated+=( "$log_file" )
fi

if (( want_csv )); then
    generated+=( "$csv_file" )
    if (( uns_total > 0 )); then
        {
            printf '\xef\xbb\xbf'
            awk -v d="$csv_delim" -v host="$host" -v stamp="$start_human" '
                function csv(s,   c) { c = substr(s, 1, 1); if (c != "" && index("=+-@\t\r", c) > 0) s = "'\''" s
                                       gsub(/"/, "\"\"", s); return "\"" s "\"" }
                BEGIN { print csv("Hostname") d csv("Path") d csv("Reason") d csv("Scan_Date") }
                { p = index($0, "\t"); print csv(host) d csv(substr($0, p + 1)) d csv(substr($0, 1, p - 1)) d csv(stamp) }' "$uns_file"
        } > "$csv_skip_file"
        generated+=( "$csv_skip_file" )
    fi
fi

if (( want_html )); then
    ROOTS_LIST=$(printf '%s\n' "${roots[@]}")
    STATUS_OK=$(( ! interrupted )) STATUS_TEXT=$status END_HUMAN=$end_human DURATION=$duration \
    ROOTS_LIST=$ROOTS_LIST FILTERS=$filters_text EXCLUDE=$exclude_text MAX_TEXT=$max_text RUN_USER=$run_user \
    FILES_SCANNED=$files_scanned FILES_WITH=$files_with TOTAL_PANS=$total_pans TOTAL_UNIQ=$total_uniq UNS_TOTAL=$uns_total \
    PROJECT=$PROJECT PROJECT_URL=$PROJECT_URL VERSION=$VERSION BODY=$body_file UNS=$uns_file \
    awk '
    function esc(s) { gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s)
                      gsub(/"/, "\\&quot;", s); gsub(/'\''/, "\\&#39;", s); return s }
    function E(k) { return esc(ENVIRON[k]) }
    function card(n, label, cls) { printf " <div class=\"card%s\"><div class=\"n\">%s</div><div class=\"l\">%s</div></div>\n", ((n + 0) > 0 ? cls : ""), n, label }
    BEGIN {
        print "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">"
        print "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\''none'\''; style-src '\''unsafe-inline'\''\">"
        print "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        print "<title>" E("PROJECT") " - " E("HOST") " - " E("START_HUMAN") "</title>"
        print "<style>"
        print " :root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#5d6778;--line:#e3e6eb;--bad:#c62828;--warn:#b26a00;--ok:#2e7d32}"
        print " *{box-sizing:border-box} body{margin:0;font:14px/1.5 \"Segoe UI\",system-ui,sans-serif;background:var(--bg);color:var(--fg)}"
        print " header{background:#141a26;color:#fff;padding:24px 32px} header h1{margin:0 0 4px;font-size:22px} header p{margin:0;color:#aab3c2}"
        print " main{max-width:1200px;margin:0 auto;padding:24px 32px}"
        print " .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px}"
        print " .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}"
        print " .card .n{font-size:28px;font-weight:600} .card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}"
        print " .card.bad .n{color:var(--bad)} .card.warn .n{color:var(--warn)}"
        print " section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin-bottom:20px}"
        print " h2{font-size:16px;margin:0 0 12px} table{width:100%;border-collapse:collapse}"
        print " th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}"
        print " th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}"
        print " .mono{font-family:Consolas,\"DejaVu Sans Mono\",monospace} .meta td:first-child{color:var(--muted);width:220px}"
        print " details{border:1px solid var(--line);border-radius:6px;margin-bottom:10px} summary{cursor:pointer;padding:10px 14px;font-weight:600;word-break:break-all}"
        print " summary .pill{float:right;background:#fdecea;color:var(--bad);border-radius:999px;padding:0 10px;font-size:12px;margin-left:8px}"
        print " .note{color:var(--warn);padding:6px 14px 12px;font-size:13px}"
        print " .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px}"
        print " .badge.ok{background:#e8f5e9;color:var(--ok)} .badge.warn{background:#fff4e5;color:var(--warn)}"
        print " .empty{color:var(--ok);font-weight:600} footer{color:var(--muted);font-size:12px;text-align:center;padding:16px}"
        print "</style>\n</head>\n<body>\n<header>"
        print " <h1>" E("PROJECT") " - PAN Search Report</h1>"
        print " <p>" E("VERSION") " (Linux) &middot; Host: " E("HOST") " &middot; Status: <span class=\"badge " (ENVIRON["STATUS_OK"] == 1 ? "ok" : "warn") "\">" E("STATUS_TEXT") "</span></p>"
        print "</header>\n<main>\n<div class=\"cards\">"
        card(ENVIRON["FILES_SCANNED"], "Files scanned", "")
        card(ENVIRON["FILES_WITH"], "Files with PANs", " bad")
        card(ENVIRON["TOTAL_PANS"], "PANs found", " bad")
        card(ENVIRON["TOTAL_UNIQ"], "Unique PANs (per file)", " bad")
        card(ENVIRON["UNS_TOTAL"], "Unscanned paths", " warn")
        print "</div>\n<section>\n <h2>Scan parameters</h2>\n <table class=\"meta\">"
        print "  <tr><td>Start</td><td>" E("START_HUMAN") "</td></tr>"
        print "  <tr><td>End</td><td>" E("END_HUMAN") "</td></tr>"
        print "  <tr><td>Duration</td><td>" E("DURATION") "</td></tr>"
        nr = split(ENVIRON["ROOTS_LIST"], rl, "\n"); roots = ""
        for (i = 1; i <= nr; i++) if (rl[i] != "") roots = roots esc(rl[i]) "<br>"
        print "  <tr><td>Search paths</td><td class=\"mono\">" roots "</td></tr>"
        print "  <tr><td>Filters</td><td class=\"mono\">" E("FILTERS") "</td></tr>"
        print "  <tr><td>Exclusions</td><td class=\"mono\">" E("EXCLUDE") "</td></tr>"
        print "  <tr><td>Max PANs shown per file</td><td>" E("MAX_TEXT") "</td></tr>"
        print "  <tr><td>User</td><td class=\"mono\">" E("RUN_USER") "</td></tr>"
        print " </table>\n</section>\n<section>\n <h2>Files with possible PANs</h2>"
        n = 0
        while ((getline line < ENVIRON["BODY"]) > 0) { print line; n++ }
        if (n == 0) print " <p class=\"empty\">No possible PANs were found.</p>"
        print "</section>\n<section>\n <h2>Unscanned paths (" E("UNS_TOTAL") ")</h2>"
        if (ENVIRON["UNS_TOTAL"] + 0 == 0) print " <p class=\"empty\">All paths were scanned successfully.</p>"
        else {
            print " <details><summary>Show details</summary><table><tr><th>Path</th><th>Reason</th></tr>"
            while ((getline line < ENVIRON["UNS"]) > 0) {
                p = index(line, "\t")
                print "  <tr><td class=\"mono\">" esc(substr(line, p + 1)) "</td><td>" esc(substr(line, 1, p - 1)) "</td></tr>"
            }
            print " </table></details>"
        }
        print "</section>\n</main>"
        print "<footer>" E("PROJECT") " " E("VERSION") " &middot; Author: Erick Roberto Rodriguez Rodriguez &middot; " E("PROJECT_URL") "</footer>"
        print "</body>\n</html>"
    }' > "$html_file"
    generated+=( "$html_file" )
fi

# Integrity: SHA-256, or HMAC-SHA256 when -k is used. The key only travels through stdin.
hmac_sha256() {
    local file=$1 ipad="" opad="" inner inner_bin="" outer b i x
    for ((i = 0; i < 128; i += 2)); do
        b=$((16#${KEY_HEX:i:2}))
        printf -v x '\\x%02x' $(( b ^ 0x36 )); ipad+=$x
        printf -v x '\\x%02x' $(( b ^ 0x5c )); opad+=$x
    done
    inner=$( { printf "$ipad"; cat -- "$file"; } | sha256sum ); inner=${inner%% *}
    for ((i = 0; i < 64; i += 2)); do inner_bin+="\\x${inner:i:2}"; done
    outer=$( { printf "$opad"; printf "$inner_bin"; } | sha256sum )
    printf '%s' "${outer%% *}"
}

if (( ${#generated[@]} )); then
    {
        for g in "${generated[@]}"; do
            if [[ -n $KEY_HEX ]]; then printf 'HMAC-SHA256  %s  %s\n' "$(hmac_sha256 "$g")" "${g##*/}"
            else h=$(sha256sum -- "$g"); printf 'SHA256  %s  %s\n' "${h%% *}" "${g##*/}"; fi
        done
    } > "$integrity_file"
fi
KEY_HEX=""
rm -rf -- "$tmp"

echo
color=32; (( total_pans > 0 )) && color=31
for l in "${summary[@]}"; do c "$color" "$l"; done
(( uns_total > 0 )) && c 33 "Warning: $uns_total paths could not be scanned (see the report)."
echo
c 36 "Reports generated in: $out_dir"
for g in "${generated[@]}" "$integrity_file"; do [[ -e $g ]] && printf '  %s\n' "${g##*/}"; done

(( interrupted )) && exit 130
(( total_pans > 0 )) && exit 1
exit 0

#endregion
