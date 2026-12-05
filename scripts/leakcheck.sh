#!/usr/bin/env bash
# leakcheck.sh — audit pcap-forensics before publishing.
#
# This repository's only real risk is that something identifying slips into a
# committed file. This script exists so that check is a command, not a habit.
#
# Five checks:
#   1. no capture files are tracked by git
#   2. JSON outputs contain counts only — no addresses, MACs, credentials
#   3. analysis scripts never serialise payloads or identity fields
#   4. scripts contain no hardcoded private-network addresses
#   5. documents name no real device and quote no real credential
#
# Exits non-zero if anything fails, so it can gate a commit or a CI run.
#
# Usage:
#   ./scripts/leakcheck.sh            # everything in the working tree
#   ./scripts/leakcheck.sh --staged   # only what is about to be committed
#
# Author: Lennox Nyemba
# Licence: MIT

set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

# Colour only when attached to a terminal — otherwise the escape codes end up
# in CI logs, which is how "pass" becomes "\033[0;32mpass\033[0m".
if [ -t 1 ]; then
    RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; OFF=$'\033[0m'
else
    RED=''; GREEN=''; OFF=''
fi

failures=0
checked=0

pass() { printf '  %spass%s  %s\n' "$GREEN" "$OFF" "$1"; }
fail() { printf '  %sFAIL%s  %s\n' "$RED" "$OFF" "$1"; failures=$((failures + 1)); }

# grep -c returns exit 1 when it finds nothing. Inside $( ) that failure would
# propagate into the surrounding arithmetic, so the status is normalised to 0
# here and the output is squeezed to a bare integer. The `|| echo 0` inside the
# substitution is what makes an empty result safe: without it, `grep` printing
# nothing gives an empty string and `$(( total + ))` is a syntax error.
count() {
    local pattern="$1" file="$2" flags="${3:--E}"
    local n
    n=$( { grep $flags -c "$pattern" "$file" 2>/dev/null || echo 0; } | head -n1 )
    n="${n//[^0-9]/}"
    printf '%s' "${n:-0}"
}

# --- scope ----------------------------------------------------------------
if [ "${1:-}" = "--staged" ]; then
    mapfile -t json_files < <(git diff --cached --name-only --diff-filter=ACM 2>/dev/null | grep -E '\.json$')
    mapfile -t script_files < <(git diff --cached --name-only --diff-filter=ACM 2>/dev/null | grep -E '\.(py|sh)$')
else
    mapfile -t json_files < <(find . -name '*.json' -not -path './.git/*' | sed 's|^\./||')
    mapfile -t script_files < <(find . \( -name '*.py' -o -name '*.sh' \) -not -path './.git/*' | sed 's|^\./||')
fi

echo
echo "leakcheck — pcap-forensics"
echo "──────────────────────────────────────────────"

# --- 1. no capture files are tracked --------------------------------------
echo
echo "1. capture files must not be committed"
tracked_pcap=$(git ls-files 2>/dev/null | grep -Ei '\.(pcap|pcapng|cap|erf|snoop)$')
if [ -z "$tracked_pcap" ]; then
    pass "no .pcap / .pcapng tracked by git"
else
    fail "capture file tracked: $tracked_pcap"
fi

# --- 2. JSON outputs contain no identifiers -------------------------------
echo
echo "2. JSON outputs must contain counts only"
if [ ${#json_files[@]} -eq 0 ]; then
    pass "no JSON files in scope"
fi
for f in "${json_files[@]}"; do
    [ -z "$f" ] && continue
    checked=$((checked + 1))
    total=0
    total=$(( total + $(count '([0-9]{1,3}\.){3}[0-9]{1,3}' "$f") ))
    total=$(( total + $(count '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' "$f") ))
    total=$(( total + $(count 'pass(word|wd)?=|pwd=|secret=|token=' "$f" '-ciE') ))
    if [ "$total" -gt 0 ]; then
        fail "$f — $total identifying match(es)"
    else
        pass "$f"
    fi
done

# --- 3. scripts never write payloads or identity fields -------------------
echo
echo "3. analysis scripts must not serialise payloads or identities"
for f in "${script_files[@]}"; do
    [ -z "$f" ] && continue
    checked=$((checked + 1))
    bad=""
    if grep -qE '"(payload|raw_hex|src_ip|dst_ip|mac|hostname|ssid|sni|query_name)"[[:space:]]*:' "$f" 2>/dev/null; then
        bad="writes a payload or identity key to output"
    fi
    if grep -qE '\.load\.decode\(' "$f" 2>/dev/null; then
        bad="${bad:+$bad; }decodes packet bytes to text"
    fi
    if [ -n "$bad" ]; then
        fail "$f — $bad"
    else
        pass "$f"
    fi
done

# --- 4. no hardcoded private-network literals -----------------------------
echo
echo "4. no real-network literals in scripts"
literal_hits=0
for f in "${script_files[@]}"; do
    [ -z "$f" ] && continue
    n=$(count '"(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9]' "$f")
    if [ "$n" -gt 0 ]; then
        fail "$f — $n hardcoded private address(es)"
        literal_hits=$((literal_hits + n))
    fi
done
[ "$literal_hits" -eq 0 ] && pass "no script assumes a specific network"

# --- 5. documents name no real device, quote no real credential -----------
# The display filters necessarily contain the string "password=" — that is a
# Wireshark match expression, not a credential. The dangerous shape is an
# assignment with an actual value after it: at least eight non-space characters,
# which no key name in these documents is.
echo
echo "5. documents must not name real devices or quote credentials"
doc_hits=0
while IFS= read -r f; do
    [ -z "$f" ] && continue
    n=$(count 'pass(word|wd)?=["'"'"'`]?[^"'"'"'`[:space:]]{8,}|4KTV|Redmi-K|yy168ga9|l254s187|no-mad-world|BENJAMIN' "$f" '-ciE')
    if [ "$n" -gt 0 ]; then
        fail "$f — $n suspicious match(es)"
        doc_hits=$((doc_hits + n))
    fi
done < <(find analysis queries -name '*.md' 2>/dev/null)
[ "$doc_hits" -eq 0 ] && pass "no device names or credential values in documents"

# --- verdict --------------------------------------------------------------
echo
echo "──────────────────────────────────────────────"
if [ "$failures" -eq 0 ]; then
    printf '%sCLEAN%s — %d file(s) checked. Safe to commit.\n\n' "$GREEN" "$OFF" "$checked"
    exit 0
else
    printf '%sBLOCKED%s — %d failure(s). Do not commit.\n\n' "$RED" "$OFF" "$failures"
    exit 1
fi
