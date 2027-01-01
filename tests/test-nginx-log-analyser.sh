#!/usr/bin/env bash
#
# Automated tests for nginx-log-analyser.sh. No network or Nginx is needed.
# Usage: tests/test-nginx-log-analyser.sh

# Literal backslashes, dollar signs and mixed quoting are intended test data.
# shellcheck disable=SC1003,SC1078,SC1079,SC2016

set -uo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TESTS_DIR
readonly SCRIPT="$TESTS_DIR/../nginx-log-analyser.sh"
readonly FIXTURE="$TESTS_DIR/fixtures/sample-access.log"

WORK_DIR="$(mktemp -d)" || exit 1
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT TERM

passed=0 failed=0 skipped=0
status=0 output="" errors=""

# Run the analyser, capturing $status, $output (stdout) and $errors (stderr).
run() {
    "$SCRIPT" "$@" >"$WORK_DIR/stdout" 2>"$WORK_DIR/stderr"
    status=$?
    output="$(<"$WORK_DIR/stdout")"
    errors="$(<"$WORK_DIR/stderr")"
}

pass() {
    passed=$((passed + 1))
    printf 'ok   - %s\n' "$1"
}

fail() {
    failed=$((failed + 1))
    printf 'FAIL - %s\n       expected: %q\n       actual:   %q\n' "$1" "$2" "$3"
}

skip() {
    skipped=$((skipped + 1))
    printf 'skip - %s\n' "$1"
}

assert_equals() { # NAME EXPECTED ACTUAL
    if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1" "$2" "$3"; fi
}

assert_contains() { # NAME EXPECTED_SUBSTRING ACTUAL
    if [[ "$3" == *"$2"* ]]; then pass "$1"; else fail "$1" "*$2*" "$3"; fi
}

# Run with arguments and check the exit code and a part of the error message.
assert_error() { # NAME EXPECTED_STATUS EXPECTED_MESSAGE [ARGS...]
    local name="$1" expected_status="$2" message="$3"
    shift 3
    run "$@"
    assert_equals "$name: exit code" "$expected_status" "$status"
    assert_contains "$name: message" "$message" "$errors"
    assert_equals "$name: nothing on stdout" "" "$output"
}

# Print the result lines of the section whose title ends with $1.
section() {
    awk -v title="$1" '
        /^TOP [0-9]+ / { active = ($0 ~ ("^TOP [0-9]+ " title "$")); next }
        /^(---|===)/ { next }
        /^Analysis completed/ { active = 0 }
        active && $0 != "" { print }
    ' <<<"$output"
}

# entry IP REQUEST STATUS AGENT: print one Combined Log Format line.
entry() {
    printf '%s - - [10/May/2024:13:00:00 +0000] "%s" %s 10 "-" "%s"\n' "$1" "$2" "$3" "$4"
}

# --- Extraction, counting and ordering ---------------------------------------

run "$FIXTURE"
assert_equals "fixture: exit code" 0 "$status"
assert_equals "fixture: nothing on stderr" "" "$errors"
assert_equals "IP addresses are extracted, counted and ordered" \
"203.0.113.10 - 5 requests
203.0.113.20 - 4 requests
2001:db8::1 - 2 requests
198.51.100.7 - 1 requests" "$(section "IP ADDRESSES")"
assert_equals "paths keep query strings; ties are in byte order" \
"/api/v1/users - 4 requests
/search?q=nginx&page=2 - 3 requests
/missing - 2 requests
/only-once - 1 requests
/search?q=bash - 1 requests" "$(section "REQUESTED PATHS")"
assert_equals "status codes; the sixth (500) is left out" \
"200 - 5 requests
404 - 3 requests
201 - 1 requests
304 - 1 requests
400 - 1 requests" "$(section "RESPONSE STATUS CODES")"
assert_equals "user agents keep spaces and escaped quotes" \
'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) - 4 requests
curl/8.0.1 - 3 requests
- - 2 requests
Agent \"quoted\" v1 - 2 requests
Googlebot/2.1 - 1 requests' "$(section "USER AGENTS")"
assert_contains "valid entries are counted" "Total valid requests: 12" "$output"
assert_contains "malformed entries are counted" "Malformed entries skipped: 4" "$output"
assert_contains "requests without a path are counted" "Valid requests without a path: 1" "$output"

# Counts must be compared as numbers: 10 > 9 > 2.
{
    for _ in {1..9}; do entry 192.0.2.9 "GET /nine HTTP/1.1" 200 a; done
    for _ in {1..2}; do entry 192.0.2.2 "GET /two HTTP/1.1" 200 a; done
    for _ in {1..10}; do entry 192.0.2.10 "GET /ten HTTP/1.1" 200 a; done
} >"$WORK_DIR/numeric.log"
run "$WORK_DIR/numeric.log"
assert_equals "counts are ordered numerically" \
"/ten - 10 requests
/nine - 9 requests
/two - 2 requests" "$(section "REQUESTED PATHS")"

# --- --top -------------------------------------------------------------------

for i in {1..12}; do
    entry "192.0.2.$i" "GET /page/$i HTTP/1.1" 200 "agent $i"
done >"$WORK_DIR/twelve.log"
run "$WORK_DIR/twelve.log"
assert_equals "five results by default" 5 "$(section "IP ADDRESSES" | wc -l | tr -d ' ')"
run --top 10 "$WORK_DIR/twelve.log"
assert_equals "--top 10 shows ten results" 10 "$(section "USER AGENTS" | wc -l | tr -d ' ')"
assert_contains "--top is shown in the titles" "TOP 10 IP ADDRESSES" "$output"
run --top=1 --file="$FIXTURE"
assert_equals "--top=1 and --file=FILE" "203.0.113.10 - 5 requests" "$(section "IP ADDRESSES")"
run "$WORK_DIR/twelve.log" --top 100
assert_equals "--top larger than the data" 12 "$(section "REQUESTED PATHS" | wc -l | tr -d ' ')"

for value in 0 -1 abc 2.5 "" 05 9999999999; do
    assert_error "--top '$value'" 2 "invalid value for --top" --top "$value" "$FIXTURE"
done

# --- Unusual input -----------------------------------------------------------

{
    entry 192.0.2.1 "GET / HTTP/1.1" 200 'trailing backslash \\'
    entry 192.0.2.1 "GET /a b HTTP/1.1" 200 'back\slash %s $HOME *'
    entry 192.0.2.1 "GET /http09" 200 ""
    entry 192.0.2.1 '\x16\x03\x01' 400 "-"
    entry 999 "GET /bad-ip HTTP/1.1" 200 x
    entry "" "GET /no-ip HTTP/1.1" 200 x
    entry 192.0.2.1 "GET /bad-status HTTP/1.1" 20x x
    printf '\n'
    printf '%s "10.0.0.1"\n' "$(entry 192.0.2.1 "GET /extra HTTP/1.1" 200 forwarded)"
    printf '%s\r\n' "$(entry 192.0.2.1 "GET /crlf HTTP/1.1" 200 crlf)"
    entry 192.0.2.1 $'GET /esc\033[31m HTTP/1.1' 200 $'tab\there'
    entry 192.0.2.1 $'GET /latin1-\xe9 HTTP/1.1' 200 utf8-ção
    printf '%s' "$(entry 192.0.2.1 "GET /no-newline HTTP/1.1" 200 last)"
} >"$WORK_DIR/unusual.log"
run --top 20 "$WORK_DIR/unusual.log"
assert_equals "unusual input: exit code" 0 "$status"
assert_contains "unusual input: valid entries" "Total valid requests: 9" "$output"
assert_contains "unusual input: malformed entries" "Malformed entries skipped: 4" "$output"
assert_equals "unusual input: paths" \
"/ - 1 requests
/a b - 1 requests
/crlf - 1 requests
/esc?[31m - 1 requests
/extra - 1 requests
/http09 - 1 requests
"$'/latin1-\xe9'" - 1 requests
/no-newline - 1 requests" "$(section "REQUESTED PATHS")"
assert_equals "unusual input: agents" \
'- - 2 requests
back\slash %s $HOME * - 1 requests
crlf - 1 requests
forwarded - 1 requests
last - 1 requests
tab?here - 1 requests
trailing backslash \\ - 1 requests
utf8-ção - 1 requests' "$(section "USER AGENTS")"

entry 192.0.2.1 "-" 400 "-" >"$WORK_DIR/no-path.log"
run "$WORK_DIR/no-path.log"
assert_equals "a section without values" "(no data)" "$(section "REQUESTED PATHS")"

cp "$FIXTURE" "$WORK_DIR/name with = spaces.log"
run "$WORK_DIR/name with = spaces.log"
assert_equals "file name with spaces and '='" 0 "$status"
cp "$FIXTURE" "$WORK_DIR/-dash.log"
output="$(cd "$WORK_DIR" && "$SCRIPT" -- -dash.log 2>&1)"
assert_contains "file name after --" "File: -dash.log" "$output"
run <(cat "$FIXTURE")
assert_contains "process substitution" "Total valid requests: 12" "$output"

# --- Input file errors -------------------------------------------------------

: >"$WORK_DIR/empty.log"
printf 'garbage\nmore garbage\n' >"$WORK_DIR/garbage.log"
assert_error "empty file" 3 "file is empty" "$WORK_DIR/empty.log"
assert_error "missing file" 3 "file not found" "$WORK_DIR/missing.log"
assert_error "directory" 3 "not a file" "$WORK_DIR"
assert_error "only malformed entries" 3 "2 malformed entries" "$WORK_DIR/garbage.log"
cp "$FIXTURE" "$WORK_DIR/unreadable.log"
chmod 000 "$WORK_DIR/unreadable.log"
if [[ -r "$WORK_DIR/unreadable.log" ]]; then
    skip "unreadable file (this user can read any file, probably root)"
else
    assert_error "unreadable file" 3 "not readable" "$WORK_DIR/unreadable.log"
fi

# --- Command line ------------------------------------------------------------

assert_error "no arguments" 2 "no log file specified"
assert_error "unknown option" 2 "unknown option: '--wrong'" --wrong "$FIXTURE"
assert_error "--file without a value" 2 "requires a value" --file
assert_error "--top without a value" 2 "requires a value" "$FIXTURE" --top
assert_error "two log files" 2 "only one log file" --file "$FIXTURE" "$FIXTURE"

run --help
assert_equals "--help: exit code" 0 "$status"
assert_contains "--help: usage" "Usage:" "$output"
run --version
assert_equals "--version: exit code" 0 "$status"
if [[ "$output" =~ ^nginx-log-analyser\ [0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    pass "--version: output"
else
    fail "--version: output" "nginx-log-analyser X.Y.Z" "$output"
fi

# --- Environment -------------------------------------------------------------

mkdir "$WORK_DIR/no-tools" "$WORK_DIR/broken" "$WORK_DIR/tmp"
output="$(PATH="$WORK_DIR/no-tools" "$BASH" "$SCRIPT" "$FIXTURE" 2>&1)"
assert_equals "missing utility: exit code" 1 "$?"
assert_contains "missing utility: message" "required utility not found: awk" "$output"

printf '#!/bin/sh\nexit 2\n' >"$WORK_DIR/broken/sort"
chmod +x "$WORK_DIR/broken/sort"
output="$(PATH="$WORK_DIR/broken:$PATH" "$SCRIPT" "$FIXTURE" 2>&1)"
assert_equals "failing utility: exit code" 1 "$?"
assert_contains "failing utility: message" "failed to process" "$output"

TMPDIR="$WORK_DIR/tmp" run "$FIXTURE"
assert_equals "no temporary files are left behind" "" "$(ls -A "$WORK_DIR/tmp")"

# Colours need a terminal, which script(1) from util-linux emulates.
run "$FIXTURE"
if [[ "$output" != *$'\033'* ]]; then
    pass "no colours when the output is not a terminal"
else
    fail "no colours when the output is not a terminal" "no escapes" "$output"
fi
if script -qec true /dev/null >/dev/null 2>&1 </dev/null; then
    command_line="$(printf '%q %q' "$SCRIPT" "$FIXTURE")"
    output="$(env -u NO_COLOR TERM=xterm SHELL="$BASH" script -qec "$command_line" /dev/null </dev/null)"
    assert_contains "colours on a terminal" $'\033[1m' "$output"
    output="$(env -u NO_COLOR TERM=xterm SHELL="$BASH" script -qec "$command_line --no-color" /dev/null </dev/null)"
    if [[ "$output" == *"TOP 5"* && "$output" != *$'\033'* ]]; then
        pass "--no-color on a terminal"
    else
        fail "--no-color on a terminal" "report without escapes" "$output"
    fi
else
    skip "colours on a terminal (script(1) is not available)"
fi

printf '\n%d passed, %d failed, %d skipped\n' "$passed" "$failed" "$skipped"
((failed == 0))
