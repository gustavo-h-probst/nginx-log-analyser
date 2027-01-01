#!/usr/bin/env bash
#
# nginx-log-analyser - summarise an Nginx access log (Combined Log Format).
#
# Exit codes: 0 success, 1 runtime error, 2 invalid arguments, 3 input file error

set -Eeuo pipefail

readonly VERSION="1.0.0"
readonly PROGRAM="${0##*/}"
readonly DEFAULT_TOP=5

readonly EXIT_RUNTIME=1
readonly EXIT_USAGE=2
readonly EXIT_INPUT=3

readonly HEAVY_RULE="========================================"
readonly LIGHT_RULE="----------------------------------------"

log_file=""
top="$DEFAULT_TOP"
use_color=1
bold="" cyan="" green="" reset=""

usage() {
    cat <<USAGE
Usage: $PROGRAM [OPTIONS] LOG_FILE
       $PROGRAM [OPTIONS] --file LOG_FILE

Show the most frequent IP addresses, requested paths, response status codes
and user agents in an Nginx access log (Combined Log Format).

Options:
  -f, --file FILE   Log file to analyse (alternative to the LOG_FILE argument)
  -n, --top N       Number of results per section (default: $DEFAULT_TOP)
      --no-color    Disable coloured output
  -h, --help        Show this help and exit
  -V, --version     Show the version and exit

Exit codes:
  0  success
  1  runtime error
  2  invalid arguments
  3  input file error
USAGE
}

# die EXIT_CODE MESSAGE
die() {
    printf '%s: error: %s\n' "$PROGRAM" "$2" >&2
    if (($1 == EXIT_USAGE)); then
        printf "Try '%s --help' for more information.\n" "$PROGRAM" >&2
    fi
    exit "$1"
}

set_log_file() {
    [[ -n "$1" ]] || die "$EXIT_USAGE" "the log file name must not be empty"
    [[ -z "$log_file" ]] || die "$EXIT_USAGE" "only one log file can be analysed at a time"
    log_file="$1"
}

set_top() {
    [[ "$1" =~ ^[1-9][0-9]{0,8}$ ]] ||
        die "$EXIT_USAGE" "invalid value for --top: '$1' (expected an integer from 1 to 999999999)"
    top="$1"
}

parse_arguments() {
    while (($# > 0)); do
        case "$1" in
            -h | --help)
                usage
                exit 0
                ;;
            -V | --version)
                printf 'nginx-log-analyser %s\n' "$VERSION"
                exit 0
                ;;
            -f | --file)
                (($# >= 2)) || die "$EXIT_USAGE" "option '$1' requires a value"
                set_log_file "$2"
                shift
                ;;
            --file=*) set_log_file "${1#*=}" ;;
            -n | --top)
                (($# >= 2)) || die "$EXIT_USAGE" "option '$1' requires a value"
                set_top "$2"
                shift
                ;;
            --top=*) set_top "${1#*=}" ;;
            --no-color) use_color=0 ;;
            --)
                shift
                while (($# > 0)); do
                    set_log_file "$1"
                    shift
                done
                return
                ;;
            -*) die "$EXIT_USAGE" "unknown option: '$1'" ;;
            *) set_log_file "$1" ;;
        esac
        shift
    done
}

check_dependencies() {
    local tool
    for tool in awk sort; do
        command -v "$tool" >/dev/null 2>&1 ||
            die "$EXIT_RUNTIME" "required utility not found: $tool"
    done
}

# Non-regular files are accepted so that <(zcat access.log.gz) works.
validate_log_file() {
    [[ -n "$log_file" ]] || die "$EXIT_USAGE" "no log file specified"
    [[ -e "$log_file" ]] || die "$EXIT_INPUT" "file not found: $log_file"
    [[ ! -d "$log_file" ]] || die "$EXIT_INPUT" "not a file: $log_file"
    [[ -r "$log_file" ]] || die "$EXIT_INPUT" "file is not readable (permission denied): $log_file"
    if [[ -f "$log_file" && ! -s "$log_file" ]]; then
        die "$EXIT_INPUT" "file is empty: $log_file"
    fi
}

setup_colors() {
    if ((use_color)) && [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
        bold=$'\033[1m' cyan=$'\033[36m' green=$'\033[32m' reset=$'\033[0m'
    fi
}

# Read the log once and print tab-separated records:
#   0  VALID  MALFORMED  WITHOUT_PATH      (always the first line)
#   S  COUNT  VALUE                        (S: 1 IP, 2 path, 3 status, 4 agent)
# Values are ranked by count, ties are broken by byte order, and at most
# $top values are kept per section. LC_ALL=C makes awk treat the log as bytes,
# so invalid UTF-8 is harmless and the order does not depend on the locale.
#
# The regular expressions avoid {n} and [:class:], which old mawk lacks.
analyse() {
    LC_ALL=C awk '
        # Split a quoted field off the front of "rest", which must start just
        # after the opening quote. A backslash escapes the next character.
        function take_quoted(    end) {
            # Fast path: a field without backslashes ends at the next quote.
            end = index(rest, "\"")
            if (end == 0) return 0
            field = substr(rest, 1, end - 1)
            if (index(field, "\\") == 0) {
                rest = substr(rest, end + 1)
                return 1
            }
            if (!match(rest, /^([^"\\]|\\.)*"/)) return 0
            field = substr(rest, 1, RLENGTH - 1)
            rest = substr(rest, RLENGTH + 1)
            return 1
        }

        function parse(line) {
            # $remote_addr
            if (!match(line, /^[^ ]+ /)) return 0
            ip = substr(line, 1, RLENGTH - 1)
            if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ &&
                ip !~ /^[0-9A-Fa-f]*:[0-9A-Fa-f:.]+$/ && ip != "unix:") return 0

            # - $remote_user [$time_local] "   (the user name may contain spaces)
            if (substr(line, RLENGTH + 1, 2) != "- ") return 0
            rest = substr(line, RLENGTH + 3)
            if (!match(rest, / \[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9]+:[0-9]+:[0-9]+ [-+][0-9]+\] "/) ||
                RSTART == 1) return 0
            rest = substr(rest, RSTART + RLENGTH)

            if (!take_quoted()) return 0
            request = field

            # $status $body_bytes_sent "
            if (!match(rest, /^ [0-9][0-9][0-9] ([0-9]+|-) "/)) return 0
            status = substr(rest, 2, 3)
            rest = substr(rest, RLENGTH + 1)

            if (!take_quoted()) return 0          # $http_referer
            if (substr(rest, 1, 2) != " \"") return 0
            rest = substr(rest, 3)
            if (!take_quoted()) return 0
            agent = (field == "") ? "-" : field

            # Extra fields are allowed, but only when separated by a space.
            return rest == "" || substr(rest, 1, 1) == " "
        }

        # Path of "METHOD PATH PROTOCOL", or "" when there is none.
        function request_path(text) {
            if (!match(text, /^[A-Za-z_-]+ +/)) return ""
            text = substr(text, RLENGTH + 1)
            if (match(text, / +HTTP\/[0-9.]+$/)) text = substr(text, 1, RSTART - 1)
            return text
        }

        # Control characters could corrupt the records or the terminal.
        function emit(section, count, value) {
            gsub(/[\001-\037\177]/, "?", value)
            printf "%s\t%d\t%s\n", section, count, value
        }

        {
            sub(/\r$/, "")
            if (!parse($0)) { malformed++; next }
            valid++
            ips[ip]++
            statuses[status]++
            agents[agent]++
            path = request_path(request)
            if (path == "") without_path++
            else paths[path]++
        }

        END {
            printf "0\t%d\t%d\t%d\n", valid, malformed, without_path
            for (key in ips) emit(1, ips[key], key)
            for (key in paths) emit(2, paths[key], key)
            for (key in statuses) emit(3, statuses[key], key)
            for (key in agents) emit(4, agents[key], key)
        }
    ' <"$log_file" |
        LC_ALL=C sort -t $'\t' -k1,1n -k2,2nr -k3 |
        LC_ALL=C awk -F '\t' -v top="$top" '$1 == 0 || ++seen[$1] <= top'
}

print_section_title() {
    printf '\n%s%s%s\n' "$cyan" "$LIGHT_RULE" "$reset"
    printf '%s%s%s\n' "$bold" "$1" "$reset"
    printf '%s%s%s\n\n' "$cyan" "$LIGHT_RULE" "$reset"
}

print_report() {
    local -r titles=("" "IP ADDRESSES" "REQUESTED PATHS" "RESPONSE STATUS CODES" "USER AGENTS")
    local results="$1" valid="$2" malformed="$3" without_path="$4"
    local section count value current=0

    printf '%s%s\n          NGINX LOG ANALYSER\n%s%s\n\n' \
        "$bold$cyan" "$HEAVY_RULE" "$HEAVY_RULE" "$reset"
    printf 'File: %s\n' "$log_file"
    printf 'Total valid requests: %s\n' "$valid"
    printf 'Malformed entries skipped: %s\n' "$malformed"
    if ((without_path > 0)); then
        printf 'Valid requests without a path: %s\n' "$without_path"
    fi

    while IFS=$'\t' read -r section count value; do
        ((section > 0)) || continue
        # Titles are printed for every section, even one with no values.
        while ((current < section)); do
            current=$((current + 1))
            print_section_title "TOP $top ${titles[current]}"
            ((current == section)) || printf '(no data)\n'
        done
        printf '%s - %s%s%s requests\n' "$value" "$green" "$count" "$reset"
    done <<<"$results"

    printf '\n%s%s\nAnalysis completed successfully.\n%s%s\n' \
        "$bold$cyan" "$HEAVY_RULE" "$HEAVY_RULE" "$reset"
}

main() {
    local results valid malformed without_path

    parse_arguments "$@"
    check_dependencies
    validate_log_file
    setup_colors

    results="$(analyse)" || die "$EXIT_RUNTIME" "failed to process: $log_file"
    IFS=$'\t' read -r _ valid malformed without_path <<<"$results"

    if ((valid + malformed == 0)); then
        die "$EXIT_INPUT" "file is empty: $log_file"
    elif ((valid == 0)); then
        die "$EXIT_INPUT" "no valid Combined Log Format entries in $log_file ($malformed malformed entries skipped)"
    fi

    print_report "$results" "$valid" "$malformed" "$without_path"
}

main "$@"
