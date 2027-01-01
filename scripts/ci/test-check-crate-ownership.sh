#!/usr/bin/env bash
# Run the ownership check offline with fixture crates named after each scenario.
set -euo pipefail

cd "$(dirname "$0")"
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
export GITHUB_STEP_SUMMARY="$test_dir/summary"

cargo() {
    jq -n --args '{packages: [$ARGS.positional[] | {name: .}]}' "${fixtures[@]}"
}

sleep() { :; }

curl() {
    local output="" url crate
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --output) output=$2; shift ;;
            https://*) url=$1 ;;
        esac
        shift
    done
    crate=${url%/owners}
    crate=${crate##*/}
    local status=200 body='{"users":[{"login":"elsirion"},{"login":"dpc"}]}'
    case "$crate" in
        valid) ;;
        missing) body='{"users":[{"login":"dpc"}]}' ;;
        extra) body='{"users":[{"login":"dpc"},{"login":"elsirion"},{"login":"other"}]}' ;;
        unpublished)
            status=404
            body='{"errors":[{"detail":"crate `unpublished` does not exist"}]}' ;;
        http-*)
            status=${crate#http-}
            body='{"errors":[{"detail":"request failed"}]}' ;;
        malformed) body='{' ;;
        empty) body='' ;;
        bad-login) body='{"users":[{"login":null}]}' ;;
        network) return 7 ;;
        *) return 99 ;;
    esac
    if [ -z "$output" ]; then
        printf '%s' "$body"
        return
    fi
    printf '%s' "$body" > "$output"
    printf '%s' "$status"
}

run_check() {
    local expected=$1
    shift
    local fixtures=("$@")
    : > "$GITHUB_STEP_SUMMARY"
    set +e
    (source ./check-crate-ownership.sh) > "$test_dir/log" 2>&1
    local result=$?
    set -e
    if [ "$result" -ne "$expected" ]; then
        cat "$test_dir/log"
        echo "Expected exit $expected, got $result for $*"
        exit 1
    fi
}

expect_summary() {
    grep -Fq -- "$1" "$GITHUB_STEP_SUMMARY" || {
        cat "$test_dir/log"
        echo "Missing summary text: $1"
        exit 1
    }
}

run_check 0 valid
expect_summary "All published crates have correct ownership"
run_check 1 missing
expect_summary "missing: missing elsirion"
run_check 1 extra
expect_summary "extra: unexpected other"
run_check 0 unpublished
expect_summary "Not yet published on crates.io (1)"

for status in 403 404 429 503; do
    run_check 1 "http-$status"
    expect_summary "http-$status: HTTP $status"
done
for crate in malformed empty bad-login http-200; do
    run_check 1 "$crate"
    expect_summary "$crate: invalid ownership response"
done
run_check 1 network
expect_summary "network: curl failed (exit 7)"

# A failed lookup must not hide later ownership mismatches or skip valid crates.
run_check 1 http-503 missing network unpublished valid extra
expect_summary "Failed ownership lookups (2)"
expect_summary "Not yet published on crates.io (1)"
expect_summary "missing: missing elsirion"
expect_summary "extra: unexpected other"
grep -Fq 'Checking valid... ok' "$test_dir/log"
echo "Crate ownership checks passed"
