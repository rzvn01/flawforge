#!/bin/bash
# shard.sh <package> <n> <of> <tests>: with the race detector, every test of a package whose number in the list is n, counted
# from 0 to of-1. Together the shards run all but <tests>, which other jobs run without it.
set -euo pipefail
all=$(go test -race -list . "$1" | grep -E '^(Test|Example|Fuzz)')
mine=$(grep -vE "$4" <<< "$all" | awk -v n="$2" -v of="$3" 'NR % of == n' | paste -sd'|')
[ -n "$mine" ]
echo "$(wc -l <<< "$all") tests in $1, here $(tr '|' '\n' <<< "$mine" | wc -l)"
go test -race -timeout 30m -run "^($mine)\$" "${@:5}" "$1"
