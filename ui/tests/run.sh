#!/bin/bash
# tests/run.sh <suite>...: runs browser suites one after the other, each for at most 15 minutes. When one fails or stands still,
# it shows what the browser was asked and has not answered, and the last messages between the two.
export DEBUG=pw:protocol DEBUG_FILE="${RUNNER_TEMP:-/tmp}/browser.log"
for suite in "$@"; do
  : > "$DEBUG_FILE"
  timeout --kill-after=10 15m node "tests/$suite.js"
  code=$?
  [ $code = 0 ] && continue
  echo "$suite ended with $code$([ $code = 124 ] && echo ', it stood still for too long')"
  echo '--- asked and not answered'
  awk 'match($0, /(SEND ►|◀ RECV) \{"id":[0-9]+/) { id = substr($0, RSTART, RLENGTH); sub(/.*:/, "", id); if ($0 ~ /SEND/) asked[id] = $0; else delete asked[id] } END { for (id in asked) print substr(asked[id], 1, 400) }' "$DEBUG_FILE" | sort | tail -n 20
  echo '--- the last messages'
  tail -n 40 "$DEBUG_FILE" | cut -c1-300
  exit $code
done
