#!/usr/bin/env bash
# Runs the tests of one package. A failure is the answer, not an error.
set -u
[ "$CLEAN" = 1 ] && PATH="$(printf %s "$PATH" | sed -E 's#/{2,}#/#g')" && export PATH
OUT="$PWD/probe.json"; ERR="$PWD/probe.err"
if [ "$MODE" = EACH ]; then
  go test -c -o box.test.exe "$PACKAGE" 2> "$ERR" || exit 0
  T="$PWD/box.test.exe"; cd "$PACKAGE"
  for t in $("$T" -test.list . 2>> "$ERR" | grep '^Test' | tr -d '\r'); do
    go tool test2json -t -p "$PACKAGE" "$T" -test.run "^$t\$" -test.v -test.timeout 90s -test.count 1 >> "$OUT" 2>> "$ERR"
  done
else
  [ "$MODE" = ALL ] && MODE=.
  go test -count=1 -timeout 15m -run "$MODE" -json "$PACKAGE" > "$OUT" 2> "$ERR"
fi
exit 0
