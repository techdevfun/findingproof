#!/usr/bin/env bash
# Capture a real transcript from live CLI runs. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  echo "\$ node dist/cli.js $*" >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# findingproof 0.1.0 - do your audit findings point at real code?" >> "$out"
echo "" >> "$out"
run check examples/findings-stale.json --root examples/app
run check examples/findings-clean.json --root examples/app
run check examples/results.sarif --root examples/app
echo "\$ node dist/cli.js explain verdicts | head -n 9" >> "$out"
node dist/cli.js explain verdicts | head -n 9 >> "$out"
echo "exit: 0" >> "$out"
wc -l "$out"
