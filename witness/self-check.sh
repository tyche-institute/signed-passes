#!/bin/sh
# Self-check: a command-line round trip with an Ed25519 key. It needs no test framework.
# Usage, in this folder: sh self-check.sh [python command]   (default: python3)
# It must end with "round trip ok". A changed record and another owner's key must be refused with exit code 1.
set -eu
PY="${1:-python3}"
d="$(mktemp -d)"
trap 'rm -r "$d"' EXIT
trap 'exit 130' INT TERM

"$PY" -I -B witness.py --version
"$PY" -I -B witness.py verify --public-key demo/demo-public-key.json --waterfall demo/synthetic-waterfall.png \
    --metadata demo/synthetic-observation.json demo/synthetic-demo.json
"$PY" -I -B witness.py verify --public-key testdata/made-by-0.1/ed25519-public-key.json \
    --waterfall demo/synthetic-waterfall.png --metadata demo/synthetic-observation.json \
    testdata/made-by-0.1/ed25519-record.json

"$PY" -I -B witness.py keygen --private "$d/owner.key" --public "$d/owner.pub"
printf 'C0FFEE00\n8a8aa6\n' > "$d/frames.txt"
"$PY" -I -B witness.py make --key "$d/owner.key" --metadata demo/synthetic-observation.json \
    --waterfall demo/synthetic-waterfall.png --frames "$d/frames.txt" --crc-ok 2 \
    --station-id 0 --grid JJ00 --clock-source unknown --out "$d/record.json"
"$PY" -I -B witness.py verify --public-key "$d/owner.pub" --waterfall demo/synthetic-waterfall.png \
    --frames "$d/frames.txt" --metadata demo/synthetic-observation.json "$d/record.json"

# a record changed after signing: exit code 1
sed 's/"JJ00"/"JJ01"/' "$d/record.json" > "$d/changed.json"
if cmp -s "$d/record.json" "$d/changed.json"; then echo "the record was not changed"; exit 9; fi
rc=0; "$PY" -I -B witness.py verify --public-key "$d/owner.pub" "$d/changed.json" || rc=$?
test "$rc" -eq 1 || { echo "a changed record: expected exit code 1, got $rc"; exit 1; }

# another owner's public key: exit code 1
rc=0; "$PY" -I -B witness.py verify --public-key demo/demo-public-key.json "$d/record.json" || rc=$?
test "$rc" -eq 1 || { echo "another owner's key: expected exit code 1, got $rc"; exit 1; }

echo "round trip ok"
