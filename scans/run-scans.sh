#!/usr/bin/env bash
# Usage: scans/run-scans.sh <src-dir> <out-dir>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$1" && pwd); OUT=$(mkdir -p "$2" && cd "$2" && pwd)
docker run --rm -v "$SRC":/src:ro -v "$OUT":/out python:3.12-slim sh -c '
  pip install -q bandit==1.8.0 pip-audit==2.7.3 >/dev/null 2>&1
  bandit -r /src/app -f json -o /out/bandit.json -q; bandit -r /src/app -f txt -o /out/bandit.txt -q
  pip-audit -r /src/app/requirements.txt --no-deps --disable-pip -f json -o /out/pip-audit.json 2>/dev/null; true'
docker run --rm -v "$SRC":/src:ro -v "$OUT":/out semgrep/semgrep:1.99.0 \
  semgrep scan --config p/python --config p/flask --config p/secrets --metrics=off --json -o /out/semgrep.json /src/app >/dev/null 2>&1
gitleaks dir "$SRC/app" -c "$HERE/gitleaks.toml" -f json -r "$OUT/gitleaks.json" --exit-code 0 >/dev/null 2>&1
echo "scan done -> $OUT"
