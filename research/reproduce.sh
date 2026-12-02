#!/bin/sh
# Reproduce the scan: downloads each package tarball (no install, no scripts) and scans it statically.
# Usage: sh research/reproduce.sh   (run from the repo root; needs node/npm and python3)
set -e
mkdir -p .research/tgz .research/pkgs
python3 -c "import json;print('\n'.join(f\"{t['name']}@{t['version_scanned']}\" for t in json.load(open('research/targets.json'))))" \
  | xargs -P 8 -I{} npm pack "{}" --pack-destination .research/tgz --ignore-scripts --silent >/dev/null
for f in .research/tgz/*.tgz; do n=$(basename "$f" .tgz); mkdir -p ".research/pkgs/$n"; tar -xzf "$f" -C ".research/pkgs/$n"; done
for d in .research/pkgs/*/package; do
  printf "%-55s " "$(python3 -c "import json;print(json.load(open('$d/package.json'))['name'])")"
  python3 scanner.py "$d" --json | python3 -c "import json,sys;r=json.load(sys.stdin);print(r['overall_risk'], len(r['tools']),'tools')"
done
