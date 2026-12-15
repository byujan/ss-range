#!/usr/bin/env bash
set -euo pipefail
: "${CP:?control-plane URL, e.g. http://<cp-ip>:8000}"
: "${VERIFIER:?verifier URL from terraform output}"
EID="$(curl -s -XPOST "$CP/engagements" -H 'content-type: application/json' -d '{"policy":{}}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["engagement_id"])')"
echo "engagement=$EID"
CUR="$(curl -s "$CP/engagements/$EID/egress/current" | python3 -c 'import sys,json;print(json.load(sys.stdin)["public_ip"])')"
OBS="$(curl -s "$VERIFIER/whoami" | python3 -c 'import sys,json;print(json.load(sys.stdin)["observed_ip"])')"
echo "control-plane says egress=$CUR ; verifier observed=$OBS"
[ "$CUR" = "$OBS" ] || { echo "MISMATCH (capture guard)"; exit 1; }
curl -s -XPOST "$CP/engagements/$EID/rotate" -d '{"strategy":"tor-exit"}' -H 'content-type: application/json' >/dev/null
NEW="$(curl -s "$CP/engagements/$EID/egress/current" | python3 -c 'import sys,json;print(json.load(sys.stdin)["public_ip"])')"
echo "after tor rotate egress=$NEW"
[ "$NEW" != "$CUR" ] || { echo "rotation did not change origin"; exit 1; }
echo "SMOKE OK"
