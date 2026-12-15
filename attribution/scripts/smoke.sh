#!/usr/bin/env bash
# Manual smoke test against a real deployed chain. Not run by `make test`.
#
# Precondition: this host's outbound traffic must traverse the attribution chain.
# The script starts the packaged plugin tunnel itself, then every whoami probe is
# sent through that tunnel. Only then does the capture guard (control-plane egress
# == verifier-observed IP) hold. Probing the verifier from an untunneled shell
# would observe the caller's own IP and always MISMATCH.
set -euo pipefail
: "${CP:?control-plane URL, e.g. http://localhost:8000 when run on the control-plane host}"
: "${VERIFIER:?verifier URL from terraform output (verifier_url); internal-only}"
: "${OVPN:?path to the issued OpenVPN client profile (.ovpn) for this engagement}"
ATTRIB="${ATTRIB:-attrib}"

json_field() { python3 -c "import sys,json;print(json.load(sys.stdin)[\"$1\"])"; }

# Bring the tunnel up so the whoami probes below egress through the chain.
"$ATTRIB" --ovpn "$OVPN" --control-plane "$CP" up
trap '"$ATTRIB" --ovpn "$OVPN" --control-plane "$CP" down >/dev/null 2>&1 || true' EXIT

# Wait (up to ~60s) for the verifier to be reachable through the tunnel.
for _ in $(seq 1 30); do
  if curl -s -m 5 "$VERIFIER/whoami" >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -s -m 10 "$VERIFIER/whoami" >/dev/null || { echo "verifier unreachable through tunnel"; exit 1; }

probe() { curl -s -m 10 "$VERIFIER/whoami" | json_field observed_ip; }

EID="$(curl -s -XPOST "$CP/engagements" -H 'content-type: application/json' -d '{"policy":{}}' | json_field engagement_id)"
echo "engagement=$EID"

# Phase 1: rotating-EIP egress.
CUR="$(curl -s "$CP/engagements/$EID/egress/current" | json_field public_ip)"
OBS="$(probe)"
echo "eip phase: control-plane says egress=$CUR ; verifier observed (via tunnel)=$OBS"
[ "$CUR" = "$OBS" ] || { echo "MISMATCH (capture guard)"; exit 1; }

# Phase 2: TOR egress.
curl -s -XPOST "$CP/engagements/$EID/rotate" -d '{"strategy":"tor-exit"}' -H 'content-type: application/json' >/dev/null
NEW_CUR="$(curl -s "$CP/engagements/$EID/egress/current" | json_field public_ip)"
NEW_OBS="$(probe)"
echo "tor phase: control-plane says egress=$NEW_CUR ; verifier observed (via tunnel)=$NEW_OBS"
[ "$NEW_CUR" = "$NEW_OBS" ] || { echo "MISMATCH after rotation (capture guard)"; exit 1; }
[ "$NEW_OBS" != "$OBS" ] || { echo "rotation did not change observed origin"; exit 1; }

echo "SMOKE OK"
