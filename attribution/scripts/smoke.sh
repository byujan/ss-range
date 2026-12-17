#!/usr/bin/env bash
# Manual smoke test against a real deployed chain. Not run by `make test`.
#
# EIP phase only (TOR middle-hop is a follow-on and is out of scope here).
#
# Each agent fetches its own OpenVPN profile from the control plane (POST
# /engagements/{id}/agents) when `attrib up --engagement` runs. The tunnel is
# brought up first, and every probe is sent through it. Only then does the
# capture guard (control-plane egress == verifier-observed IP) hold. Probing the
# verifier from an untunneled shell observes the caller's own IP and always MISMATCHes.
#
# Run one agent at a time on this host: openvpn tunnels share the default route.
set -euo pipefail
: "${CP:?control-plane URL, e.g. http://localhost:8000 when run on the control-plane host}"
: "${VERIFIER:?verifier URL from terraform output (verifier_url); internal-only}"
ATTRIB="${ATTRIB:-attrib}"

WORK="$(mktemp -d)"
OVPN_A="$WORK/agent-a.ovpn"
OVPN_B="$WORK/agent-b.ovpn"
cleanup() {
  for f in "$OVPN_A" "$OVPN_B"; do
    "$ATTRIB" --ovpn "$f" --control-plane "$CP" down >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

json_field() { python3 -c "import sys,json;print(json.load(sys.stdin)[\"$1\"])"; }
probe() { curl -s -m 10 "$VERIFIER/whoami" | json_field observed_ip; }

# Wait (up to ~90s) until traffic actually egresses THROUGH the chain. The verifier
# is publicly reachable, so a bare curl succeeds even with no tunnel. Ready means the
# verifier-observed IP (sent through the tunnel) equals the control plane's current
# egress. A persistent mismatch still fails, once the timeout is hit.
wait_tunnel() {
  local deadline=$((SECONDS + 90)) cur obs
  while (( SECONDS < deadline )); do
    cur="$(curl -s -m 5 "$CP/engagements/$EID/egress/current" | json_field public_ip 2>/dev/null || true)"
    obs="$(probe 2>/dev/null || true)"
    if [ -n "$cur" ] && [ "$cur" = "$obs" ]; then return 0; fi
    sleep 3
  done
  echo "tunnel did not come up / not egressing through chain (observed=${obs:-none} egress=${cur:-none})"
  exit 1
}

# A rotation is effected on the entry node over async SSM, so the new egress is
# observed a few seconds after the control plane reports it. Poll (up to ~45s)
# until the tunnel actually egresses via the newly-selected EIP, rather than
# racing the propagation with a single immediate probe.
wait_rotation() {
  local want="$1" deadline=$((SECONDS + 45)) obs
  while (( SECONDS < deadline )); do
    obs="$(probe 2>/dev/null || true)"
    [ "$obs" = "$want" ] && return 0
    sleep 3
  done
  echo "rotation did not propagate through chain (observed=${obs:-none} want=$want)"
  exit 1
}

EID="$(curl -s -XPOST "$CP/engagements" -H 'content-type: application/json' -d '{"policy":{}}' | json_field engagement_id)"
echo "engagement=$EID"

# Agent A: fetch profile from /agents, bring up the tunnel.
"$ATTRIB" --ovpn "$OVPN_A" --control-plane "$CP" --engagement "$EID" up
wait_tunnel

# Phase 1: rotating-EIP egress, probed through agent A's tunnel.
CUR="$(curl -s "$CP/engagements/$EID/egress/current" | json_field public_ip)"
OBS="$(probe)"
echo "eip phase: control-plane says egress=$CUR ; verifier observed (via tunnel)=$OBS"
[ "$CUR" = "$OBS" ] || { echo "MISMATCH (capture guard)"; exit 1; }

# Record the observation on the control plane (same capture guard, server side).
REP="$("$ATTRIB" --control-plane "$CP" --engagement "$EID" --verifier "$VERIFIER" report)"
echo "$REP" | python3 -c 'import sys,json; sys.exit(1 if json.load(sys.stdin)["mismatch"] else 0)' \
  || { echo "MISMATCH recorded by control plane"; exit 1; }

# Rotate the egress and assert the observed origin changed.
curl -s -XPOST "$CP/engagements/$EID/rotate" -d '{"strategy":"rotating-eip"}' \
  -H 'content-type: application/json' >/dev/null
NEW_CUR="$(curl -s "$CP/engagements/$EID/egress/current" | json_field public_ip)"
wait_rotation "$NEW_CUR"
NEW_OBS="$(probe)"
echo "rotated: control-plane says egress=$NEW_CUR ; verifier observed (via tunnel)=$NEW_OBS"
[ "$NEW_CUR" = "$NEW_OBS" ] || { echo "MISMATCH after rotation (capture guard)"; exit 1; }
[ "$NEW_OBS" != "$OBS" ] || { echo "rotation did not change observed origin"; exit 1; }

# Swarm check: agent A leaves, agent B joins with its own profile and must share
# the current egress.
"$ATTRIB" --ovpn "$OVPN_A" --control-plane "$CP" down
"$ATTRIB" --ovpn "$OVPN_B" --control-plane "$CP" --engagement "$EID" up
wait_tunnel
B_OBS="$(probe)"
echo "second agent: control-plane says egress=$NEW_CUR ; verifier observed (via tunnel)=$B_OBS"
[ "$B_OBS" = "$NEW_CUR" ] || { echo "second agent did not share current egress"; exit 1; }

echo "SMOKE OK"
