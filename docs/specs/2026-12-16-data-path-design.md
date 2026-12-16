# Managed Attribution — data path (phase 2) design

Status: **approved design, not yet implemented.** Written 2026-12-16.

Second deliverable for the managed attribution platform. The phase-1 slice
(`docs/specs/2026-12-14-managed-attribution-design.md`) built the control plane,
rotation logic, Terraform topology and verifier, but the actual packet-carrying
path was placeholder. This phase makes the chain **actually carry traffic** so the
verifier observes a rotating real public egress IP, with the attacker agent (and a
swarm of them) connecting over a hardened OpenVPN tunnel.

This document is the design. The implementation plan is a separate artifact.

## Scope of this phase

Build and deploy the working chain **end-to-end**:

```
attacker agent(s)  --OpenVPN(PKI+tls-crypt)-->  ENTRY EC2
                                                   │  routes target traffic to the
                                                   ▼  selected egress node (private IP)
                                   ROTATING EGRESS POOL (EC2 + EIP pool)
                                                   │  SNAT out the chosen Elastic IP
                                                   ▼
                              PUBLIC VERIFIER  (observes the visible egress EIP)
```

The **visible egress** is the rotating EC2 Elastic IP. After this phase you can
`terraform apply`, connect an agent, and watch the verifier report EIP A, rotate,
and report EIP B.

## Decisions taken

| Question | Decision |
|---|---|
| Topology | **Series: agent → entry EC2 → rotating egress pool → visible EIP.** The EC2 EIP is the visible, rotating face. |
| VPN auth | **PKI (easy-rsa) + `tls-crypt`.** Mutual TLS, per-agent client certs, hardened/obfuscated control channel. `AES-256-GCM`, `auth SHA256`, `tls-version-min 1.2`, `remote-cert-tls server`. |
| Multi-agent (swarm) | **Yes.** Per-agent client certs; the server handles N concurrent tunnels, each with its own tunnel IP. |
| Swarm egress model | **Shared chain:** all connected agents collectively present the *current* rotating egress identity. Per-agent egress is a later option. |
| CA / issuer | **The control plane is the CA.** It generates the PKI at provision, pushes server materials to the entry node over SSM, and issues per-agent client profiles. |
| Egress observation | **Public verifier.** Egress nodes SNAT out their EIP to the verifier over the public internet; the verifier observes the true public egress IP. |
| Egress capture | For `rotating-eip` the control plane records the EIP it *chose*; a plugin-side probe reports the observed IP via `POST /observed` to close the capture guard. |
| Key material | **Generated at deploy, lives on hosts/admin only. Never committed to git.** |
| TOR middle hop | **Deferred** to a fast follow-on spec (onion-service egress). Not wired in this phase. |

## Non-goals (this phase)

- TOR routing in the live path (deferred; `TorEgressProvider` stays present but is not
  wired into entry routing yet).
- Per-agent distinct egress (shared chain only).
- Range telemetry stamping (still its own later item).
- OpenVPN client-cert revocation workflow / CRL (issuance only for the prototype).

## Components and changes

Building on phase 1's layout under `infra/attribution/`.

### 1. PKI + OpenVPN server — `nodes/` + a new `controlplane/pki` step
- The control plane generates an **easy-rsa PKI** at provision: CA, server cert/key,
  a `tls-crypt` key. Per-agent client certs are issued on demand (below).
- Server materials (ca.crt, server.crt, server.key, tls-crypt key, dh/ecdh) are pushed
  to the **entry node** via SSM; a systemd unit runs `openvpn` as a server on UDP 1194
  (SG already open). Config: `topology subnet`, `server 10.8.0.0 255.255.255.0`,
  `cipher AES-256-GCM`, `auth SHA256`, `tls-crypt ta.key`, `tls-version-min 1.2`,
  `remote-cert-tls` (client side). It **pushes only the target/verifier route** through
  the tunnel (no full-gateway redirect), so only chain-bound traffic is tunneled.
- `ip_forward` is enabled (already in `entry_userdata.sh`).

### 2. Per-agent client-profile issuance — `controlplane/` (new endpoint)
- `POST /engagements/{id}/agents` → mints a new client cert/key for an agent and returns
  an **inline `.ovpn`** (remote = entry EIP:1194, inline `ca`/`cert`/`key`/`tls-crypt`,
  matching cipher/auth). Returns `{agent_id, ovpn}`.
- The plugin writes the returned `.ovpn` and runs `attrib up`. A swarm = many agents each
  calling this endpoint and bringing up their own tunnel.
- This endpoint is reachable only from the admin SG (control-plane host).

### 3. Entry → egress forwarding — `ssm_effector.py` rewrite + `nodes/entry_userdata.sh`
- The effector now receives the selected egress node's **private IP** (fixes the phase-1
  `getent hosts <instance-id>` gap). On a `rotating-eip` rotation it, via SSM on the entry
  node: installs a route for the target (the verifier / target net) via the egress private
  IP, and ensures `FORWARD`/conntrack accept for tunnel→egress. Idempotent (flush + re-add
  an `ATTRIB` chain/rule set that is actually referenced — fixing the phase-1 "nothing jumps
  to ATTRIB_FWD" gap).
- The egress node (already `MASQUERADE` in `egress_userdata.sh`) adds a `FORWARD` accept so
  forwarded tunnel traffic is SNATed out **its Elastic IP** → the visible egress.

### 4. Provider captures the egress private IP — `eip_provider.py`
- `RotatingEipProvider` captures `PrivateIpAddress` alongside the EIP for each node and
  includes it on the selected `EgressIdentity` (new field `node_private_ip`) so the effector
  and the identity record carry it. `EgressIdentity` gains `node_private_ip: str | None`.

### 5. Verifier public exposure — `terraform/network.tf`
- The verifier SG opens `:8080` to `0.0.0.0/0` (a harmless echo service), so egress traffic
  SNATed out the EIP reaches it over the public internet and the observed source is the real
  public EIP. (Documented as a lab-only exposure.)

### 6. Honest egress capture — `controlplane/` (new endpoint) + `plugin/`
- For `rotating-eip` the control plane records the EIP it chose directly (it is authoritative).
- `POST /engagements/{id}/observed {observed_ip}` lets a plugin (inside the tunnel, after it
  probes the verifier) report what the target actually saw; the control plane stores it and
  flags a **capture-guard discrepancy** if it differs from the effected EIP. This closes the
  phase-1 "partial-effect drift" gap and is the mechanism a future TOR phase uses to learn the
  (otherwise unknown) exit.

### 7. Plugin — `plugin/`
- `attrib up` fetches its `.ovpn` from `POST /engagements/{id}/agents` (or accepts a provided
  profile), brings up the tunnel, then can `attrib egress` (probe the verifier through the
  tunnel and `POST /observed`).

## Data flow (one agent)

1. `terraform apply` stands up the chain; the control plane boots, generates the PKI, and
   pushes server materials to the entry node (SSM).
2. `POST /engagements` starts an engagement; the orchestrator selects an initial EIP and, via
   the effector, routes the entry node's target traffic through that egress node.
3. An agent calls `POST /engagements/{id}/agents`, gets an inline `.ovpn`, and `attrib up`.
4. Agent traffic to the target → tunnel → entry → selected egress node → SNAT out its EIP →
   verifier observes that EIP.
5. On rotation the orchestrator picks a new EIP, re-points the entry route; the agent's tunnel
   stays up; the observed egress changes.
6. `attrib egress` probes the verifier through the tunnel and `POST /observed`; the control
   plane reconciles (capture guard).
7. A swarm repeats step 3 for each agent; all share the current egress.

## Error handling / failure modes

- **PKI push / OpenVPN server start fails:** surfaced via node health; the agents' tunnels
  simply won't come up. Provisioning is idempotent and re-runnable over SSM.
- **Rotation can't re-point the entry route (SSM failure):** existing **fail-safe** — retain
  the previous working egress, flag `degraded`; the agent keeps egressing via the prior EIP.
- **Capture-guard discrepancy** (observed ≠ effected EIP): recorded and flagged; does not drop
  the engagement.
- **Verifier unreachable from egress:** node health surfaces it; the smoke test fails loudly
  rather than reporting a false pass.

## Testing

- **Unit (pytest, no cloud):** `.ovpn` profile templating (inline fields, remote, cipher/auth);
  the `agents` and `observed` endpoints (FastAPI TestClient); `RotatingEipProvider` capturing
  `node_private_ip` (moto); the effector command shape (uses the egress **private IP**, installs
  a referenced forwarding rule). No real keys in tests — the profile test uses dummy inline PEM
  blobs.
- **Shell:** `shellcheck` on the updated node scripts.
- **Terraform:** `fmt -check` + `validate` (verifier SG change); no apply in CI.
- **End-to-end smoke (manual, real AWS, now functional):** `terraform apply`; an agent fetches a
  profile and `attrib up`; probe the verifier → observes EIP A == control-plane `egress/current`;
  `rotate` → observes EIP B (changed); a second agent connects and shares the current egress. The
  smoke script asserts each equality/change.

## Security notes

- Per-agent client certs; `tls-crypt` hides and authenticates the control channel (scan/DoS
  resistance). `AES-256-GCM` + `auth SHA256` + `tls-version-min 1.2` + `remote-cert-tls`.
- All private keys / the CA are generated at deploy and stored on the hosts / admin host only —
  **never committed**; `.gitignore` already excludes `*.pem`/`*.ovpn`, extended to the PKI dir.
- The profile-issuance and `observed` endpoints sit behind the admin SG. The verifier's public
  `:8080` is a deliberate lab exposure of an echo service that returns only the caller's own IP.
- TOR remains client-only when the follow-on adds it.

## Follow-on items (separate specs)

1. **TOR onion middle-hop** — each egress node runs a TOR onion service; the entry routes to the
   egress *through* TOR, realizing `agent → ec2 → tor → rotating egress → visible EIP` with the
   trail from the visible egress broken back to the entry/operator.
2. **Per-agent egress** — distinct egress identity per agent rather than a shared chain.
3. **Range telemetry stamping** — feed `egress/current` into `sentrystack-range`'s defender view.
4. **Cert revocation / CRL** for the VPN.
