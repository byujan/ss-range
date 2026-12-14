# Managed Attribution Platform — design

Status: **approved design, not yet implemented.** Written 2026-12-14.

First deliverable in the `infra/` MVP demo area. Builds a managed attribution
cloud platform: an attacker agent connects through a packaged plugin over an
encrypted OpenVPN tunnel into a multi-layer chain whose egress origin rotates and
anonymizes, so that a defender cannot win by IP-blocking and must learn to track a
moving adversary.

This document is the design. The implementation plan is a separate artifact
(produced next via the writing-plans skill).

## Purpose

The platform exists to deliver **defender realism**: attacker traffic must arrive
at the target from ever-changing, anonymized origins. The defender therefore
cannot rely on IP reputation or a static blocklist and must detect behaviorally.

This is a red-team lab / wargaming capability for an authorized, self-contained
research environment. TOR is used strictly as a **client** routing our own traffic
outbound; we do **not** operate a TOR relay or exit node.

## Decisions taken

| Question | Decision |
|---|---|
| Primary goal | **Defender realism** — rotating, anonymized, un-blocklistable origins. |
| How the defender observes the origin | **Stamp into telemetry.** The attacker keeps using the range's typed actions via the signed MCP broker; the chain's current *real* egress IP is captured and (in a later item) stamped into the defender-visible telemetry. The range's "no published ports / internal-only" model is preserved. |
| Infra realism | **Real cloud now.** Real OpenVPN VPS + TOR client hop + EC2 egress pool, provisioned with Terraform on AWS. |
| Egress diversity | **Rotating EIP pool (default) + TOR egress (toggle).** EIP pool is larger than the instance count so the observable source set exceeds 3. TOR egress gives a genuinely un-blocklistable rotating exit set. |
| Rotation model | **Pluggable `RotationPolicy`.** The origin can shift at multiple points and mid-engagement, unpredictably, so a stable-IP assumption never holds. MVP default = randomized mid-engagement rotation; on-demand API for driving demos. |
| Control plane placement | **Separate admin host.** Single pane of glass over the whole chain for the customer/administrator; reaches the chain hosts over a private management path. |
| Management path | **AWS SSM** (no inbound SSH, no bastion). |
| Egress mechanism | Layer 1 forwards the tunnel through the selected egress node, which **SNATs out its bound EIP**. The orchestrator controls which node and which EIP. |
| MVP scope | **Vertical slice.** Stand up the chain, a minimal control plane that selects/rotates and exposes the egress identity, and a thin plugin. Stamping into `sentrystack-range` is the next item. |
| Stand-in target for the slice | A **self-hosted egress verifier/echo** service (later swapped for the IT clone environment). |
| Language / stack | Python + FastAPI + SQLite/WAL, matching `sentrystack-range` conventions. |

## Non-goals (this item)

- Integrating with `sentrystack-range` telemetry (next item; the `GET /egress/current`
  record is the seam).
- Operator-isolation hardening as a primary objective (the chain provides some, but
  realism is the goal here).
- Running TOR relays/exits.
- Multi-tenant / multi-org control plane (single environment for the MVP).
- A polished customer UI (a minimal admin visibility view only).

## Topology

```
attacker agent
   │  loads the packaged plugin
   ▼
[ plugin ]  ── OpenVPN (encrypted) ──▶  LAYER 1: entry VPS (EC2)
                                          · OpenVPN server (tunnel terminates here)
                                          · forwards the tunnel through the
                                            egress node the control plane selects
                                          │
                 ┌────────────────────────┴───────────────────────┐
                 ▼                                                  ▼
   LAYER 3 (default): EC2 egress pool                 LAYER 2 (toggle): TOR egress
   · 3 instances; each SNATs its bound EIP            · TOR client (not a relay/exit)
   · EIP pool larger than 3; orchestrator            · traffic exits via ever-changing
     picks the active node + the EIP on it             TOR exit nodes (un-blocklistable)
                 └────────────────────────┬───────────────────────┘
                                          ▼
                              egress verifier (echo service)
                              (slice stand-in; later → the IT clone environment)

        CONTROL PLANE (separate admin host)  ──SSM──▶  all chain hosts
          · orchestrator API + state + admin visibility
          · issues OpenVPN client profiles
          · drives routing/egress selection, captures the current identity
```

## Components

Each unit has one purpose and a defined interface. Proposed layout under
`infra/attribution/`.

### 1. Attacker plugin — `plugin/`
The packaged component the attacker agent loads. Brings up the OpenVPN tunnel to
Layer 1, routes the agent's outbound traffic through it, and answers "what is my
current egress?"

- **Interface:** Python package + CLI — `attrib up | down | status | egress`.
- **Inputs:** an issued `.ovpn` client profile, the control-plane base URL, a client
  credential.
- **Knows nothing about** AWS or how egress is chosen. It is a transport + status client.

### 2. Control plane — `controlplane/` (runs on the separate admin host)
Orchestrator plus admin visibility surface. Sub-units:

- `api` (FastAPI): `POST /engagements`, `POST /engagements/{id}/rotate`,
  `GET /engagements/{id}/egress/current`, `GET /nodes` (health),
  `GET /engagements/{id}/history`.
- `orchestrator`: runs the `RotationPolicy`; decides *strategy + egress node + EIP*,
  or *TOR*, and *when*; effects the decision over SSM; records the identity.
- `egress_provider` (pluggable seam):
  - `RotatingEipProvider` — selects the active egress node and the EIP bound to it
    from a pool larger than the instance count; excludes unhealthy nodes.
  - `TorEgressProvider` — flips egress onto the TOR client path; reads the current exit.
- `state`: SQLite/WAL. Tables: `engagements`, `identities` (the rotation log),
  `nodes`, `eips`.
- `web`: minimal admin view — live topology, current identity, rotation timeline,
  node health.
- **Depends on:** AWS API (EIP association), SSM to the chain hosts, the egress verifier.

### 3. Egress provider interface — the pluggable seam
```
class EgressProvider(Protocol):
    def list_candidates(self) -> list[EgressCandidate]: ...
    def select(self, policy_ctx) -> EgressIdentity: ...   # pick the next identity
    def effect(self, identity: EgressIdentity) -> None: ... # make it the live egress
    def observe(self) -> EgressIdentity: ...              # read the actual current egress
```
Both providers satisfy a single contract test. Future providers (other clouds,
residential proxy pools) drop in here.

### 4. Chain node config — `nodes/` (cloud-init / lightweight config)
Per-host setup driven from Terraform user-data: OpenVPN server (Layer 1); the 3
egress forwarders (SNAT their bound EIP); the TOR client host/config; the egress
verifier. "Orchestrator randomizes which instance it egresses from" is realized by
Layer 1 forwarding the tunnel through the selected egress node.

### 5. Terraform — `terraform/`
VPC with a public egress subnet + a private management subnet; security groups; the
control-plane host; Layer-1 VPS; 3 egress instances + an EIP pool; a TOR host; the
egress verifier; IAM scoped so the control plane may associate EIPs and use SSM, and
nothing broader. Outputs feed the control-plane config.

### 6. Egress verifier — `verifier/`
A tiny echo service returning the observed source IP + request headers. The slice's
proof-of-life and the identity-capture target; later swapped for the IT clone.

## Data flow (engagement lifecycle)

1. **Provision (one-time):** `terraform apply` → the chain comes up; the control plane
   boots with the node registry, scoped IAM, and the EIP pool.
2. **Engagement start:** `POST /engagements` with a rotation policy → the control plane
   issues an OpenVPN client profile and returns connection info to the plugin.
3. **Connect:** `attrib up` → tunnel to Layer 1. The orchestrator selects the initial
   identity, effects it over SSM, records it (timestamped).
4. **Traffic:** agent out → tunnel → Layer 1 → selected egress node SNAT (its EIP) *or*
   TOR → egress verifier. The verifier observes a source IP equal to the current identity.
5. **Rotation:** per policy (randomized interval / probabilistic / on-demand `rotate`),
   the orchestrator picks a new identity, effects it, records it. The agent's experience
   is seamless; the observed origin changes.
6. **Visibility:** the admin web shows the current identity, rotation timeline, node
   health. `GET /egress/current` returns the canonical identity record.
7. **Teardown:** `attrib down`; `terraform destroy` for full teardown.

### The identity record (the stamping seam)
```
EgressIdentity = {
  engagement_id: str,
  ts: iso8601,
  strategy: "rotating-eip" | "tor-exit",
  public_ip: str,
  node_id: str | null,       # which egress instance (rotating-eip)
  asn: int | null,
  geo: str | null,
  tor_circuit: str | null,
}
```
`GET /engagements/{id}/egress/current` returns the latest record. This is exactly
what the next item stamps into `sentrystack-range` telemetry.

## Error handling / failure modes

- **Tunnel down / node unhealthy:** surfaced in `status` + node health; unhealthy egress
  nodes are excluded from selection; the orchestrator picks another.
- **Rotation cannot be effected** (SSM failure, EIP association race, TOR circuit fail):
  **fail-safe, not fail-open** — retain the previous *working* identity and flag "rotation
  degraded"; never drop the engagement or egress through a broken path.
- **Capture guard:** if the effected IP ≠ the verifier-observed IP, record the discrepancy
  and flag it — this protects the correctness of the stamping seam.
- **AWS throttling / EIP quota:** exponential backoff; the orchestrator never rotates
  faster than the chain can apply a change.

## Testing

- **Unit:** `RotationPolicy` with a seeded RNG (deterministic); `egress_provider` against
  **mocked AWS (moto)** — node selection, EIP association, unhealthy-node exclusion. No
  real cloud required, matching the repo's "tests don't need infra" ethos.
- **Contract:** one conformance suite both providers satisfy.
- **API:** FastAPI `TestClient` over the endpoints.
- **Terraform:** `fmt -check` + `validate` + `plan` in CI; **no apply in CI**.
- **Smoke (manual, real stack, `make smoke`):** `attrib up` → hit the verifier → assert the
  observed IP == `egress/current`; force-rotate → assert it changed; toggle TOR → assert the
  exit differs and resolves to a known TOR exit.

## Logistics, cost, and prerequisites

- **Region:** us-east-1. **Instances:** smallest viable (t4g.micro). `terraform destroy`
  plus an idle auto-stop keep cost near zero when not demoing.
- **Prerequisite — Elastic IP quota:** AWS defaults to **5 EIPs per region**. An EIP pool
  larger than 5 requires a service-quota increase request; this is a gating step before a
  pool of (say) 8–12.
- **AWS account:** ready, with credentials available; Terraform is the IaC tool.
- **Repo:** `infra/` is its own fresh git repo (initialized for this work), sitting above
  `sentrystack-range`.

## Follow-on items (separate specs)

1. **Range integration / telemetry stamping** — consume `GET /egress/current` and stamp the
   rotating origin into `sentrystack-range`'s defender-visible telemetry during a live episode.
2. **Richer rotation policies** — learnable/curriculum policies tied to episode difficulty.
3. **Operator-isolation hardening** — if/when separation becomes a first-class goal.
4. **Admin UI** — beyond the minimal visibility view.
