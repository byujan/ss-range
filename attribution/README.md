# Managed Attribution Platform

A managed attribution cloud platform for an authorized red-team / wargaming lab.
An attacker agent connects through a packaged plugin over an encrypted OpenVPN
tunnel into a multi-layer chain whose egress origin rotates and anonymizes, so a
defender cannot win by IP-blocking and must detect behaviorally.

TOR is used strictly as a **client** routing our own traffic outbound. This project
does **not** operate TOR relays or exit nodes.

Design: `../docs/specs/2026-12-14-managed-attribution-design.md`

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

## Layout

- `attribution/` — Python package: control plane (`api`, `orchestrator`, `state`,
  `eip_provider`, `tor_provider`, `ssm_effector`), rotation policy, plugin CLI (`attrib`).
- `verifier/` — egress verifier (`/whoami` returns the observed source IP).
- `nodes/` — per-host user-data scripts (entry, egress, TOR, verifier, control plane).
- `terraform/` — VPC, security groups, EC2 chain, EIP pool, scoped IAM.
- `scripts/smoke.sh` — end-to-end capture-guard and rotation check.

## Development

```
pip install -e ".[dev]"
make test          # python -m pytest -q
make tf-validate   # terraform fmt -check, init -backend=false, validate
```

## Deploy

### Prerequisites

- AWS credentials for the target account with permission to create the VPC, EC2,
  EIP, IAM, and SSM resources.
- **Elastic IP quota:** request a service-quota increase so the Region allows at
  least `eip_pool_size` EIPs (default `8`; the AWS default is `5` per Region).
- In `terraform/terraform.tfvars` set:
  - `ami_id` — arm64 Amazon Linux 2023 in `us-east-1` (for `t4g` instances).
  - `admin_cidr` — your workstation IP as `/32`.

### 1. Apply Terraform

```
cd terraform
terraform init
terraform apply
```

Note the outputs: `control_plane_public_ip`, `entry_vps_public_ip`,
`egress_instance_ids`, `tor_host_instance_id`, `verifier_url`. The entry instance id
and the TOR host private IP are not outputs; get them with
`terraform state show aws_instance.entry` and `terraform state show aws_instance.tor`.

### 2. Configure the control plane

The control-plane service runs `attribution.main:app` and reads these environment
variables:

| Variable | Value |
|---|---|
| `ATTRIB_ENTRY_ID` | Layer 1 entry instance id (`aws_instance.entry`) |
| `ATTRIB_EGRESS_IDS` | comma-separated `egress_instance_ids` |
| `ATTRIB_VERIFIER_URL` | `verifier_url` output |
| `AWS_REGION` | e.g. `us-east-1` |
| `ATTRIB_TOR_HOST_IP` | private IP of the TOR host (`aws_instance.tor`). Required before TOR egress works; the default placeholder `tor.internal` does not resolve. |
| `ATTRIB_ENTRY_HOST` | public EIP of the entry node (`entry_vps_public_ip`). Written into every issued OpenVPN client profile as the `remote` host. Without it `POST /engagements/{id}/agents` returns 503. |
| `ATTRIB_TARGET_CIDR` | **Must be set to the verifier's `/32`** (for example `<verifier-public-ip>/32`). See the CRITICAL note below. `build_from_env()` hard-fails if this is unset. |
| `ATTRIB_PKI_DIR` | directory where the control plane generates and keeps its PKI (CA, server and client certs, `ta.key`). Default `/opt/attribution/pki`. Keep it mode `0700`, outside git. |

> **CRITICAL: set `ATTRIB_TARGET_CIDR` to the verifier's `/32`, not `0.0.0.0/0`.**
> The SSM effector runs `ip route replace <ATTRIB_TARGET_CIDR> via <egress-node>` on
> the entry node. With the default `0.0.0.0/0`, that replaces the entry node's
> **default route**, which can cut the entry node's own SSM/management connectivity
> and strand the chain. Set it to `<verifier-public-ip>/32` so only the verifier's traffic
> is steered through the egress node. `build_from_env()` now **hard-fails** if
> `ATTRIB_TARGET_CIDR` is unset or empty, so the control plane refuses to start
> rather than risk a default-route replace. (The `SsmEffector` class keeps its own
> `0.0.0.0/0` default for other callers and tests.)

### 3. Sync the application to the hosts

The node user-data does **not** install the control-plane or verifier Python app
or its dependencies. After `terraform apply`:

1. Sync the `attribution` package to the control-plane host, and `verifier/app.py`
   to the verifier host, over SSM.
2. `pip install` the package and its dependencies on each host. The control plane
   now depends on `cryptography` (already in `pyproject.toml`) for the PKI.
3. Set the environment variables above and start the systemd services.

#### PKI and the OpenVPN server (entry node)

- **The control plane generates the PKI on first boot** under `ATTRIB_PKI_DIR`
  (CA, server cert and key, client certs, `ta.key`). Nothing is generated by
  user-data. Keys stay on the control-plane host and out of git.
- **Sync the server materials to the entry node** over SSM. Copy `ca.crt`,
  `server.crt`, `server.key`, and `ta.key` from `ATTRIB_PKI_DIR` to the entry node's
  `/etc/attrib/`, then start the server:
  ```
  systemctl start attrib-openvpn
  ```
- **Caveat:** the `attrib-openvpn` unit (`nodes/entry_userdata.sh`) currently uses
  `Restart=always` with no `RestartSec` and no `ConditionPathExists`. If it is
  started before SSM delivers the keys, it will retry-spam the journal. Start it only
  after the four files are in `/etc/attrib/`. Hardening the unit with `RestartSec` and
  `ConditionPathExists` is a follow-up.
- **Agents fetch their profile from the control plane**: `POST /engagements/{id}/agents`
  returns `{agent_id, ovpn}`. The plugin does this on `attrib up --engagement <id>`.
  Each call issues a new client certificate, so each agent gets its own identity.
- **Swarm:** many agents can connect at once. Each one calls `/engagements/{id}/agents`
  for its own profile and the entry node accepts the duplicate CNs (`duplicate-cn`).
  All of them share the engagement's current egress identity.
- **Verifier is public on `:8080`.** The verifier is reachable from the internet on
  `:8080` so it can observe the egress EIP. Lock its security group down where
  possible.

## Smoke test

`make smoke` is manual and needs the real chain. It only proves anything when the
caller's traffic actually egresses through the chain, so run it as follows:

1. **Set the environment.** Only the control-plane URL and verifier URL are needed:
   ```
   export CP=http://localhost:8000          # control plane, run on the control-plane host
   export VERIFIER=<verifier_url>           # terraform output verifier_url
   ```
   `smoke.sh` creates the engagement (`EID`) itself. Do not run `attrib up` by hand
   beforehand: the script brings up and tears down its own agent tunnels. A
   pre-started tunnel would race it for the default route.
2. **Run the smoke test:**
   ```
   make smoke
   ```
   The verifier is public on `:8080`, but the capture guard holds only when each
   probe egresses through the tunnel. The script waits until the observed IP equals
   the control plane's egress before it asserts anything, and fails if the tunnel does
   not come up within about 90 seconds. Run it on the host that will carry the agent
   traffic.

The script:

- creates an engagement;
- starts agent A's tunnel with a profile from `/agents`, and sends every `whoami`
  probe through it;
- checks, in the rotating-EIP phase, that the control plane's reported egress IP
  equals the verifier-observed IP, and records the observation via `attrib report`;
- rotates with `strategy=rotating-eip`, repeats the check, and asserts the observed
  IP changed;
- brings agent A down and brings agent B up with its own profile, then asserts B
  shares the current egress.

TOR egress is out of scope for this script (EIP phase only).

The capture guard only holds because the `whoami` request egresses via the chain.
A probe sent from an untunneled shell would see the caller's own IP and fail.

## Deploy notes / caveats

- **Post-apply app install is manual.** See step 3 above. Nothing is installed by
  user-data for the control plane or verifier.
- **Set `ATTRIB_TOR_HOST_IP`.** Without it the TOR provider targets `tor.internal`,
  which will not resolve inside the VPC.
- **Verifier is public on `:8080`.** The `verifier_public` security group allows
  `0.0.0.0/0` on `8080` so the verifier can observe the egress EIP. This is a
  deliberate exposure for the lab; tear it down when the engagement ends.
- **Keep `ATTRIB_TARGET_CIDR` at the verifier `/32`.** See the CRITICAL note in the
  configuration table. A `0.0.0.0/0` route replace can cut the entry node's SSM access.
- **Swarm:** each agent calls `POST /engagements/{id}/agents` for its own profile.
  The server accepts duplicate CNs, so many agents can share one engagement.
- **TOR is client-only.** No relay or exit is run. Traffic exits through public TOR
  exit nodes.
- **TOR middle-hop is a follow-on.** This phase deploys the rotating-EIP path only.
  The TOR middle hop and per-agent egress are not part of this deploy.
- **Cost:** instances are small, but nothing in this repo stops them when idle. Cost
  stays low only if you run `terraform destroy` after use or add your own stop
  schedule (not included).
- **Tear down:** `terraform destroy` removes all chain resources, including the EIP pool.

## Known limitations

Before a real `terraform apply` / `make smoke`:

- **End-to-end forwarding has not yet had a live run.** The SSM effector now enables
  `FORWARD` on the entry node, SNATs forwarded tunnel traffic (source `10.8.0.0/24`)
  to the entry's VPC IP, and routes `ATTRIB_TARGET_CIDR` via the selected egress node's
  private IP; the verifier route is pushed into the issued client profile; and
  `source_dest_check` is disabled on the entry and egress instances so they can forward.
  The remaining validation is a live end-to-end `make smoke` run through the real chain.
- **tor-exit `public_ip` is observed from the control-plane host**, not through the
  chain, so it reflects the control plane's egress until observation is moved onto
  the chain. The smoke test probes the real exit through the tunnel.
- **Env vars from Terraform outputs:** use `entry_instance_id` for `ATTRIB_ENTRY_ID`
  and `tor_host_private_ip` for `ATTRIB_TOR_HOST_IP`.
