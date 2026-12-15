# Managed Attribution Platform

A managed attribution cloud platform for an authorized red-team / wargaming lab.
An attacker agent connects through a packaged plugin over an encrypted OpenVPN
tunnel into a multi-layer chain whose egress origin rotates and anonymizes, so a
defender cannot win by IP-blocking and must detect behaviorally.

TOR is used strictly as a **client** routing our own traffic outbound. This project
does **not** operate TOR relays or exit nodes.

Design: `../../docs/specs/2026-12-14-managed-attribution-design.md`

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

### 3. Sync the application to the hosts

The node user-data does **not** install the control-plane or verifier Python app
or its dependencies. After `terraform apply`:

1. Sync the `attribution` package to the control-plane host, and `verifier/app.py`
   to the verifier host, over SSM.
2. `pip install` the package and its dependencies on each host.
3. Set the environment variables above and start the systemd services.

## Smoke test

```
CP=http://<control-plane-private-ip>:8000 VERIFIER=<verifier_url> make smoke
```

The verifier listens on `:8080` behind the INTERNAL security group only, so it is
not reachable from your workstation. Run `make smoke` **from the control-plane host**
(inside the VPC), or temporarily open `8080` to `admin_cidr`.

The script creates an engagement, checks that the control plane's reported egress
IP matches what the verifier observes (capture guard), rotates with
`strategy=tor-exit`, and checks that the origin changed.

## Deploy notes / caveats

- **Post-apply app install is manual.** See step 3 above. Nothing is installed by
  user-data for the control plane or verifier.
- **Set `ATTRIB_TOR_HOST_IP`.** Without it the TOR provider targets `tor.internal`,
  which will not resolve inside the VPC.
- **Verifier is internal-only.** Port `8080` is reachable only from inside the VPC,
  so run the smoke test from the control-plane host or temporarily widen access.
- **TOR is client-only.** No relay or exit is run. Traffic exits through public TOR
  exit nodes.
- **Cost:** instances are small and can be idle-stopped, so cost stays near zero
  when unused.
- **Tear down:** `terraform destroy` removes all chain resources, including the EIP pool.
