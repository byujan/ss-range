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

### 3. Sync the application to the hosts

The node user-data does **not** install the control-plane or verifier Python app
or its dependencies. After `terraform apply`:

1. Sync the `attribution` package to the control-plane host, and `verifier/app.py`
   to the verifier host, over SSM.
2. `pip install` the package and its dependencies on each host.
3. Set the environment variables above and start the systemd services.

## Smoke test

`make smoke` is manual and needs the real chain. It only proves anything when the
caller's traffic actually egresses through the chain, so run it in this order:

1. **Connect the plugin.** Start the tunnel with the issued profile:
   ```
   OVPN=/path/to/client.ovpn attrib --ovpn /path/to/client.ovpn --control-plane "$CP" up
   ```
   The smoke script also runs `up` itself, using `OVPN`.
2. **Run the smoke test** from the control-plane host (inside the VPC):
   ```
   CP=http://localhost:8000 VERIFIER=<verifier_url> OVPN=/path/to/client.ovpn make smoke
   ```
   The verifier listens on `:8080` behind the INTERNAL security group only, so it is
   not reachable from your workstation. Running from the control-plane host or
   temporarily opening `8080` to `admin_cidr` are the two options.

The script:

- creates an engagement and starts the tunnel;
- sends every `whoami` probe through the tunnel;
- checks, in the rotating-EIP phase, that the control plane's reported egress IP
  equals the verifier-observed IP;
- rotates with `strategy=tor-exit`, repeats the check, and asserts the observed IP
  changed from the EIP phase.

The capture guard only holds because the `whoami` request egresses via the chain.
A probe sent from an untunneled shell would see the caller's own IP and fail.

## Deploy notes / caveats

- **Post-apply app install is manual.** See step 3 above. Nothing is installed by
  user-data for the control plane or verifier.
- **Set `ATTRIB_TOR_HOST_IP`.** Without it the TOR provider targets `tor.internal`,
  which will not resolve inside the VPC.
- **Verifier is internal-only.** Port `8080` is reachable only from inside the VPC,
  so run the smoke test from the control-plane host or temporarily widen access.
- **TOR is client-only.** No relay or exit is run. Traffic exits through public TOR
  exit nodes.
- **Cost:** instances are small, but nothing in this repo stops them when idle. Cost
  stays low only if you run `terraform destroy` after use or add your own stop
  schedule (not included).
- **Tear down:** `terraform destroy` removes all chain resources, including the EIP pool.

## Known limitations

Before a real `terraform apply` / `make smoke`:

- **Entry-node forwarding is not functional from `terraform apply` alone.** The SSM
  effector creates an `ATTRIB_FWD` nat chain, but nothing jumps to it yet, and the
  rotating-eip next hop is resolved via `getent hosts <instance-id>`, which will not
  resolve. Wire the entry-node PREROUTING/OUTPUT jump and next-hop resolution at
  first smoke.
- **tor-exit `public_ip` is observed from the control-plane host**, not through the
  chain, so it reflects the control plane's egress until observation is moved onto
  the chain. The smoke test probes the real exit through the tunnel.
- **Env vars from Terraform outputs:** use `entry_instance_id` for `ATTRIB_ENTRY_ID`
  and `tor_host_private_ip` for `ATTRIB_TOR_HOST_IP`.
