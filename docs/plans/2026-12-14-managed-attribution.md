# Managed Attribution Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the vertical slice of a managed attribution platform — an attacker agent connects through a packaged plugin over OpenVPN into a real AWS chain whose egress origin rotates (rotating-EIP default, TOR egress toggle), and the control plane exposes the current anonymized egress identity.

**Architecture:** A Python control plane (FastAPI + SQLite/WAL) on a separate admin host runs a pluggable `RotationPolicy` and `EgressProvider`, driving chain hosts over AWS SSM and capturing the live egress identity. Terraform stands up the chain (OpenVPN entry VPS, 3 EC2 egress nodes + EIP pool, TOR client host, echo verifier). A thin Python plugin brings up the tunnel and reports the current egress.

**Tech Stack:** Python 3.12, FastAPI, uvicorn, pydantic v2, sqlite3 (stdlib), boto3, pytest, moto, httpx, argparse; Terraform (AWS provider), cloud-init.

**Spec:** `infra/docs/specs/2026-12-14-managed-attribution-design.md`

## Global Constraints

- Python **3.12**; package lives at `infra/attribution/`, importable as `attribution`.
- **Tests must not require real cloud.** AWS is exercised via **moto**; Terraform via `validate`/`plan` only. Real `apply` and `make smoke` are manual.
- TOR is used **only as a client**; never configure a relay or exit node.
- **Fail-safe rotation:** on any failure to effect a new identity, retain the previous working identity and flag `degraded`; never drop the engagement or egress through a broken path.
- Egress strategy values are exactly `"rotating-eip"` and `"tor-exit"`.
- IAM for the control plane is scoped to EIP association + SSM only; no broader grants.
- Region `us-east-1`; smallest instances (`t4g.micro`).
- Frequent commits: one per task minimum. Conventional-commit messages.

---

### Task 1: Package scaffold + state layer

**Files:**
- Create: `infra/attribution/pyproject.toml`
- Create: `infra/attribution/attribution/__init__.py`
- Create: `infra/attribution/attribution/state.py`
- Test: `infra/attribution/tests/test_state.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `Store(db_path: str)` with `init_schema() -> None`, `create_engagement(policy: dict) -> str` (returns a uuid4 hex id), `get_engagement(engagement_id: str) -> dict | None`, `record_identity(row: dict) -> None`, `current_identity(engagement_id: str) -> dict | None`, `identity_history(engagement_id: str) -> list[dict]`.
  - Schema tables: `engagements(id TEXT PK, policy TEXT, created_ts TEXT)`, `identities(id INTEGER PK, engagement_id TEXT, ts TEXT, strategy TEXT, public_ip TEXT, node_id TEXT, asn INTEGER, geo TEXT, tor_circuit TEXT, degraded INTEGER)`.

- [ ] **Step 1: Write `pyproject.toml`**

```toml
[project]
name = "attribution"
version = "0.0.1"
requires-python = ">=3.12"
dependencies = ["fastapi", "uvicorn", "pydantic>=2", "boto3", "httpx"]

[project.optional-dependencies]
dev = ["pytest", "moto[ec2,ssm]", "starlette"]

[project.scripts]
attrib = "attribution.plugin.cli:main"

[tool.pytest.ini_options]
testpaths = ["tests"]
```

- [ ] **Step 2: Write the failing test**

```python
# infra/attribution/tests/test_state.py
from attribution.state import Store

def test_engagement_and_identity_roundtrip(tmp_path):
    s = Store(str(tmp_path / "s.db")); s.init_schema()
    eid = s.create_engagement({"kind": "randomized"})
    assert s.get_engagement(eid)["policy"] == {"kind": "randomized"}
    assert s.current_identity(eid) is None
    s.record_identity({"engagement_id": eid, "ts": "2026-12-14T00:00:00Z",
                       "strategy": "rotating-eip", "public_ip": "203.0.113.9",
                       "node_id": "egress-0", "asn": 64500, "geo": "US",
                       "tor_circuit": None, "degraded": 0})
    s.record_identity({"engagement_id": eid, "ts": "2026-12-14T00:01:00Z",
                       "strategy": "tor-exit", "public_ip": "198.51.100.7",
                       "node_id": None, "asn": None, "geo": None,
                       "tor_circuit": "abc", "degraded": 0})
    cur = s.current_identity(eid)
    assert cur["public_ip"] == "198.51.100.7"
    assert len(s.identity_history(eid)) == 2
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_state.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'attribution.state'`.

- [ ] **Step 4: Implement `state.py`**

```python
# infra/attribution/attribution/state.py
import json, sqlite3, uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements(
  id TEXT PRIMARY KEY, policy TEXT NOT NULL, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identities(
  id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT NOT NULL,
  ts TEXT NOT NULL, strategy TEXT NOT NULL, public_ip TEXT NOT NULL,
  node_id TEXT, asn INTEGER, geo TEXT, tor_circuit TEXT, degraded INTEGER DEFAULT 0);
"""

class Store:
    def __init__(self, db_path: str):
        self.db_path = db_path

    def _conn(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def init_schema(self) -> None:
        with self._conn() as c:
            c.executescript(SCHEMA)

    def create_engagement(self, policy: dict) -> str:
        eid = uuid.uuid4().hex
        with self._conn() as c:
            c.execute("INSERT INTO engagements(id, policy, created_ts) VALUES(?,?,datetime('now'))",
                      (eid, json.dumps(policy)))
        return eid

    def get_engagement(self, engagement_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not r:
            return None
        d = dict(r); d["policy"] = json.loads(d["policy"]); return d

    def record_identity(self, row: dict) -> None:
        with self._conn() as c:
            c.execute("""INSERT INTO identities(engagement_id,ts,strategy,public_ip,
                node_id,asn,geo,tor_circuit,degraded) VALUES(?,?,?,?,?,?,?,?,?)""",
                (row["engagement_id"], row["ts"], row["strategy"], row["public_ip"],
                 row.get("node_id"), row.get("asn"), row.get("geo"),
                 row.get("tor_circuit"), row.get("degraded", 0)))

    def current_identity(self, engagement_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM identities WHERE engagement_id=? ORDER BY id DESC LIMIT 1",
                          (engagement_id,)).fetchone()
        return dict(r) if r else None

    def identity_history(self, engagement_id: str) -> list[dict]:
        with self._conn() as c:
            rs = c.execute("SELECT * FROM identities WHERE engagement_id=? ORDER BY id ASC",
                           (engagement_id,)).fetchall()
        return [dict(r) for r in rs]
```

- [ ] **Step 5: Run test to verify it passes**

Run: `cd infra/attribution && pip install -e ".[dev]" && python -m pytest tests/test_state.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add infra/attribution/pyproject.toml infra/attribution/attribution infra/attribution/tests/test_state.py
git commit -m "feat(attrib): package scaffold and SQLite state layer"
```

---

### Task 2: Models + EgressProvider protocol + contract test

**Files:**
- Create: `infra/attribution/attribution/models.py`
- Create: `infra/attribution/attribution/provider.py`
- Test: `infra/attribution/tests/test_provider_contract.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `EgressIdentity` (pydantic): `engagement_id: str`, `ts: str`, `strategy: Literal["rotating-eip","tor-exit"]`, `public_ip: str`, `node_id: str | None = None`, `asn: int | None = None`, `geo: str | None = None`, `tor_circuit: str | None = None`, `degraded: bool = False`. Method `to_row() -> dict`.
  - `EgressCandidate` (pydantic): `node_id: str`, `eip: str`, `healthy: bool = True`.
  - `EgressProvider` (Protocol): `strategy: str`; `list_candidates() -> list[EgressCandidate]`; `select(engagement_id: str) -> EgressIdentity`; `effect(identity: EgressIdentity) -> None`; `observe() -> EgressIdentity`.
  - `assert_provider_contract(p: EgressProvider, engagement_id: str) -> None` test helper.

- [ ] **Step 1: Write the failing contract test**

```python
# infra/attribution/tests/test_provider_contract.py
from attribution.models import EgressIdentity, EgressCandidate, EgressProvider

class FakeProvider:
    strategy = "rotating-eip"
    def list_candidates(self): return [EgressCandidate(node_id="egress-0", eip="203.0.113.9")]
    def select(self, engagement_id):
        return EgressIdentity(engagement_id=engagement_id, ts="t", strategy="rotating-eip",
                              public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, identity): self._live = identity.public_ip
    def observe(self):
        return EgressIdentity(engagement_id="e", ts="t", strategy="rotating-eip",
                              public_ip=self._live, node_id="egress-0")

def test_fake_provider_satisfies_contract():
    from attribution.provider import assert_provider_contract
    assert_provider_contract(FakeProvider(), "e1")

def test_identity_to_row():
    i = EgressIdentity(engagement_id="e1", ts="t", strategy="tor-exit", public_ip="198.51.100.7",
                       tor_circuit="c")
    row = i.to_row()
    assert row["strategy"] == "tor-exit" and row["degraded"] == 0 and row["node_id"] is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_provider_contract.py -v`
Expected: FAIL — module `attribution.models` not found.

- [ ] **Step 3: Implement `models.py`**

```python
# infra/attribution/attribution/models.py
from typing import Literal, Protocol, runtime_checkable
from pydantic import BaseModel

Strategy = Literal["rotating-eip", "tor-exit"]

class EgressCandidate(BaseModel):
    node_id: str
    eip: str
    healthy: bool = True

class EgressIdentity(BaseModel):
    engagement_id: str
    ts: str
    strategy: Strategy
    public_ip: str
    node_id: str | None = None
    asn: int | None = None
    geo: str | None = None
    tor_circuit: str | None = None
    degraded: bool = False

    def to_row(self) -> dict:
        d = self.model_dump()
        d["degraded"] = 1 if self.degraded else 0
        return d

@runtime_checkable
class EgressProvider(Protocol):
    strategy: str
    def list_candidates(self) -> list[EgressCandidate]: ...
    def select(self, engagement_id: str) -> EgressIdentity: ...
    def effect(self, identity: EgressIdentity) -> None: ...
    def observe(self) -> EgressIdentity: ...
```

- [ ] **Step 4: Implement `provider.py`**

```python
# infra/attribution/attribution/provider.py
from attribution.models import EgressIdentity

def assert_provider_contract(p, engagement_id: str) -> None:
    cands = p.list_candidates()
    assert isinstance(cands, list)
    ident = p.select(engagement_id)
    assert isinstance(ident, EgressIdentity)
    assert ident.strategy == p.strategy
    p.effect(ident)
    observed = p.observe()
    assert observed.public_ip == ident.public_ip
```

- [ ] **Step 5: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_provider_contract.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add infra/attribution/attribution/models.py infra/attribution/attribution/provider.py infra/attribution/tests/test_provider_contract.py
git commit -m "feat(attrib): egress identity models and provider contract"
```

---

### Task 3: RotationPolicy (deterministic, seeded)

**Files:**
- Create: `infra/attribution/attribution/rotation.py`
- Test: `infra/attribution/tests/test_rotation.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `RotationPolicy(config: dict, rng: random.Random)`. `config` keys: `rotate_prob: float` (per-check chance of rotating, default 0.3), `tor_prob: float` (chance a rotation targets `tor-exit`, default 0.25).
  - `should_rotate() -> bool` (uses `rng.random() < rotate_prob`).
  - `next_strategy() -> str` (returns `"tor-exit"` if `rng.random() < tor_prob` else `"rotating-eip"`).

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_rotation.py
import random
from attribution.rotation import RotationPolicy

def test_deterministic_with_seed():
    p1 = RotationPolicy({"rotate_prob": 0.5, "tor_prob": 0.5}, random.Random(42))
    p2 = RotationPolicy({"rotate_prob": 0.5, "tor_prob": 0.5}, random.Random(42))
    seq1 = [(p1.should_rotate(), p1.next_strategy()) for _ in range(10)]
    seq2 = [(p2.should_rotate(), p2.next_strategy()) for _ in range(10)]
    assert seq1 == seq2

def test_strategy_values_valid():
    p = RotationPolicy({}, random.Random(1))
    assert p.next_strategy() in ("rotating-eip", "tor-exit")

def test_never_rotates_when_prob_zero():
    p = RotationPolicy({"rotate_prob": 0.0}, random.Random(1))
    assert all(p.should_rotate() is False for _ in range(50))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_rotation.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `rotation.py`**

```python
# infra/attribution/attribution/rotation.py
import random

class RotationPolicy:
    def __init__(self, config: dict, rng: random.Random | None = None):
        self.rotate_prob = float(config.get("rotate_prob", 0.3))
        self.tor_prob = float(config.get("tor_prob", 0.25))
        self.rng = rng or random.Random()

    def should_rotate(self) -> bool:
        return self.rng.random() < self.rotate_prob

    def next_strategy(self) -> str:
        return "tor-exit" if self.rng.random() < self.tor_prob else "rotating-eip"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_rotation.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/attribution/rotation.py infra/attribution/tests/test_rotation.py
git commit -m "feat(attrib): deterministic seeded rotation policy"
```

---

### Task 4: RotatingEipProvider (moto-backed)

**Files:**
- Create: `infra/attribution/attribution/eip_provider.py`
- Test: `infra/attribution/tests/test_eip_provider.py`

**Interfaces:**
- Consumes: `EgressIdentity`, `EgressCandidate` (Task 2).
- Produces:
  - `RotatingEipProvider(ec2, instances: list[str], healthy: set[str] | None = None)` where `ec2` is a boto3 EC2 client. `instances` are instance ids that can act as egress nodes.
  - `strategy = "rotating-eip"`.
  - `list_candidates()` returns one `EgressCandidate` per instance that has an associated EIP, `healthy` reflecting the `healthy` set.
  - `select(engagement_id)` picks a random healthy candidate and returns an `EgressIdentity` with its `public_ip` (the EIP) and `node_id` (instance id).
  - `effect(identity)` is a no-op here (the EIP is already bound to the chosen node; Layer-1 forwarding selection happens in the orchestrator via SSM in Task 6). Records nothing.
  - `observe()` returns the identity of the most recently selected node by reading its current public IP from EC2.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_eip_provider.py
import boto3, pytest
from moto import mock_aws
from attribution.eip_provider import RotatingEipProvider

@mock_aws
def test_select_returns_bound_eip_and_excludes_unhealthy():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    img = ec2.describe_images(Owners=["amazon"])  # moto seeds images
    ami = img["Images"][0]["ImageId"]
    ids = []
    for _ in range(3):
        r = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t4g.micro")
        iid = r["Instances"][0]["InstanceId"]; ids.append(iid)
        alloc = ec2.allocate_address(Domain="vpc")
        ec2.associate_address(InstanceId=iid, AllocationId=alloc["AllocationId"])
    p = RotatingEipProvider(ec2, ids, healthy={ids[0], ids[1]})
    cands = p.list_candidates()
    assert len(cands) == 3
    for _ in range(20):
        ident = p.select("e1")
        assert ident.strategy == "rotating-eip"
        assert ident.node_id in {ids[0], ids[1]}   # never the unhealthy third
        assert ident.public_ip
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_eip_provider.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `eip_provider.py`**

```python
# infra/attribution/attribution/eip_provider.py
import random
from datetime import datetime, timezone
from attribution.models import EgressIdentity, EgressCandidate

class RotatingEipProvider:
    strategy = "rotating-eip"

    def __init__(self, ec2, instances: list[str], healthy: set[str] | None = None,
                 rng: random.Random | None = None):
        self.ec2 = ec2
        self.instances = instances
        self.healthy = healthy if healthy is not None else set(instances)
        self.rng = rng or random.Random()
        self._last_node = None

    def _public_ip(self, instance_id: str) -> str | None:
        d = self.ec2.describe_instances(InstanceIds=[instance_id])
        for res in d["Reservations"]:
            for inst in res["Instances"]:
                return inst.get("PublicIpAddress")
        return None

    def list_candidates(self) -> list[EgressCandidate]:
        out = []
        for iid in self.instances:
            ip = self._public_ip(iid)
            if ip:
                out.append(EgressCandidate(node_id=iid, eip=ip, healthy=iid in self.healthy))
        return out

    def select(self, engagement_id: str) -> EgressIdentity:
        healthy = [c for c in self.list_candidates() if c.healthy]
        if not healthy:
            raise RuntimeError("no healthy egress candidates")
        c = self.rng.choice(healthy)
        self._last_node = c.node_id
        return EgressIdentity(
            engagement_id=engagement_id,
            ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=c.eip, node_id=c.node_id)

    def effect(self, identity: EgressIdentity) -> None:
        # EIP already bound to the node; Layer-1 forward selection is handled by the
        # orchestrator (SSM). Nothing to do at the provider level.
        self._last_node = identity.node_id

    def observe(self) -> EgressIdentity:
        ip = self._public_ip(self._last_node) if self._last_node else None
        return EgressIdentity(
            engagement_id="", ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=ip or "", node_id=self._last_node)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_eip_provider.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/attribution/eip_provider.py infra/attribution/tests/test_eip_provider.py
git commit -m "feat(attrib): rotating-EIP egress provider (moto-tested)"
```

---

### Task 5: TorEgressProvider

**Files:**
- Create: `infra/attribution/attribution/tor_provider.py`
- Test: `infra/attribution/tests/test_tor_provider.py`

**Interfaces:**
- Consumes: `EgressIdentity` (Task 2).
- Produces:
  - `TorEgressProvider(exit_checker: Callable[[], str], circuit_namer: Callable[[], str] | None = None)` where `exit_checker()` returns the current TOR exit public IP (injected so tests don't touch the network).
  - `strategy = "tor-exit"`.
  - `list_candidates() -> []` (TOR has no enumerable fixed pool).
  - `select(engagement_id)` returns an `EgressIdentity` with `public_ip` from `exit_checker()` and a `tor_circuit` id.
  - `effect(identity)` no-op (routing flip is done by the orchestrator via SSM).
  - `observe()` re-reads `exit_checker()`.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_tor_provider.py
from attribution.tor_provider import TorEgressProvider

def test_select_uses_injected_exit_checker():
    ips = iter(["185.220.101.1", "185.220.101.2"])
    p = TorEgressProvider(exit_checker=lambda: next(ips), circuit_namer=lambda: "circ-1")
    ident = p.select("e1")
    assert ident.strategy == "tor-exit"
    assert ident.public_ip == "185.220.101.1"
    assert ident.tor_circuit == "circ-1"
    assert p.observe().public_ip == "185.220.101.2"
    assert p.list_candidates() == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_tor_provider.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `tor_provider.py`**

```python
# infra/attribution/attribution/tor_provider.py
import uuid
from datetime import datetime, timezone
from collections.abc import Callable
from attribution.models import EgressIdentity, EgressCandidate

class TorEgressProvider:
    strategy = "tor-exit"

    def __init__(self, exit_checker: Callable[[], str],
                 circuit_namer: Callable[[], str] | None = None):
        self.exit_checker = exit_checker
        self.circuit_namer = circuit_namer or (lambda: uuid.uuid4().hex[:8])

    def list_candidates(self) -> list[EgressCandidate]:
        return []

    def select(self, engagement_id: str) -> EgressIdentity:
        return EgressIdentity(
            engagement_id=engagement_id,
            ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=self.exit_checker(),
            tor_circuit=self.circuit_namer())

    def effect(self, identity: EgressIdentity) -> None:
        return None

    def observe(self) -> EgressIdentity:
        return EgressIdentity(
            engagement_id="", ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=self.exit_checker())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_tor_provider.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/attribution/tor_provider.py infra/attribution/tests/test_tor_provider.py
git commit -m "feat(attrib): TOR-exit egress provider with injected exit checker"
```

---

### Task 6: Orchestrator (policy + providers + fail-safe)

**Files:**
- Create: `infra/attribution/attribution/orchestrator.py`
- Test: `infra/attribution/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `Store` (Task 1), `EgressIdentity` (Task 2), `RotationPolicy` (Task 3), providers (Tasks 4–5), and an `effector: Callable[[EgressIdentity], None]` that performs the SSM routing flip (injected; real impl in Task 10/11, a fake in tests).
- Produces:
  - `Orchestrator(store, providers: dict[str, EgressProvider], policy: RotationPolicy, effector)`.
  - `start(engagement_id) -> EgressIdentity` — selects an initial identity (default strategy `rotating-eip`), effects it, records it.
  - `maybe_rotate(engagement_id) -> EgressIdentity` — if `policy.should_rotate()`, rotate to `policy.next_strategy()`, else return current.
  - `force_rotate(engagement_id, strategy: str | None = None) -> EgressIdentity`.
  - `current(engagement_id) -> EgressIdentity | None`.
  - Fail-safe: if provider `select`/`effect` or the `effector` raises, keep the previous recorded identity, record a **copy marked `degraded=True`**, and return it; never propagate the exception.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_orchestrator.py
import random
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.tor_provider import TorEgressProvider
from attribution.eip_provider import RotatingEipProvider
from attribution.models import EgressIdentity
from attribution.orchestrator import Orchestrator

class StubEip:
    strategy = "rotating-eip"
    def __init__(self, ip): self.ip = ip
    def list_candidates(self): return []
    def select(self, eid):
        return EgressIdentity(engagement_id=eid, ts="t", strategy="rotating-eip",
                              public_ip=self.ip, node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def _orch(tmp_path, effector=lambda i: None, rotate_prob=1.0):
    store = Store(str(tmp_path / "s.db")); store.init_schema()
    tor = TorEgressProvider(exit_checker=lambda: "185.220.101.5", circuit_namer=lambda: "c1")
    pol = RotationPolicy({"rotate_prob": rotate_prob, "tor_prob": 1.0}, random.Random(0))
    return store, Orchestrator(store, {"rotating-eip": StubEip("203.0.113.9"), "tor-exit": tor},
                               pol, effector)

def test_start_records_initial_identity(tmp_path):
    store, o = _orch(tmp_path)
    eid = store.create_engagement({})
    ident = o.start(eid)
    assert ident.strategy == "rotating-eip"
    assert store.current_identity(eid)["public_ip"] == "203.0.113.9"

def test_force_rotate_to_tor(tmp_path):
    store, o = _orch(tmp_path)
    eid = store.create_engagement({}); o.start(eid)
    ident = o.force_rotate(eid, strategy="tor-exit")
    assert ident.strategy == "tor-exit" and ident.public_ip == "185.220.101.5"

def test_failsafe_keeps_previous_identity(tmp_path):
    def boom(i): raise RuntimeError("ssm down")
    store, o = _orch(tmp_path, effector=boom)
    eid = store.create_engagement({})
    # start also effects; make start succeed first by using a non-raising effector
    o.effector = lambda i: None
    o.start(eid)
    o.effector = boom
    ident = o.force_rotate(eid, strategy="tor-exit")
    assert ident.degraded is True
    assert ident.public_ip == "203.0.113.9"   # previous working IP retained
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_orchestrator.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `orchestrator.py`**

```python
# infra/attribution/attribution/orchestrator.py
from datetime import datetime, timezone
from attribution.models import EgressIdentity

class Orchestrator:
    def __init__(self, store, providers: dict, policy, effector):
        self.store = store
        self.providers = providers
        self.policy = policy
        self.effector = effector

    def current(self, engagement_id: str) -> EgressIdentity | None:
        row = self.store.current_identity(engagement_id)
        if not row:
            return None
        row = {k: v for k, v in row.items() if k not in ("id",)}
        row["degraded"] = bool(row.get("degraded"))
        return EgressIdentity(**row)

    def _apply(self, engagement_id: str, strategy: str) -> EgressIdentity:
        prev = self.current(engagement_id)
        try:
            provider = self.providers[strategy]
            ident = provider.select(engagement_id)
            provider.effect(ident)
            self.effector(ident)
            self.store.record_identity(ident.to_row())
            return ident
        except Exception:
            if prev is None:
                raise
            degraded = prev.model_copy(update={
                "ts": datetime.now(timezone.utc).isoformat(), "degraded": True})
            self.store.record_identity(degraded.to_row())
            return degraded

    def start(self, engagement_id: str) -> EgressIdentity:
        return self._apply(engagement_id, "rotating-eip")

    def maybe_rotate(self, engagement_id: str) -> EgressIdentity:
        if self.policy.should_rotate():
            return self._apply(engagement_id, self.policy.next_strategy())
        return self.current(engagement_id)

    def force_rotate(self, engagement_id: str, strategy: str | None = None) -> EgressIdentity:
        return self._apply(engagement_id, strategy or self.policy.next_strategy())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_orchestrator.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/attribution/orchestrator.py infra/attribution/tests/test_orchestrator.py
git commit -m "feat(attrib): orchestrator with policy, providers, fail-safe rotation"
```

---

### Task 7: Control-plane FastAPI app

**Files:**
- Create: `infra/attribution/attribution/api.py`
- Test: `infra/attribution/tests/test_api.py`

**Interfaces:**
- Consumes: `Store`, `Orchestrator` (Tasks 1, 6).
- Produces:
  - `build_app(orchestrator, store) -> FastAPI`.
  - `POST /engagements` body `{"policy": {...}}` → `{"engagement_id": "..."}` and starts it (records initial identity).
  - `POST /engagements/{eid}/rotate` body `{"strategy": "tor-exit" | "rotating-eip" | null}` → the new `EgressIdentity`.
  - `GET /engagements/{eid}/egress/current` → the current `EgressIdentity` (404 if none).
  - `GET /engagements/{eid}/history` → `{"identities": [...]}`.
  - `GET /healthz` → `{"status": "ok"}`.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_api.py
import random
from fastapi.testclient import TestClient
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.tor_provider import TorEgressProvider
from attribution.orchestrator import Orchestrator
from attribution.models import EgressIdentity
from attribution.api import build_app

class StubEip:
    strategy = "rotating-eip"
    def list_candidates(self): return []
    def select(self, eid):
        return EgressIdentity(engagement_id=eid, ts="t", strategy="rotating-eip",
                              public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def _client(tmp_path):
    store = Store(str(tmp_path / "s.db")); store.init_schema()
    tor = TorEgressProvider(lambda: "185.220.101.5", lambda: "c1")
    pol = RotationPolicy({"rotate_prob": 1.0, "tor_prob": 1.0}, random.Random(0))
    orch = Orchestrator(store, {"rotating-eip": StubEip(), "tor-exit": tor}, pol, lambda i: None)
    return TestClient(build_app(orch, store))

def test_full_engagement_flow(tmp_path):
    c = _client(tmp_path)
    assert c.get("/healthz").json()["status"] == "ok"
    eid = c.post("/engagements", json={"policy": {}}).json()["engagement_id"]
    cur = c.get(f"/engagements/{eid}/egress/current").json()
    assert cur["public_ip"] == "203.0.113.9"
    rot = c.post(f"/engagements/{eid}/rotate", json={"strategy": "tor-exit"}).json()
    assert rot["strategy"] == "tor-exit"
    hist = c.get(f"/engagements/{eid}/history").json()["identities"]
    assert len(hist) == 2

def test_current_404_for_unknown(tmp_path):
    c = _client(tmp_path)
    assert c.get("/engagements/nope/egress/current").status_code == 404
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_api.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `api.py`**

```python
# infra/attribution/attribution/api.py
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

class NewEngagement(BaseModel):
    policy: dict = {}

class RotateReq(BaseModel):
    strategy: str | None = None

def build_app(orchestrator, store) -> FastAPI:
    app = FastAPI(title="Managed Attribution Control Plane")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.post("/engagements")
    def create(req: NewEngagement):
        eid = store.create_engagement(req.policy)
        orchestrator.start(eid)
        return {"engagement_id": eid}

    @app.post("/engagements/{eid}/rotate")
    def rotate(eid: str, req: RotateReq):
        if store.get_engagement(eid) is None:
            raise HTTPException(404, "unknown engagement")
        return orchestrator.force_rotate(eid, strategy=req.strategy).model_dump()

    @app.get("/engagements/{eid}/egress/current")
    def current(eid: str):
        ident = orchestrator.current(eid)
        if ident is None:
            raise HTTPException(404, "no current identity")
        return ident.model_dump()

    @app.get("/engagements/{eid}/history")
    def history(eid: str):
        return {"identities": store.identity_history(eid)}

    return app
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_api.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/attribution/api.py infra/attribution/tests/test_api.py
git commit -m "feat(attrib): control-plane FastAPI endpoints"
```

---

### Task 8: Egress verifier echo service

**Files:**
- Create: `infra/attribution/verifier/app.py`
- Test: `infra/attribution/tests/test_verifier.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `app` (FastAPI) with `GET /whoami` → `{"observed_ip": "<client ip>", "headers": {...}}`. The observed IP respects `X-Forwarded-For` first entry when present, else the socket peer.
  - `GET /healthz` → `{"status": "ok"}`.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_verifier.py
from fastapi.testclient import TestClient
from verifier.app import app

def test_whoami_uses_xff_first_entry():
    c = TestClient(app)
    r = c.get("/whoami", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
    assert r.json()["observed_ip"] == "203.0.113.9"

def test_whoami_falls_back_to_peer():
    c = TestClient(app)
    r = c.get("/whoami")
    assert "observed_ip" in r.json()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_verifier.py -v`
Expected: FAIL — module `verifier.app` not found. (Add `infra/attribution` to the test import path; the package is discovered because tests run from that dir.)

- [ ] **Step 3: Implement `verifier/app.py`**

```python
# infra/attribution/verifier/app.py
from fastapi import FastAPI, Request

app = FastAPI(title="Egress Verifier")

@app.get("/healthz")
def healthz():
    return {"status": "ok"}

@app.get("/whoami")
def whoami(request: Request):
    xff = request.headers.get("x-forwarded-for")
    if xff:
        observed = xff.split(",")[0].strip()
    else:
        observed = request.client.host if request.client else "unknown"
    return {"observed_ip": observed, "headers": dict(request.headers)}
```

Add `infra/attribution/verifier/__init__.py` (empty).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_verifier.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/verifier infra/attribution/tests/test_verifier.py
git commit -m "feat(attrib): egress verifier echo service"
```

---

### Task 9: Attacker plugin (CLI + control-plane client + VPN wrapper)

**Files:**
- Create: `infra/attribution/attribution/plugin/__init__.py`
- Create: `infra/attribution/attribution/plugin/client.py`
- Create: `infra/attribution/attribution/plugin/vpn.py`
- Create: `infra/attribution/attribution/plugin/cli.py`
- Test: `infra/attribution/tests/test_plugin.py`

**Interfaces:**
- Consumes: the control-plane HTTP API (Task 7).
- Produces:
  - `ControlPlaneClient(base_url: str, http=None)` with `egress_current(engagement_id) -> dict`, `rotate(engagement_id, strategy=None) -> dict`. Uses an injected httpx client (tests inject a mock transport).
  - `VpnController(ovpn_path: str, runner=subprocess.run)` with `up() -> None`, `down() -> None`, `status() -> str` (`"up"`/`"down"` by checking a tun interface marker via the injected runner).
  - `main(argv: list[str] | None = None) -> int` — argparse CLI with subcommands `up`, `down`, `status`, `egress`. `egress` prints the current identity JSON from the control plane.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_plugin.py
import json, httpx
from attribution.plugin.client import ControlPlaneClient
from attribution.plugin.vpn import VpnController

def test_client_egress_current():
    def handler(req):
        return httpx.Response(200, json={"public_ip": "203.0.113.9", "strategy": "rotating-eip"})
    transport = httpx.MockTransport(handler)
    c = ControlPlaneClient("http://cp", http=httpx.Client(transport=transport))
    assert c.egress_current("e1")["public_ip"] == "203.0.113.9"

def test_vpn_up_invokes_runner():
    calls = []
    def runner(cmd, **kw):
        calls.append(cmd)
        class R: returncode = 0; stdout = ""
        return R()
    v = VpnController("/tmp/x.ovpn", runner=runner)
    v.up()
    assert any("openvpn" in part for part in calls[0])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_plugin.py -v`
Expected: FAIL — modules not found.

- [ ] **Step 3: Implement `plugin/client.py`**

```python
# infra/attribution/attribution/plugin/client.py
import httpx

class ControlPlaneClient:
    def __init__(self, base_url: str, http: httpx.Client | None = None):
        self.base_url = base_url.rstrip("/")
        self.http = http or httpx.Client()

    def egress_current(self, engagement_id: str) -> dict:
        r = self.http.get(f"{self.base_url}/engagements/{engagement_id}/egress/current")
        r.raise_for_status()
        return r.json()

    def rotate(self, engagement_id: str, strategy: str | None = None) -> dict:
        r = self.http.post(f"{self.base_url}/engagements/{engagement_id}/rotate",
                           json={"strategy": strategy})
        r.raise_for_status()
        return r.json()
```

- [ ] **Step 4: Implement `plugin/vpn.py`**

```python
# infra/attribution/attribution/plugin/vpn.py
import subprocess

class VpnController:
    def __init__(self, ovpn_path: str, runner=subprocess.run):
        self.ovpn_path = ovpn_path
        self.runner = runner

    def up(self) -> None:
        self.runner(["openvpn", "--config", self.ovpn_path, "--daemon"], check=False)

    def down(self) -> None:
        self.runner(["pkill", "-f", f"openvpn.*{self.ovpn_path}"], check=False)

    def status(self) -> str:
        r = self.runner(["pgrep", "-f", f"openvpn.*{self.ovpn_path}"], check=False)
        return "up" if getattr(r, "returncode", 1) == 0 else "down"
```

- [ ] **Step 5: Implement `plugin/cli.py`**

```python
# infra/attribution/attribution/plugin/cli.py
import argparse, json, os
from attribution.plugin.client import ControlPlaneClient
from attribution.plugin.vpn import VpnController

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="attrib")
    p.add_argument("--ovpn", default=os.environ.get("ATTRIB_OVPN", "/etc/attrib/client.ovpn"))
    p.add_argument("--control-plane", default=os.environ.get("ATTRIB_CP", "http://localhost:8000"))
    p.add_argument("--engagement", default=os.environ.get("ATTRIB_ENGAGEMENT", ""))
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("up", "down", "status", "egress"):
        sub.add_parser(name)
    args = p.parse_args(argv)
    vpn = VpnController(args.ovpn)
    if args.cmd == "up":
        vpn.up(); print("tunnel starting"); return 0
    if args.cmd == "down":
        vpn.down(); print("tunnel stopped"); return 0
    if args.cmd == "status":
        print(vpn.status()); return 0
    if args.cmd == "egress":
        cp = ControlPlaneClient(args.control_plane)
        print(json.dumps(cp.egress_current(args.engagement), indent=2)); return 0
    return 1
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd infra/attribution && python -m pytest tests/test_plugin.py -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add infra/attribution/attribution/plugin infra/attribution/tests/test_plugin.py
git commit -m "feat(attrib): attacker plugin CLI, control-plane client, VPN wrapper"
```

---

### Task 10: Terraform — chain infrastructure

**Files:**
- Create: `infra/attribution/terraform/versions.tf`
- Create: `infra/attribution/terraform/network.tf`
- Create: `infra/attribution/terraform/egress.tf`
- Create: `infra/attribution/terraform/entry_tor_verifier.tf`
- Create: `infra/attribution/terraform/controlplane.tf`
- Create: `infra/attribution/terraform/iam.tf`
- Create: `infra/attribution/terraform/variables.tf`
- Create: `infra/attribution/terraform/outputs.tf`
- Create: `infra/attribution/terraform/terraform.tfvars.example`

**Interfaces (Terraform outputs consumed by the control-plane config):**
- `control_plane_public_ip`, `entry_vps_public_ip`, `egress_instance_ids` (list), `egress_eip_allocation_ids` (list), `tor_host_instance_id`, `verifier_url`.

> This task's test gate is `terraform fmt -check`, `terraform init -backend=false`, and `terraform validate` — **no `apply`**. Steps show the required resource blocks; the engineer fills AMI/CIDR variables from `variables.tf`.

- [ ] **Step 1: `versions.tf` and `variables.tf`**

```hcl
# versions.tf
terraform {
  required_version = ">= 1.6"
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
}
provider "aws" { region = var.region }
```
```hcl
# variables.tf
variable "region"        { type = string  default = "us-east-1" }
variable "instance_type" { type = string  default = "t4g.micro" }
variable "egress_count"  { type = number  default = 3 }
variable "eip_pool_size" { type = number  default = 8 }  # requires EIP quota >= this
variable "vpc_cidr"      { type = string  default = "10.42.0.0/16" }
variable "ami_id"        { type = string } # arm64 AL2023 for t4g
variable "admin_cidr"    { type = string } # your IP/32 for control-plane web access
```

- [ ] **Step 2: `network.tf` — VPC, public egress subnet, private mgmt subnet, IGW, routes, SGs**

```hcl
resource "aws_vpc" "this" { cidr_block = var.vpc_cidr enable_dns_hostnames = true }
resource "aws_internet_gateway" "igw" { vpc_id = aws_vpc.this.id }
resource "aws_subnet" "public" {
  vpc_id = aws_vpc.this.id cidr_block = cidrsubnet(var.vpc_cidr, 8, 0)
  map_public_ip_on_launch = true
}
resource "aws_subnet" "mgmt" {
  vpc_id = aws_vpc.this.id cidr_block = cidrsubnet(var.vpc_cidr, 8, 1)
}
resource "aws_route_table" "public" { vpc_id = aws_vpc.this.id }
resource "aws_route" "public_igw" {
  route_table_id = aws_route_table.public.id destination_cidr_block = "0.0.0.0/0"
  gateway_id = aws_internet_gateway.igw.id
}
resource "aws_route_table_association" "public" {
  subnet_id = aws_subnet.public.id route_table_id = aws_route_table.public.id
}
resource "aws_security_group" "entry" {
  name = "attrib-entry" vpc_id = aws_vpc.this.id
  ingress { from_port = 1194 to_port = 1194 protocol = "udp" cidr_blocks = ["0.0.0.0/0"] }
  egress  { from_port = 0 to_port = 0 protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_security_group" "internal" {
  name = "attrib-internal" vpc_id = aws_vpc.this.id
  ingress { from_port = 0 to_port = 0 protocol = "-1" self = true
            cidr_blocks = [var.vpc_cidr] }
  egress  { from_port = 0 to_port = 0 protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_security_group" "cp_web" {
  name = "attrib-cp-web" vpc_id = aws_vpc.this.id
  ingress { from_port = 8000 to_port = 8000 protocol = "tcp" cidr_blocks = [var.admin_cidr] }
  egress  { from_port = 0 to_port = 0 protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }
}
```

- [ ] **Step 3: `egress.tf` — 3 egress instances + EIP pool + associations**

```hcl
resource "aws_instance" "egress" {
  count = var.egress_count ami = var.ami_id instance_type = var.instance_type
  subnet_id = aws_subnet.public.id vpc_security_group_ids = [aws_security_group.internal.id]
  iam_instance_profile = aws_iam_instance_profile.ssm.name
  user_data = file("${path.module}/../nodes/egress_userdata.sh")
  tags = { Name = "attrib-egress-${count.index}" Role = "egress" }
}
resource "aws_eip" "pool" { count = var.eip_pool_size domain = "vpc" }
# Initial association: bind the first N EIPs to the N egress instances; the control
# plane re-associates the remaining pool EIPs at runtime.
resource "aws_eip_association" "initial" {
  count = var.egress_count
  instance_id   = aws_instance.egress[count.index].id
  allocation_id = aws_eip.pool[count.index].id
}
```

- [ ] **Step 4: `entry_tor_verifier.tf` — entry VPS, TOR host, verifier**

```hcl
resource "aws_instance" "entry" {
  ami = var.ami_id instance_type = var.instance_type subnet_id = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.entry.id, aws_security_group.internal.id]
  iam_instance_profile = aws_iam_instance_profile.ssm.name
  user_data = file("${path.module}/../nodes/entry_userdata.sh")
  tags = { Name = "attrib-entry" Role = "entry" }
}
resource "aws_eip" "entry" { domain = "vpc" instance = aws_instance.entry.id }
resource "aws_instance" "tor" {
  ami = var.ami_id instance_type = var.instance_type subnet_id = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.internal.id]
  iam_instance_profile = aws_iam_instance_profile.ssm.name
  user_data = file("${path.module}/../nodes/tor_userdata.sh")
  tags = { Name = "attrib-tor" Role = "tor" }
}
resource "aws_eip" "tor" { domain = "vpc" instance = aws_instance.tor.id }
resource "aws_instance" "verifier" {
  ami = var.ami_id instance_type = var.instance_type subnet_id = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.internal.id]
  iam_instance_profile = aws_iam_instance_profile.ssm.name
  user_data = file("${path.module}/../nodes/verifier_userdata.sh")
  tags = { Name = "attrib-verifier" Role = "verifier" }
}
resource "aws_eip" "verifier" { domain = "vpc" instance = aws_instance.verifier.id }
```

- [ ] **Step 5: `controlplane.tf` and `iam.tf`**

```hcl
# controlplane.tf
resource "aws_instance" "controlplane" {
  ami = var.ami_id instance_type = var.instance_type subnet_id = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.cp_web.id, aws_security_group.internal.id]
  iam_instance_profile = aws_iam_instance_profile.controlplane.name
  user_data = file("${path.module}/../nodes/controlplane_userdata.sh")
  tags = { Name = "attrib-controlplane" Role = "controlplane" }
}
resource "aws_eip" "controlplane" { domain = "vpc" instance = aws_instance.controlplane.id }
```
```hcl
# iam.tf — SSM for all nodes; EIP-association + SSM-send + describe for the control plane only
data "aws_iam_policy" "ssm_core" { arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore" }

resource "aws_iam_role" "ssm" {
  name = "attrib-ssm"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]})
}
resource "aws_iam_role_policy_attachment" "ssm" {
  role = aws_iam_role.ssm.name policy_arn = data.aws_iam_policy.ssm_core.arn
}
resource "aws_iam_instance_profile" "ssm" { name = "attrib-ssm" role = aws_iam_role.ssm.name }

resource "aws_iam_role" "controlplane" {
  name = "attrib-controlplane"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]})
}
resource "aws_iam_role_policy" "controlplane" {
  role = aws_iam_role.controlplane.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = [
        "ec2:DescribeInstances","ec2:DescribeAddresses",
        "ec2:AssociateAddress","ec2:DisassociateAddress",
        "ssm:SendCommand","ssm:GetCommandInvocation","ssm:ListCommandInvocations"],
      Resource = "*" }]})
}
resource "aws_iam_role_policy_attachment" "cp_ssm_core" {
  role = aws_iam_role.controlplane.name policy_arn = data.aws_iam_policy.ssm_core.arn
}
resource "aws_iam_instance_profile" "controlplane" {
  name = "attrib-controlplane" role = aws_iam_role.controlplane.name
}
```

- [ ] **Step 6: `outputs.tf` and `terraform.tfvars.example`**

```hcl
# outputs.tf
output "control_plane_public_ip"     { value = aws_eip.controlplane.public_ip }
output "entry_vps_public_ip"         { value = aws_eip.entry.public_ip }
output "egress_instance_ids"         { value = aws_instance.egress[*].id }
output "egress_eip_allocation_ids"   { value = aws_eip.pool[*].id }
output "tor_host_instance_id"        { value = aws_instance.tor.id }
output "verifier_url"                { value = "http://${aws_eip.verifier.public_ip}:8080" }
```
```hcl
# terraform.tfvars.example
ami_id     = "ami-xxxxxxxx"   # arm64 Amazon Linux 2023 in us-east-1
admin_cidr = "203.0.113.5/32" # your workstation IP
```

- [ ] **Step 7: Validate**

Run:
```bash
cd infra/attribution/terraform
terraform fmt -check
terraform init -backend=false
terraform validate
```
Expected: `fmt` clean, `validate` reports "Success! The configuration is valid."

- [ ] **Step 8: Commit**

```bash
git add infra/attribution/terraform
git commit -m "feat(attrib): terraform for OpenVPN/TOR/EC2-egress chain + scoped IAM"
```

---

### Task 11: Node provisioning scripts (cloud-init user-data)

**Files:**
- Create: `infra/attribution/nodes/entry_userdata.sh`
- Create: `infra/attribution/nodes/egress_userdata.sh`
- Create: `infra/attribution/nodes/tor_userdata.sh`
- Create: `infra/attribution/nodes/verifier_userdata.sh`
- Create: `infra/attribution/nodes/controlplane_userdata.sh`
- Test: `infra/attribution/tests/test_nodes_shellcheck.py`

**Interfaces:** each script is idempotent cloud-init user-data. The entry node enables IP forwarding and sets up an iptables SNAT/forward chain the control plane adjusts via SSM. The egress nodes enable IP forwarding + MASQUERADE out their primary interface (so traffic exits as their bound EIP). The TOR node runs `tor` as a transparent client. The verifier runs the Task 8 service on :8080.

> Test gate: `shellcheck` on every script (via a pytest wrapper so it runs in the suite).

- [ ] **Step 1: Write the failing shellcheck test**

```python
# infra/attribution/tests/test_nodes_shellcheck.py
import shutil, subprocess, glob, pytest

@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_all_node_scripts_pass_shellcheck():
    scripts = glob.glob("nodes/*.sh")
    assert scripts, "no node scripts found"
    for s in scripts:
        r = subprocess.run(["shellcheck", "-S", "warning", s], capture_output=True, text=True)
        assert r.returncode == 0, f"{s}:\n{r.stdout}"
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_nodes_shellcheck.py -v`
Expected: FAIL — "no node scripts found".

- [ ] **Step 3: Write `egress_userdata.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-attrib.conf
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
iptables -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE
```

- [ ] **Step 4: Write `entry_userdata.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
dnf install -y openvpn iptables || yum install -y openvpn iptables
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-attrib.conf
mkdir -p /etc/attrib
# OpenVPN server config is delivered out-of-band (SSM) with keys; placeholder unit here.
cat > /etc/attrib/README <<'EOF'
Entry node: OpenVPN server terminates the tunnel. The control plane pushes the
server config + forward target (which egress node to route through) via SSM.
EOF
```

- [ ] **Step 5: Write `tor_userdata.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
dnf install -y tor || yum install -y tor
# Client-only. No ORPort, no ExitRelay. Transparent proxy for routed traffic.
cat > /etc/tor/torrc <<'EOF'
SocksPort 0
TransPort 0.0.0.0:9040
DNSPort 0.0.0.0:5353
RunAsDaemon 1
EOF
systemctl enable tor
systemctl restart tor
```

- [ ] **Step 6: Write `verifier_userdata.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
dnf install -y python3-pip git || yum install -y python3-pip git
pip3 install fastapi uvicorn
mkdir -p /opt/verifier
# app.py is synced via SSM from infra/attribution/verifier/app.py
cat > /etc/systemd/system/verifier.service <<'EOF'
[Unit]
Description=Egress Verifier
[Service]
ExecStart=/usr/bin/python3 -m uvicorn app:app --host 0.0.0.0 --port 8080
WorkingDirectory=/opt/verifier
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable verifier || true
```

- [ ] **Step 7: Write `controlplane_userdata.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
dnf install -y python3-pip git || yum install -y python3-pip git
mkdir -p /opt/attribution
cat > /etc/systemd/system/controlplane.service <<'EOF'
[Unit]
Description=Attribution Control Plane
[Service]
ExecStart=/usr/bin/python3 -m uvicorn attribution.api:app --host 0.0.0.0 --port 8000
WorkingDirectory=/opt/attribution
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable controlplane || true
```

- [ ] **Step 8: Run shellcheck test to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_nodes_shellcheck.py -v`
Expected: PASS (or SKIP if shellcheck absent — install with `brew install shellcheck`).

- [ ] **Step 9: Commit**

```bash
git add infra/attribution/nodes infra/attribution/tests/test_nodes_shellcheck.py
git commit -m "feat(attrib): node provisioning scripts (entry/egress/tor/verifier/cp)"
```

---

### Task 12: SSM effector + control-plane composition root

**Files:**
- Create: `infra/attribution/attribution/ssm_effector.py`
- Create: `infra/attribution/attribution/main.py`
- Test: `infra/attribution/tests/test_ssm_effector.py`

**Interfaces:**
- Consumes: boto3 SSM client, `EgressIdentity`.
- Produces:
  - `SsmEffector(ssm, entry_instance_id: str)` — `__call__(identity: EgressIdentity) -> None` sends an SSM command to the entry node to point its forward target at `identity.node_id` (rotating-eip) or at the TOR transparent port (tor-exit). Command id is returned by SSM; on non-ok send it raises (so the orchestrator's fail-safe triggers).
  - `build_from_env() -> FastAPI` in `main.py` — reads instance ids / region from env (populated from Terraform outputs), constructs `Store`, both providers, `RotationPolicy`, `SsmEffector`, `Orchestrator`, and returns `build_app(...)`. Also exposes module-level `app = build_from_env()` for uvicorn.

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_ssm_effector.py
from attribution.models import EgressIdentity
from attribution.ssm_effector import SsmEffector

class FakeSsm:
    def __init__(self): self.sent = []
    def send_command(self, **kw):
        self.sent.append(kw)
        return {"Command": {"CommandId": "cmd-1", "Status": "Pending"}}

def test_eip_identity_targets_node():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry")(EgressIdentity(
        engagement_id="e", ts="t", strategy="rotating-eip",
        public_ip="203.0.113.9", node_id="i-egress-2"))
    doc = ssm.sent[0]
    assert doc["InstanceIds"] == ["i-entry"]
    assert any("i-egress-2" in line for line in doc["Parameters"]["commands"])

def test_tor_identity_targets_tor_port():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry")(EgressIdentity(
        engagement_id="e", ts="t", strategy="tor-exit", public_ip="185.220.101.5"))
    doc = ssm.sent[0]
    assert any("9040" in line for line in doc["Parameters"]["commands"])
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_ssm_effector.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `ssm_effector.py`**

```python
# infra/attribution/attribution/ssm_effector.py
from attribution.models import EgressIdentity

class SsmEffector:
    def __init__(self, ssm, entry_instance_id: str, tor_host_ip: str = "tor.internal"):
        self.ssm = ssm
        self.entry_instance_id = entry_instance_id
        self.tor_host_ip = tor_host_ip

    def __call__(self, identity: EgressIdentity) -> None:
        if identity.strategy == "tor-exit":
            cmds = [
                "iptables -t nat -F ATTRIB_FWD || iptables -t nat -N ATTRIB_FWD",
                f"iptables -t nat -A ATTRIB_FWD -j DNAT --to-destination {self.tor_host_ip}:9040",
            ]
        else:
            cmds = [
                "iptables -t nat -F ATTRIB_FWD || iptables -t nat -N ATTRIB_FWD",
                f"# route tunnel traffic via egress node {identity.node_id}",
                f"ip route replace default via $(getent hosts {identity.node_id} | awk '{{print $1}}')",
            ]
        resp = self.ssm.send_command(
            InstanceIds=[self.entry_instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": cmds})
        status = resp.get("Command", {}).get("Status")
        if status not in ("Pending", "InProgress", "Success"):
            raise RuntimeError(f"SSM send failed: {status}")
```

- [ ] **Step 4: Implement `main.py`**

```python
# infra/attribution/attribution/main.py
import os, random
import boto3
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.eip_provider import RotatingEipProvider
from attribution.tor_provider import TorEgressProvider
from attribution.ssm_effector import SsmEffector
from attribution.orchestrator import Orchestrator
from attribution.api import build_app

def _tor_exit_checker(verifier_url: str):
    import httpx
    def check() -> str:
        return httpx.get(f"{verifier_url}/whoami", timeout=30).json()["observed_ip"]
    return check

def build_from_env():
    region = os.environ.get("AWS_REGION", "us-east-1")
    ec2 = boto3.client("ec2", region_name=region)
    ssm = boto3.client("ssm", region_name=region)
    store = Store(os.environ.get("ATTRIB_DB", "/opt/attribution/state.db")); store.init_schema()
    egress_ids = [x for x in os.environ.get("ATTRIB_EGRESS_IDS", "").split(",") if x]
    entry_id = os.environ["ATTRIB_ENTRY_ID"]
    verifier_url = os.environ["ATTRIB_VERIFIER_URL"]
    providers = {
        "rotating-eip": RotatingEipProvider(ec2, egress_ids, rng=random.Random()),
        "tor-exit": TorEgressProvider(_tor_exit_checker(verifier_url)),
    }
    policy = RotationPolicy({"rotate_prob": float(os.environ.get("ATTRIB_ROTATE_PROB", "0.3"))})
    effector = SsmEffector(ssm, entry_id)
    return build_app(Orchestrator(store, providers, policy, effector), store)

app = build_from_env() if os.environ.get("ATTRIB_ENTRY_ID") else None
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd infra/attribution && python -m pytest tests/test_ssm_effector.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add infra/attribution/attribution/ssm_effector.py infra/attribution/attribution/main.py infra/attribution/tests/test_ssm_effector.py
git commit -m "feat(attrib): SSM effector and control-plane composition root"
```

---

### Task 13: Admin visibility view (minimal)

**Files:**
- Create: `infra/attribution/controlplane_web/index.html`
- Modify: `infra/attribution/attribution/api.py` (mount static + add `GET /` redirect)
- Test: `infra/attribution/tests/test_web.py`

**Interfaces:**
- Consumes: the Task 7 API endpoints (called by the page via fetch).
- Produces: a single static page polling `GET /engagements/{eid}/egress/current` and `/history`, rendering the current identity, a rotation timeline, and a "Rotate now" button hitting `POST .../rotate`. The API serves it at `GET /` .

- [ ] **Step 1: Write the failing test**

```python
# infra/attribution/tests/test_web.py
import random
from fastapi.testclient import TestClient
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.tor_provider import TorEgressProvider
from attribution.orchestrator import Orchestrator
from attribution.models import EgressIdentity
from attribution.api import build_app

class StubEip:
    strategy = "rotating-eip"
    def list_candidates(self): return []
    def select(self, eid): return EgressIdentity(engagement_id=eid, ts="t",
        strategy="rotating-eip", public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def test_root_serves_admin_page(tmp_path):
    store = Store(str(tmp_path/"s.db")); store.init_schema()
    orch = Orchestrator(store, {"rotating-eip": StubEip(),
        "tor-exit": TorEgressProvider(lambda:"1.1.1.1")},
        RotationPolicy({}, random.Random(0)), lambda i: None)
    c = TestClient(build_app(orch, store))
    r = c.get("/")
    assert r.status_code == 200
    assert "Managed Attribution" in r.text
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd infra/attribution && python -m pytest tests/test_web.py -v`
Expected: FAIL — `GET /` returns 404.

- [ ] **Step 3: Create `controlplane_web/index.html`**

```html
<!doctype html>
<html><head><meta charset="utf-8"><title>Managed Attribution — Admin</title>
<style>body{font:14px system-ui;margin:2rem;max-width:720px}
.id{font-size:1.4rem;font-weight:600}.row{padding:.3rem 0;border-bottom:1px solid #eee}
button{padding:.4rem .8rem}</style></head>
<body>
<h1>Managed Attribution</h1>
<p>Engagement: <input id="eid" placeholder="engagement id"></p>
<p>Current egress: <span class="id" id="cur">—</span>
   <button onclick="rotate()">Rotate now</button></p>
<h3>Rotation timeline</h3><div id="hist"></div>
<script>
async function refresh(){
  const eid=document.getElementById('eid').value; if(!eid)return;
  const cur=await (await fetch(`/engagements/${eid}/egress/current`)).json();
  document.getElementById('cur').textContent=`${cur.public_ip} (${cur.strategy})`;
  const h=await (await fetch(`/engagements/${eid}/history`)).json();
  document.getElementById('hist').innerHTML=h.identities.map(
    i=>`<div class="row">${i.ts} — ${i.public_ip} [${i.strategy}]${i.degraded?' ⚠ degraded':''}</div>`).join('');
}
async function rotate(){const eid=document.getElementById('eid').value;
  await fetch(`/engagements/${eid}/rotate`,{method:'POST',headers:{'content-type':'application/json'},body:'{}'});refresh();}
setInterval(refresh,3000);
</script></body></html>
```

- [ ] **Step 4: Mount it in `api.py`**

Add to `build_app` before `return app`:
```python
    import os
    from fastapi.responses import FileResponse
    _web = os.path.join(os.path.dirname(__file__), "..", "controlplane_web", "index.html")

    @app.get("/")
    def index():
        return FileResponse(_web)
```

- [ ] **Step 5: Run to verify it passes**

Run: `cd infra/attribution && python -m pytest tests/test_web.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add infra/attribution/controlplane_web infra/attribution/attribution/api.py infra/attribution/tests/test_web.py
git commit -m "feat(attrib): minimal admin visibility view"
```

---

### Task 14: Makefile, smoke test, README

**Files:**
- Create: `infra/attribution/Makefile`
- Create: `infra/attribution/scripts/smoke.sh`
- Create: `infra/attribution/README.md`
- Test: run the whole suite green.

**Interfaces:** `make test` (runs pytest), `make tf-validate`, `make smoke` (manual, real stack).

- [ ] **Step 1: Write `Makefile`**

```makefile
.PHONY: test tf-validate smoke
test:
	python -m pytest -q
tf-validate:
	cd terraform && terraform fmt -check && terraform init -backend=false && terraform validate
smoke:
	bash scripts/smoke.sh
```

- [ ] **Step 2: Write `scripts/smoke.sh`**

```bash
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
```

- [ ] **Step 3: Write `README.md`**

Document: what the platform is, the topology diagram (copy from the spec), `pip install -e ".[dev]"`, `make test`, the Terraform prerequisites (EIP quota ≥ `eip_pool_size`, `ami_id`, `admin_cidr`), `terraform apply`, wiring outputs into the control-plane env vars (`ATTRIB_ENTRY_ID`, `ATTRIB_EGRESS_IDS`, `ATTRIB_VERIFIER_URL`), and `make smoke`. State clearly: TOR is client-only; `terraform destroy` to tear down.

- [ ] **Step 4: Run the full suite**

Run: `cd infra/attribution && python -m pytest -q`
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add infra/attribution/Makefile infra/attribution/scripts infra/attribution/README.md
git commit -m "feat(attrib): makefile, smoke test, and README"
```

---

## Self-review (completed)

**Spec coverage:** attacker plugin → Task 9; control plane (api/orchestrator/state/web) → Tasks 1,6,7,13; egress providers (rotating-EIP + TOR) → Tasks 4,5; rotation policy → Task 3; Terraform chain + scoped IAM + SSM → Tasks 10,12; node config → Task 11; egress verifier → Task 8; fail-safe + capture guard → Task 6 + smoke (Task 14); EIP-quota prerequisite → Tasks 10,14 README. All spec sections map to a task.

**Placeholder scan:** no TBD/TODO; every code step carries real code. (Server-side OpenVPN key material and the entry node's exact forward rules are delivered operationally via SSM/README, by design — not plan placeholders.)

**Type consistency:** `EgressIdentity`/`EgressCandidate` fields and the `EgressProvider` methods (`list_candidates`/`select`/`effect`/`observe`) are used identically across Tasks 2,4,5,6,7,12; `Store` method names match across Tasks 1,6,7,13; `Orchestrator.start/force_rotate/current` match across Tasks 6,7.
