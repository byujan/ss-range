# infra/attribution/attribution/main.py
import os, random
import boto3
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.eip_provider import RotatingEipProvider
from attribution.tor_provider import TorEgressProvider
from attribution.ssm_effector import SsmEffector
from attribution.pki import Pki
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
    pki = Pki(os.environ.get("ATTRIB_PKI_DIR", "/opt/attribution/pki"))
    entry_host = os.environ.get("ATTRIB_ENTRY_HOST", "")
    # Verifier /32, NOT 0.0.0.0/0: the effector runs `ip route replace <cidr> via <egress>`
    # on the entry node, and a default-route replace can cut its own SSM connectivity.
    target_cidr = os.environ.get("ATTRIB_TARGET_CIDR")
    if not target_cidr:
        raise RuntimeError("ATTRIB_TARGET_CIDR must be set to the verifier /32 (e.g. 203.0.113.5/32); refusing to start because the SsmEffector would otherwise replace the entry node's default route")
    effector = SsmEffector(ssm, entry_id, target_cidr=target_cidr,
                           tor_host_ip=os.environ.get("ATTRIB_TOR_HOST_IP", "tor.internal"))
    return build_app(Orchestrator(store, providers, policy, effector), store,
                     pki=pki, entry_host=entry_host, target_cidr=target_cidr)

app = build_from_env() if os.environ.get("ATTRIB_ENTRY_ID") else None
