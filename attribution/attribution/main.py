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
    effector = SsmEffector(ssm, entry_id, tor_host_ip=os.environ.get("ATTRIB_TOR_HOST_IP", "tor.internal"))
    return build_app(Orchestrator(store, providers, policy, effector), store)

app = build_from_env() if os.environ.get("ATTRIB_ENTRY_ID") else None
