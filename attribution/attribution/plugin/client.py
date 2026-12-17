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

    def issue_agent(self, engagement_id: str, agent_id: str | None = None) -> dict:
        r = self.http.post(f"{self.base_url}/engagements/{engagement_id}/agents",
                           json={"agent_id": agent_id})
        r.raise_for_status()
        return r.json()

    def post_observed(self, engagement_id: str, observed_ip: str) -> dict:
        r = self.http.post(f"{self.base_url}/engagements/{engagement_id}/observed",
                           json={"observed_ip": observed_ip})
        r.raise_for_status()
        return r.json()

    def whoami(self, verifier_url: str) -> str:
        r = self.http.get(f"{verifier_url.rstrip('/')}/whoami")
        r.raise_for_status()
        return r.json()["observed_ip"]
