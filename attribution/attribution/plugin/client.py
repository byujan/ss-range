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
