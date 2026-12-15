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
