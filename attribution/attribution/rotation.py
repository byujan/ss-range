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
