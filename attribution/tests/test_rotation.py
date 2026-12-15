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
