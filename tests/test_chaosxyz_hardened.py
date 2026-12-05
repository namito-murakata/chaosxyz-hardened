"""Tests for chaosXYZ Hardened package."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from chaosxyz import ChaosFrame
from chaosxyz_hardened import (
    derive_hardened,
    verify_hardened,
    derive_threshold,
    reconstruct_threshold,
    HardenedKey,
)
from chaosxyz_hardened.shamir import split, reconstruct


def test_derive_hardened_basic():
    frame = ChaosFrame.from_curve("secp256k1")
    key = derive_hardened(frame, key_length=32, char_set="full", layers=3)
    assert len(key.key) == 32
    assert len(key.salts) == 3
    assert key.layers == 3
    assert key.burned is False
    print("PASS: derive_hardened basic")


def test_verify_hardened():
    frame = ChaosFrame.from_curve("secp256k1")
    key = derive_hardened(frame, key_length=32, char_set="full", layers=3)
    assert verify_hardened(key, frame) is True
    print("PASS: verify_hardened")


def test_multi_layer_different_salts():
    frame = ChaosFrame.from_curve("secp256k1")
    key = derive_hardened(frame, key_length=32, layers=3)
    # Salts must be different
    assert key.salts[0] != key.salts[1]
    assert key.salts[1] != key.salts[2]
    print("PASS: multi-layer different salts")


def test_burn_salt():
    frame = ChaosFrame.from_curve("secp256k1")
    key = derive_hardened(frame, key_length=32, burn_salt=True)
    assert key.burned is True
    assert key.salts == []
    # Verify returns True (structural check)
    assert verify_hardened(key, frame) is True
    print("PASS: burn_salt (forward secrecy)")


def test_threshold_split_reconstruct():
    secret = b"hello world secret key"
    shares = split(secret, threshold=3, total=5)
    assert len(shares) == 5
    # Reconstruct with 3 shares
    recon = reconstruct(shares[:3], 3)
    assert recon == secret
    print("PASS: threshold split/reconstruct (3 of 5)")


def test_threshold_insufficient():
    secret = b"test secret"
    shares = split(secret, threshold=3, total=5)
    # 2 shares should not reconstruct correctly
    try:
        recon = reconstruct(shares[:2], 3)
        # If it doesn't raise, check it's wrong
        assert recon != secret
    except ValueError:
        pass  # Expected
    print("PASS: threshold insufficient shares")


def test_derive_threshold():
    frame = ChaosFrame.from_curve("secp256k1")
    shares = derive_threshold([frame], threshold=3, total=5, key_length=16)
    assert len(shares) == 5
    # Reconstruct
    recon = reconstruct_threshold(shares[:3], threshold=3, key_length=16)
    assert recon is not None
    assert len(recon) == 16
    print("PASS: derive_threshold")


def test_hardened_key_serialization():
    frame = ChaosFrame.from_curve("P-256")
    key = derive_hardened(frame, key_length=24, char_set="full", layers=2)
    d = key.to_dict()
    restored = HardenedKey.from_dict(d)
    assert restored.key == key.key
    assert restored.layers == key.layers
    assert restored.verify_digest == key.verify_digest
    print("PASS: serialization roundtrip")


def test_all_curves():
    from chaosxyz.curves import CURVES
    for curve_name in CURVES:
        frame = ChaosFrame.from_curve(curve_name)
        key = derive_hardened(frame, key_length=16, char_set="full")
        assert len(key.key) == 16
        assert verify_hardened(key, frame) is True
    print(f"PASS: all {len(CURVES)} curves hardened")


def test_char_sets():
    frame = ChaosFrame.from_curve("secp256k1")
    for cs in ["full", "alphanumeric", "hex", "base64"]:
        key = derive_hardened(frame, key_length=16, char_set=cs)
        assert len(key.key) == 16
        assert verify_hardened(key, frame) is True
    print("PASS: char sets hardened")


if __name__ == "__main__":
    test_derive_hardened_basic()
    test_verify_hardened()
    test_multi_layer_different_salts()
    test_burn_salt()
    test_threshold_split_reconstruct()
    test_threshold_insufficient()
    test_derive_threshold()
    test_hardened_key_serialization()
    test_all_curves()
    test_char_sets()
    print("\nAll hardened tests passed!")
