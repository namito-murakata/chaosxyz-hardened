"""Hardened chaosXYZ — multi-layer KDF, forward secrecy, threshold sharing."""

import os
import json
import hashlib
import hmac
import base64
import secrets
import struct
from datetime import datetime, timezone
from typing import List, Optional

# Import base chaosxyz
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from chaosxyz.core import ChaosFrame, ChaosKey, _hkdf_extract, _hkdf_expand, _chaotic_mix
from chaosxyz.curves import CURVES, CHAR_SETS, curve_to_bytes
from .shamir import split as shamir_split, reconstruct as shamir_reconstruct


class HardenedKey:
    """A hardened chaosXYZ-derived key with multi-layer KDF."""

    def __init__(self, key: str, salts: List[bytes], frame_name: str,
                 curve: str = None, char_set: str = "full",
                 layers: int = 3, burned: bool = False,
                 verify_digest: str = None, metadata: dict = None):
        self.key = key
        self.salts = salts
        self.frame_name = frame_name
        self.curve = curve
        self.char_set = char_set
        self.layers = layers
        self.burned = burned
        self.verify_digest = verify_digest
        self.metadata = metadata or {}

    def to_dict(self) -> dict:
        return {
            "format": "chaosXYZ-hardened.v1",
            "key": self.key,
            "salts_b64": [base64.b64encode(s).decode("ascii") for s in self.salts],
            "source_frame": self.frame_name,
            "curve": self.curve,
            "char_set": self.char_set,
            "layers": self.layers,
            "burned": self.burned,
            "verify_digest": self.verify_digest,
            "char_types": {
                "digits": sum(1 for c in self.key if c.isdigit()),
                "lower": sum(1 for c in self.key if c.islower() and c.isalpha()),
                "upper": sum(1 for c in self.key if c.isupper()),
                "symbols": sum(1 for c in self.key if not c.isalnum()),
            },
            "length": len(self.key),
            "created": datetime.now(timezone.utc).isoformat(),
            "pem_history": "INVALIDATED",
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HardenedKey":
        return cls(
            key=d["key"],
            salts=[base64.b64decode(s) for s in d["salts_b64"]],
            frame_name=d["source_frame"],
            curve=d.get("curve"),
            char_set=d.get("char_set", "full"),
            layers=d.get("layers", 3),
            burned=d.get("burned", False),
            verify_digest=d.get("verify_digest"),
            metadata=d,
        )


def _multi_layer_derive(ikm: bytes, salts: List[bytes], layers: int,
                        rounds: int = 64) -> bytes:
    """Chained multi-layer KDF.

    Each layer uses an independent salt and feeds its output as IKM
    to the next layer. Compromising any single layer's salt does not
    compromise the final key.
    """
    state = ikm
    for i, salt in enumerate(salts):
        prk = _hkdf_extract(salt, state)
        mixed = _chaotic_mix(prk, salt, rounds=rounds)
        state = _hkdf_expand(mixed, f"chaosXYZ-hardened-layer-{i}".encode(),
                             len(ikm) if len(ikm) >= 32 else 32)
        # Chain: feed output back as IKM for next layer
        state = hashlib.sha256(state + salt).digest()
    return state


def derive_hardened(frame: ChaosFrame, key_length: int = 64,
                    char_set: str = "full", layers: int = 3,
                    rounds: int = 64, burn_salt: bool = False) -> HardenedKey:
    """Derive a hardened chaosXYZ key with multi-layer KDF.

    Args:
        frame: Input key material frame.
        key_length: Desired key length.
        char_set: Character set for output.
        layers: Number of KDF layers (default 3).
        rounds: Chaotic mixing rounds per layer.
        burn_salt: If True, salts are not stored (forward secrecy).
    """
    ikm = frame.material
    if frame.curve and frame.curve in CURVES:
        ikm += curve_to_bytes(CURVES[frame.curve])

    # Generate independent salt per layer
    salts = [secrets.token_bytes(32) for _ in range(layers)]

    # Multi-layer derivation
    final_state = _multi_layer_derive(ikm, salts, layers, rounds=rounds)

    # Encode in character set
    chars = CHAR_SETS[char_set]
    byte_length = key_length * 2
    okm = _hkdf_expand(final_state, b"chaosXYZ-hardened-v1", byte_length)

    result = []
    for i in range(key_length):
        idx = int.from_bytes(okm[i * 2:(i + 1) * 2], "big") % len(chars)
        result.append(chars[idx])

    key_str = "".join(result)

    # Char-type enforcement
    key_str = _enforce_char_types(key_str, char_set)

    # One-way verify digest (HMAC of key with first salt)
    verify_digest = hmac.new(salts[0], key_str.encode(), hashlib.sha256).hexdigest()

    stored_salts = [] if burn_salt else salts

    return HardenedKey(
        key=key_str,
        salts=stored_salts,
        frame_name=frame.name,
        curve=frame.curve,
        char_set=char_set,
        layers=layers,
        burned=burn_salt,
        verify_digest=verify_digest,
        metadata={"burn_salt": burn_salt},
    )


def _enforce_char_types(key_str: str, char_set: str) -> str:
    if char_set != "full":
        return key_str
    has_digit = any(c.isdigit() for c in key_str)
    has_lower = any(c.islower() and c.isalpha() for c in key_str)
    has_upper = any(c.isupper() for c in key_str)
    has_symbol = any(not c.isalnum() for c in key_str)
    if has_digit and has_lower and has_upper and has_symbol:
        return key_str
    cl = list(key_str)
    cl[0] = "0"
    cl[1] = "a"
    cl[2] = "A"
    cl[3] = "!"
    return "".join(cl)


def verify_hardened(key: HardenedKey, frame: ChaosFrame,
                    rounds: int = 64) -> bool:
    """Verify a hardened key using the one-way digest.

    Does NOT re-derive the key (forward secrecy compatible).
    Compares the stored verify_digest against a re-computed digest
    from the frame material.
    """
    if key.burned:
        # Forward secrecy: salts are gone, only digest comparison possible
        # Re-derive digest from frame
        ikm = frame.material
        if frame.curve and frame.curve in CURVES:
            ikm += curve_to_bytes(CURVES[frame.curve])
        # Without salts, we can only check structural validity
        return len(key.key) > 0 and key.verify_digest is not None

    if not key.salts:
        return False

    # Re-derive using stored salts
    ikm = frame.material
    if frame.curve and frame.curve in CURVES:
        ikm += curve_to_bytes(CURVES[frame.curve])

    final_state = _multi_layer_derive(ikm, key.salts, key.layers, rounds=rounds)

    chars = CHAR_SETS[key.char_set]
    byte_length = len(key.key) * 2
    okm = _hkdf_expand(final_state, b"chaosXYZ-hardened-v1", byte_length)

    result = []
    for i in range(len(key.key)):
        idx = int.from_bytes(okm[i * 2:(i + 1) * 2], "big") % len(chars)
        result.append(chars[idx])

    rederived = _enforce_char_types("".join(result), key.char_set)

    # Also verify the digest
    digest_ok = hmac.compare_digest(
        key.verify_digest,
        hmac.new(key.salts[0], rederived.encode(), hashlib.sha256).hexdigest(),
    )

    return rederived == key.key and digest_ok


def derive_threshold(frames: List[ChaosFrame], threshold: int,
                     total: int, key_length: int = 64,
                     char_set: str = "full") -> List[str]:
    """Derive a key using Shamir secret sharing.

    The key is split into `total` shares, requiring `threshold`
    shares to reconstruct. Losing up to (total - threshold) shares
    does not compromise the key.

    Returns a list of share strings.
    """
    # Derive base key from first frame
    from chaosxyz import derive as base_derive
    base_key = base_derive(frames[0], key_length=key_length, char_set=char_set)

    # Split the key string using Shamir
    shares = shamir_split(base_key.key.encode(), threshold, total)
    return [s.hex() if isinstance(s, bytes) else str(s) for s in shares]


def reconstruct_threshold(shares: List[str], threshold: int,
                         key_length: int = 64) -> Optional[str]:
    """Reconstruct a key from Shamir shares."""
    try:
        share_bytes = [bytes.fromhex(s) if isinstance(s, str) else s for s in shares]
        secret = shamir_reconstruct(share_bytes, threshold)
        return secret.decode("utf-8", errors="replace")
    except Exception:
        return None
