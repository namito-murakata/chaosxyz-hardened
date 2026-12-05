"""chaosXYZ Hardened — post-hoc security add-on for chaosXYZ.

This package supplements chaosXYZ v1.0.0 with:
- Multi-layer KDF (chained HKDF with independent salts)
- Forward secrecy mode (salt burned after derivation)
- Shamir secret sharing (n-of-m threshold)
- One-way verification (digest-based, no re-derivation)

Install alongside chaosxyz:
    pip install -e ./chaosxyz_hardened

Usage:
    from chaosxyz_hardened import derive_hardened, verify_hardened
    key = derive_hardened(frame, layers=3)
"""

__version__ = "1.0.0"
__format__ = "chaosXYZ-hardened.v1"

from .core import (
    derive_hardened,
    verify_hardened,
    derive_threshold,
    reconstruct_threshold,
    HardenedKey,
)
from .shamir import split, reconstruct

__all__ = [
    "derive_hardened",
    "verify_hardened",
    "derive_threshold",
    "reconstruct_threshold",
    "HardenedKey",
    "split",
    "reconstruct",
    "__version__",
    "__format__",
]
