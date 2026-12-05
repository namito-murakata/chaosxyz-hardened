# chaosXYZ Hardened — Post-hoc Security Add-on

Supplements chaosXYZ v1.0.0 with advanced security properties.

## Features

### Multi-layer KDF
Chained HKDF with independent salts per layer. Compromising any single
layer's salt does not compromise the final key.

```python
from chaosxyz_hardened import derive_hardened
key = derive_hardened(frame, layers=3)
```

### Forward Secrecy (burn_salt)
When `burn_salt=True`, salts are not stored. The key can never be
re-derived from the frame alone — only the one-way verify digest
remains for structural validation.

```python
key = derive_hardened(frame, burn_salt=True)
# key.salts == []  (burned)
# key.burned == True
```

### Threshold Sharing (Shamir)
Split a key into n shares requiring k to reconstruct.
Losing up to (n-k) shares does not compromise the key.

```python
from chaosxyz_hardened import derive_threshold, reconstruct_threshold

shares = derive_threshold([frame], threshold=3, total=5)
# Need any 3 of 5 shares to reconstruct
key_str = reconstruct_threshold(shares[:3], threshold=3)
```

### One-way Verification
Verification uses HMAC digest comparison instead of full re-derivation.
Even if the verify function is compromised, the key cannot be extracted.

## Relationship to chaosXYZ

This is an **add-on package**, not a replacement. Install alongside:

```
pip install -e ./chaosxyz
pip install -e ./chaosxyz_hardened
```

The base chaosXYZ remains fully functional without this package.
This package adds security hardening for high-assurance use cases.

## Security Notes

- Multi-layer KDF uses the same HKDF-SHA256 base as chaosXYZ
- Chaotic mixing layer is identical (64-round iterative hash)
- Forward secrecy mode sacrifices re-derivability for security
- Shamir sharing operates over GF(2^8) with irreducible polynomial 0x11B
- All additions are post-hoc: they do not modify chaosXYZ core
