# Post-Quantum Readiness — chaosXYZ Hardened

## Exposure
- KDF: HKDF-SHA256 (symmetric). Grover's algorithm halves the effective security of SHA-256 (256-bit -> ~128-bit). Still acceptable.
- Shamir sharing operates over GF(2^8). Not directly affected by Shor. Grover margin applies to the underlying key.
- No asymmetric (RSA/ECDSA) primitives in this package.

## Status (2026-12)
- Symmetric 256-bit keys remain safe under Grover. No urgent migration.

## Action
- Keep 256-bit (or larger) output. Consider SHA-512 for extra Grover margin in future versions.
- Do not store salts when burn_salt=True (already implemented).
- Document that this is a KDF hardening add-on, not a PQ replacement.
