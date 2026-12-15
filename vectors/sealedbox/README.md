# Sealed Box Test Vectors (v2)

Reference vectors for MeshVPN anonymous sealed boxes (`docs/adr/0020-sealed-box-format.md`):
X25519 + HKDF-SHA256 (`"meshvpn/sealedbox/v2"`) + XChaCha20-Poly1305 with
context-bound AAD (`purpose`, `network_id`, `recipient_id`, `generation`).

The generator (`gen_reference.py`) is an independent, deterministic Python 3
standard-library implementation of every primitive (X25519, HKDF-SHA256,
ChaCha20, HChaCha20, XChaCha20, Poly1305) and never calls the Go code.

## Regenerating

```sh
python3 spec/vectors/sealedbox/gen_reference.py > spec/vectors/sealedbox/sealedbox.json
python3 spec/vectors/sealedbox/gen_reference.py --check
```
