# AUM trust chain vectors

Contract: `docs/CONTROL_PLANE.md` §3.4-3.7, ADR-0016 (canonical CBOR), ADR-0017
(key admission, signature-free identity), ADR-0021 (AUM wire format).

| Suite | What it pins down |
|---|---|
| `chain/encoding` | `key_id` derivation; for every AUM kind the signed and unsigned canonical CBOR, `aum_hash` and `sig_msg = L("aum") ‖ aum_hash` |
| `chain/validate` | AUM sequences → result of every step (`ok`, `merged` or the error code of the first failing §3.5 check), head after each step, `ChainState` CBOR and normalised signatures at the head |
| `chain/fork` | Branches from one parent → winning head (weight, then `RemoveKey`, then smaller hash); same AUM with another signature set is merged, not forked |
| `chain/revoke` | `forward` vs `full`, upgrade to `full`, no re-adding, revoked signers carry no weight, `signer_status(head, trust_head, key_id)` queries |

`validate`, `fork` and `revoke` share one format: `input.aums` (signed AUMs as hex,
applied in order; parents always come before children), optional `input.queries`;
`expect.results`, `expect.heads`, `expect.head`, `expect.network_id`, `expect.state`,
`expect.head_signatures`, optional `expect.statuses`. An implementation passes a case
if it reproduces every `expect` field.

## Independence

`gen_reference.py` is a second, independent reading of the spec: Python standard
library only, CBOR and edwards25519 written by hand (self-tested on RFC 8032 §7.1),
no Go code and no CBOR or crypto library. Keys come from fixed public seeds, so the
output is deterministic. The vectors were committed before `core/chain`; do not
regenerate them in the same commit as an implementation change.

```sh
python3 -I spec/vectors/chain/gen_reference.py          # rewrite the JSON files
python3 -I spec/vectors/chain/gen_reference.py --check  # exit 1 if any file differs
```
