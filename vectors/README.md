# Test vectors

Reference vectors are part of the specification (ADR-0002). Every implementation
of a contract must pass every vector of that contract.

## File format

One JSON file per suite, at `spec/vectors/<area>/<suite>.json`:

```json
{
  "suite": "creds/uid",
  "version": 1,
  "spec": "docs/CONTROL_PLANE.md §5.1",
  "generator": "spec/vectors/creds/gen_reference.py",
  "description": "Pseudonym uid_N derivation.",
  "cases": [
    {
      "name": "basic",
      "comment": "optional free text",
      "input":  { "pseudo_secret": "00112233...", "node_id": "aabb...", "user_id": "ccdd..." },
      "expect": { "uid": "0123456789abcdef0123456789abcdef" }
    }
  ]
}
```

Rules:
- Binary values are lowercase hex strings without a prefix. Text values are UTF-8 strings.
  Integers are JSON numbers and must fit in int64; larger values are decimal strings.
- `expect` may contain `"error": "<code>"` instead of values for negative cases.
- Case names are unique within a suite and never renamed (tests refer to them).
- Vectors are produced by an **independent** reference implementation (`generator`),
  never by the implementation under test, and are committed separately from that
  implementation.
- Changing an existing vector changes the wire format and requires a new ADR.

The Go loader lives in package `meshvpn.local/spec/vectors`.

## Regenerating

Each area has its generator next to the vectors. For credentials (CONTROL_PLANE §5.1a, `spec/creds/README.md`, v0-draft):

```sh
python3 spec/vectors/creds/gen_reference.py          # rewrite spec/vectors/creds/*.json
python3 spec/vectors/creds/gen_reference.py --check  # exit 1 if any file differs from a fresh run
```

For canonical CBOR (ADR-0016):

```sh
python3 spec/vectors/cbor/gen_reference.py > spec/vectors/cbor/canonical.json
python3 spec/vectors/cbor/gen_reference.py --records > spec/vectors/cbor/records.json
```

For Ed25519 key admission and signature-free record identity (ADR-0017):

```sh
python3 spec/vectors/crypto/gen_key_admission.py          # rewrite key_admission.json, signature_identity.json
python3 spec/vectors/crypto/gen_key_admission.py --check  # exit 1 if any file differs
```

For the AUM trust chain (CONTROL_PLANE §3.4-3.7, ADR-0021), see
[chain/README.md](chain/README.md):

```sh
python3 -I spec/vectors/chain/gen_reference.py          # rewrite spec/vectors/chain/*.json
python3 -I spec/vectors/chain/gen_reference.py --check  # exit 1 if any file differs
```

For `NetworkBundle` / `ClientView` (spec/bundle/README.md, v0-draft), with an independent reader:

```sh
python3 -I spec/vectors/bundle/gen_reference.py          # rewrite spec/vectors/bundle/*.json
python3 -I spec/vectors/bundle/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/bundle/read_reference.py         # re-verify every case from the bytes
```

For the config log `Op` record and single-author merge (spec/oplog/README.md, v0-draft), with an
independent reader:

```sh
python3 -I spec/vectors/oplog/gen_reference.py          # rewrite spec/vectors/oplog/*.json
python3 -I spec/vectors/oplog/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/oplog/read_reference.py         # re-verify every case from the bytes
```

For the authority and sync v1 wire messages, sync digests, and `sub_secret[g]` token derivations
(spec/proto/authority/README.md, v0-draft), with an independent reader:

```sh
python3 -I spec/vectors/authority/gen_reference.py          # rewrite spec/vectors/authority/*.json
python3 -I spec/vectors/authority/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/authority/read_reference.py         # re-verify every case from the bytes
```

For external subscriptions (spec/extsub/README.md §3-4, v0-draft), with an independent reader:

```sh
python3 -I spec/vectors/extsub/gen_reference.py          # rewrite spec/vectors/extsub/*.json
python3 -I spec/vectors/extsub/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/extsub/read_reference.py         # re-verify every case from the bytes
```

For the local client flight-recorder telemetry format and gap classification
(spec/telemetry/README.md, v0-draft):

```sh
python3 -I spec/vectors/telemetry/gen_reference.py          # rewrite spec/vectors/telemetry/*.jsonl and classification.json
python3 -I spec/vectors/telemetry/gen_reference.py --check  # exit 1 if any file differs
```

For the local agent IPC API contract (ADR-0039, `spec/localapi/README.md`, v0-draft):

```sh
python3 -I spec/vectors/localapi/gen_reference.py          # rewrite spec/vectors/localapi/*.json
python3 -I spec/vectors/localapi/gen_reference.py --check  # exit 1 if any file differs
```

The generators are deterministic (fixed fake inputs, no randomness, no clock), so
`--check` must always pass on a clean tree.
