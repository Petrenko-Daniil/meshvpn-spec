# Config log `Op` record and single-author merge (spec v0-draft)

> **Status: v0-draft** (2026-12-15). Byte definition of the `Op` record of
> `docs/CONTROL_PLANE.md` §4.3 and of the merge rules §4.5 for single-author operation (ADR-0027).
> Until volunteer migration this format may change without a new ADR (`spec/CHANGELOG.md`). When
> text and vectors disagree, the vectors win and the text is fixed.
>
> Defined by: CONTROL_PLANE §4.3-4.7, ADR-0003, ADR-0016 (canonical CBOR), ADR-0017/0021
> (signature-free identity, `key_id`, domain-separated signatures), ADR-0018 (AWG leases),
> ADR-0027 (implementation order), ADR-0030 (device slots, public transport params, `AwgLease`).
> Vectors: `spec/vectors/oplog/`. Implementation: `core/oplog`.

## 1. Scope

The record layout is the **final** one: every field of CONTROL_PLANE §4.3 has its number, including
the ones that are not used yet. What is implemented now (ADR-0027, left column):

- authors are chain keys (`SignerID.Key` = `key_id`, ADR-0021); `Incarnation` is carried and is part
  of the author, but no incarnation logic exists;
- actions `Put`, `Tombstone`, `Revoke`; entities `Network`, `Node`, `TransportProfile`, `User`,
  `Device`, `AwgLease` (§5);
- state = pure function `(chain, set of ops, now)`; merge by LWW over `(HLC, Author, op_hash)` plus a
  monotonic revoked set (§7); property: any delivery order and any duplicates give one state digest.

Authorities write ops (`AwgLease`) with their own **issuer key**, which is a chain key like any other
author (`spec/proto/authority/README.md` §2.4), so no separate author kind is needed.

Not yet (the format allows them; an op using them is stored and reported `unsupported_*`, §6):
`Delegation` (session keys), `SetAdd` / `SetRemove`, other entity types (Plan, Policy, Tactic,
Invite, Secret, PinnedCredential, Checkpoint), authors that are `Node.sign_key`s, equivocation alarms,
incarnations, `Reassert`, checkpoints and compaction, delayed application with HLC observation.

## 2. Encoding

Canonical CBOR per ADR-0016 with the record rules of `spec/bundle/README.md` §2: maps with unsigned
integer keys; "req" fields always present, "opt" fields omitted when empty and never written empty or
`null`; unknown fields of `Op`, `SignerID`, `OpBody`, `EntityRef` are preserved, are part of
`op_hash` and are ignored by logic. Byte strings sort bytewise (a proper prefix first).

```go
type Op struct {
    Version      uint8        // 1, req: always 1
    Network      Hash         // 2, req: 32 bytes, network_id = aum_hash(Genesis)
    Author       SignerID     // 3, req
    Seq          uint64       // 4, req, >= 1: position in the author's incarnation
    PrevByAuthor Hash         // 5, opt: 32 bytes; present iff Seq > 1
    TrustHead    Hash         // 6, req: 32 bytes, aum_hash of the chain head the author saw
    Time         HLC          // 7, req: uint64, physical ms << 16 | counter
    Delegation   any          // 8, opt: reserved (ADR-0007); not supported in v0
    Body         OpBody       // 9, req
    Deps         []Hash       // 10, opt: 32 bytes each, strictly ascending
    Signatures   [][2][]byte  // 23, req, non-empty: [key_id (32), sig (64)], strictly ascending by key_id
}

type SignerID struct {
    Key         KeyID   // 1, req: 32 bytes, key_id of a chain key (CONTROL_PLANE §3.4)
    Incarnation uint64  // 2, req: random per signing process (§4.2); may be 0
}

type OpBody struct {
    Entity EntityRef                // 1, req
    Action uint8                    // 2, req: 1 Put | 2 Tombstone | 3 SetAdd | 4 SetRemove | 5 Revoke
    Fields map[uint64]any           // 3, opt: field id -> value (any canonical CBOR item)
}

type EntityRef struct {
    Type uint8   // 1, req: 1 Network | 2 Node | 3 TransportProfile | 4 User | 5 Device | 6 AwgLease
    ID   []byte  // 2, req: 1..32 bytes
}
```

Decode errors (the op is **rejected**, not stored), in this order:
1. canonical CBOR and schema: `core/cbor` validation (`cbor.Validate`) runs first, then `checkRecord`
   traverses each record (`Op`, `SignerID`, `OpBody`, `EntityRef`) in ascending field-number order:
   absent `"req"` field → `missing_field`, wrong CBOR type or `null` → `type`, empty `"opt"` field
   (except `Delegation`) → `non_canonical_record`;
2. `Version = 1`, else `bad_version`;
3. lengths, else `bad_length`: `Network`, `PrevByAuthor`, `TrustHead`, `Author.Key`, each `Deps`
   element, each signature `key_id` 32 bytes; each `sig` 64 bytes; `Entity.ID` 1..32;
4. values, else `bad_value`: `Seq >= 1`; `Action >= 1`; `Entity.Type >= 1`; `PrevByAuthor` present
   iff `Seq > 1`; `Signatures` non-empty;
5. order, else `bad_order`: `Deps` and `Signatures` (by `key_id`) strictly ascending;
6. canonical re-encode round-trip of the decoded `Op` must reproduce the input bytes, else
   `non_canonical_record`.

The value types inside `Body.Fields` are not checked at decode time (§6 step 7), so a newer node's
entity fields are forwarded by older nodes.

## 3. Hash and signature

```
unsigned = canonical CBOR of the Op without field 23
op_hash  = BLAKE2b-256(unsigned)            // identity, dedup key, LWW tie-break, Deps/Prev target
sig_msg  = L("op") ‖ op_hash                 // 47 bytes: 00 0d ‖ "meshvpn/v1/op" ‖ op_hash
sig      = Ed25519.Sign(priv, sig_msg)       // verification: ZIP-215
```

`L` is the label primitive of CONTROL_PLANE §5.1a. The label keeps an AUM or bundle signature from
being replayed as an op signature (ADR-0021). Copies of one op that differ only in field 23 have one
`op_hash` and are one op: it is valid if any copy is valid.

## 4. Order key

`order(op) = (Time, Author.Key, Author.Incarnation, op_hash)`, compared field by field: integers
numerically, byte strings bytewise. `op_hash` is unique, so the order is total.

## 5. Entities

`Body.Fields` maps field ids to values. A `Put` carries a non-empty subset of the fields of one
entity; each field is a separate LWW register (§7). Field ids not listed here are kept, merged and
digested like known ones, and ignored by logic. "sorted" = strictly ascending.

| Type | Entity id | Field | Name | Value |
|---|---|---|---|---|
| 1 Network | `= Network` (network_id) | 1 | name | text |
| | | 2 | overlay_prefix | text, CIDR, e.g. `"100.64.0.0/10"` (parsed by consumers) |
| 2 Node | node_id, 1..32 bytes | 1 | sign_key | bytes, 32 (Ed25519) |
| | | 2 | box_key | bytes, 32 (X25519) |
| | | 3 | roles | [text], sorted, each non-empty (`authority`, `entry`, `exit`, `relay`; others ignored) |
| | | 4 | overlay | bytes, 4 or 16 (logical address) |
| | | 5 | endpoints | [Endpoint], sorted by ref |
| | | 6 | region | text |
| | | 7 | tags | [text], sorted |
| | | 8 | reality | `RealityPub` (public Reality parameters; private key stays on node, ADR-0030) |
| | | 9 | hysteria2 | `Hysteria2Pub` (public Hysteria2 TLS pin; private key stays on node, ADR-0030) |
| | | 10 | awg | `AWGPub` (public AWG server key, address pools, obfs params; private key stays on node, ADR-0030) |
| 3 TransportProfile | 1..32 bytes | 1 | protocol | text, non-empty (names of `creds/protocols`) |
| | | 2 | params | map text -> text / bytes / uint / bool |
| 4 User | 1..32 bytes | 1 | display_name | text |
| | | 2 | status | uint 1 active, 2 suspended |
| | | 3 | cred_gen | uint, `0..2^63-1` (global user generation `c`, CONTROL_PLANE §5.2) |
| | | 4 | cred_grace | uint, `0..2^63-1` seconds: `c_grace` of the change to field 3; only in a `Put` that also carries field 3 |
| 5 Device | device_id, 1..32 bytes | 1 | user | bytes 1..32, a User entity id |
| | | 2 | box_key | bytes, 32 (X25519, recipient of sealed device creds; omitted for `manual = true` slots) |
| | | 3 | kind | uint 1 android, 2 windows, 3 linux, 4 openwrt |
| | | 4 | label | text |
| | | 5 | slot | uint, `0..2^63-1` (device slot index `d`, ADR-0030) |
| | | 6 | slot_gen | uint, `0..2^63-1` (per-slot rotation counter `c_d`, ADR-0030) |
| | | 7 | manual | bool (`true` for third-party-client / raw-config slots; `false` or omitted for native client) |
| | | 8 | slot_grace | uint, `0..2^63-1` seconds: `c_d_grace` of the change to field 6; only in a `Put` that also carries field 6 |
| 6 AwgLease | lease_id, 32 bytes | 1 | node | bytes, 32 (`node_id`) |
| | | 2 | uid | bytes, 16 (`uid_N`, never `user_id`) |
| | | 3 | slot | uint, `0..2^63-1` (device slot index `d`) |
| | | 4 | slot_gen | uint, `0..2^63-1` (per-slot rotation counter `c_d`) |
| | | 5 | ipv4 | bytes, 4 (pinned IPv4 inside the node's `/16` AWG pool, ADR-0018) |

```go
type Endpoint struct {      // a public entry point of a node
    Ref     []byte  // 1, req: 1..32 bytes
    Address []byte  // 2, req: 4 or 16 bytes
    Port    uint16  // 3, req: 1..65535
    Profile []byte  // 4, req: 1..32 bytes, TransportProfile entity id
    Bucket  []byte  // 5, opt: 1..32 bytes, entry bucket (propagates to ClientView.Bucket / EntryPoint.Bucket;
                    //         none = issued to nobody; MVP single-bucket default is "default")
}

// Public transport parameters of a Node (ADR-0030). Private keys are generated locally on the node
// (`meshd init-keys`) and NEVER appear in the config log. Each record uses unsigned integer CBOR
// keys; optional fields are omitted when empty, unknown keys are preserved and ignored by logic.
type RealityPub struct {
    PublicKey []byte   // 1, req: 32 bytes (X25519 Reality public key)
    ShortIDs  [][]byte // 2, opt: non-empty list of 1..8-byte short ids, sorted strictly ascending
}

type Hysteria2Pub struct {
    CertSHA256 []byte // 1, req: 32 bytes (SHA-256 fingerprint of server TLS certificate DER)
    PublicKey  []byte // 2, opt: 1..256 bytes (DER SubjectPublicKeyInfo)
}

type AWGPub struct {
    PublicKey []byte             // 1, req: 32 bytes (X25519 AWG server public key)
    IPv4Pool  string             // 2, opt: non-empty IPv4 /16 CIDR (e.g. "10.77.0.0/16")
    IPv6Pool  string             // 3, opt: non-empty IPv6 /64 CIDR (e.g. "fd6d:6573:6876::/64")
    Obfs      map[string]Scalar  // 4, opt: non-empty map text -> text/bytes/uint/bool (Jc, Jmin, Jmax, S1, S2, H1..H4, ...)
}
```

Deterministic `AwgLease` entity id (ADR-0018, ADR-0030):

```
lease_id = BLAKE2b-256(L("awg-lease") ‖ lp(node_id) ‖ lp(uid_N) ‖ u64(slot) ‖ u64(slot_gen))
```

When a `Put` for `AwgLease` carries all four identity fields `(1, 2, 3, 4)`, `Entity.ID` must equal
`lease_id` (else `bad_body`). Partial `Put` updates (e.g. changing only field `5 ipv4` to resolve a
conflict) still require `len(Entity.ID) == 32`.

**Grace fields.** The acceptance window of a slot (CONTROL_PLANE §5.1a) needs, per
generation, the moment it changed and its grace. They are read from the **winning op of the
generation field**, not from separate LWW registers, so a later `Put` cannot move a window that was
already granted:
- `c_changed_at = floor(physical(Time) / 1000)` and `c_grace = field 4` (absent: 0) of the valid `Put`
  that wins `User.cred_gen` (field 3);
- `c_d_changed_at` and `c_d_grace = field 8` likewise from the `Put` that wins `Device.slot_gen`
  (field 6);
- `g_rotated_at` / `g_grace` come from `RotateSecret` (entity `Secret`, not in v0; until then `g = 0`).
Field 4 without field 3 (field 8 without field 6) in one `Put` is `bad_body`. Fields 4 and 8 are still
merged and shown in `State` like any field. Writing the same generation again restarts its window
(`meshctl` never rewrites an unchanged generation). Nodes never see these ops: the issuer passes the
values in `NodeSlots` (`spec/bundle/README.md` §4.1.1).

**`user_id` length.** Credential and token derivations take `user_id` of exactly 16 bytes
(CONTROL_PLANE §5.1a, `spec/proto/authority/README.md` §5.4–§5.5): `meshctl` creates User entity ids as
16 random bytes. The log itself accepts 1..32-byte ids (§2); a User whose id is not 16 bytes gets no
credentials, slots or tokens (`bad_length` at derivation, reported by `meshctl explain`).

### 5.1. `AwgLease` re-lease and HLC lower bound

Supplements the lease rules of CONTROL_PLANE §5.1a (allocation, LWW per peer, conflict, no
self-reassignment) and ADR-0018:

- **Who re-leases.** A conflict loser gets a new address only from a new op. The authority that
  detects the conflict while computing `NodeSlots` (`spec/bundle/README.md` §4.1.1) writes it
  automatically with its issuer key: after a random 0–30 s delay it re-checks that the conflict is
  still unresolved in its view and writes an `AwgLease` with a fresh address chosen by the allocation
  rule. Concurrent re-leases of one peer collapse by LWW; residual collisions are resolved by the same
  rule in the next round.
- **HLC lower bound.** A lease `Put` that sets `ipv4` is **anchored** iff its `Deps` contain the valid
  `Node` op that wins field `10 awg` of that node (the pool), a re-lease's `Deps` also contain both
  conflicting leases, and its `Time` is greater than the `Time` of every op in its `Deps`. Per-peer
  LWW merge (`(Time, Author, op_hash)`) does not depend on anchoring. In an address conflict, an
  anchored lease beats every unanchored one regardless of HLC; within one anchoring class the order
  stays `(HLC, op_hash, peer)` where `peer = (uid_N, slot, slot_gen)` (`uid_N` bytewise, `slot` and
  `slot_gen` numeric) is the final tie-break (`spec/creds/README.md` §3, `CONTROL_PLANE §5.1a`). So a
  lease with a deliberately low HLC cannot take an address granted before the pool existed, and a
  re-lease cannot take the address of a winner it has seen. Residual risk: a compromised issuer key
  can still disturb leases created after its `Deps`; the remedy is `RemoveKey(full)`, which
  invalidates all its ops.
- Anchoring is not a validation check: an unanchored lease is valid and applies when it has no
  conflict (vectors: `creds/awg_pinned`).

Secrets never appear in fields (CONTROL_PLANE §4.8): credentials are derived, keys are public.

Actions and the scope each needs (CONTROL_PLANE §3.3):

| Entity | Put | Tombstone | Revoke |
|---|---|---|---|
| Network | `network:write` | — | — |
| Node | `nodes:write` | `nodes:write` | `nodes:revoke` |
| TransportProfile | `nodes:write` | `nodes:write` | — |
| User | `users:write` | `users:write` | — |
| Device | `users:write` | `users:write` | `users:write` |
| AwgLease | `awg:lease` | `awg:lease` | — |

"—", `SetAdd`, `SetRemove` and unknown entity types are `unsupported_body`.

## 6. Validation (CONTROL_PLANE §4.7 for v0)

Input: the chain (a valid AUM path from Genesis to its head, `core/chain`), the set of decoded ops
(deduplicated by `op_hash`), and `now` (HLC, the recipient's clock). Which copies enter the set is
decided by the storage rule of `spec/proto/authority/README.md` §4.1 (decode, network, author
signature under a key from any known AUM); everything below is evaluation and never removes an op
from the set. Each op copy gets the status of the **first** failing check strictly in the order `0`, `1-2a`..`1-2f`,
`3` (`unsupported_body` before `no_scope`), `4`, `5`, `6`, `7`, else `ok`; an op (`op_hash`) is
**valid** if one of its copies is `ok`. Invalid ops are stored, not applied; the status is recomputed
whenever the inputs change.

0. `Network ≠ network_id` of the chain → `wrong_network`.
1-2. Author and signature. The public key comes from the chain at `TrustHead`, so §4.7 steps 1 and 2
   interleave:
   a. `Delegation` present → `unsupported_delegation`;
   b. `TrustHead` is not on the path from Genesis to the chain head → `unknown_trust_head`;
   c. `Author.Key` is not an active key in the chain state at `TrustHead` → `not_authorized`;
   d. no pair of field 23 has `key_id = Author.Key`, or its ZIP-215 verification over `sig_msg`
      fails → `bad_signature` (pairs of other keys are ignored);
   e. the key is revoked in `full` mode at the chain head → `author_revoked` (a `forward` removal
      after `TrustHead` does not invalidate the op, CONTROL_PLANE §3.7);
   f. the key has `NotAfter ≠ 0` and `Time > NotAfter` → `key_expired`.
3. `(Entity.Type, Action)` not in the table of §5 → `unsupported_body`; the key at `TrustHead` lacks
   the scope → `no_scope`.
4. `PrevByAuthor` names an op present in the set whose `Author` differs or whose `Seq ≠ Seq − 1`
   → `bad_prev`. A missing previous op is not an error (slices of the log, CONTROL_PLANE §8.4).
5. A `Deps` element is not in the set or is not valid → `missing_deps`.
6. `Time.physical > now.physical + Δ`, Δ = 300 000 ms → `future` (applied once `now` catches up;
   the HLC of the recipient is not advanced by it).
7. Body, else `bad_body`: `Put` has non-empty `Fields`; `Tombstone` and `Revoke` have none; a Network
   entity id equals `Network`; an `AwgLease` entity id is 32 bytes (and equals `lease_id` when
   fields `1..4` are all present); `User` field 4 only with field 3, `Device` field 8 only with
   field 6; known fields have the types and constraints of §5.

## 7. Merge and state

Over the valid ops only, per entity `(Type, ID)`:
- **revoked** — some valid `Revoke` targets it. Monotonic: a revoked entity never returns, whatever
  `Put` comes later; a new key needs a new entity id.
- `T` = the greatest order key of a valid `Tombstone` (or none).
- for each field id, the winner is the valid `Put` with the greatest order key that carries it; the
  field is **visible** if there is no `T` or its winner's key `> T`.
- the entity **exists** if it is not revoked and some field is visible.

```go
type State struct {
    Network  Hash           // 1, req: 32 bytes
    Entities []EntityState  // 2, req (may be []): existing entities, sorted by (Type, ID)
    Revoked  [][2]any       // 3, opt: [type, id] of revoked entities, sorted by (Type, ID)
}

type EntityState struct {
    Type   uint8           // 1, req
    ID     []byte          // 2, req
    Fields map[uint64]any  // 3, req: visible fields and their winning values, byte for byte
}

state_digest = BLAKE2b-256(canonical CBOR of State)
```

The state is a pure function of `(chain, set of op copies, now)`; the set is a set, so any delivery
order and any duplicates give the same `State` bytes and digest.

## 8. Vectors

| Suite | What it pins down |
|---|---|
| `oplog/encoding` | Unsigned and signed canonical bytes, `op_hash`, `sig_msg` of ops for each entity and action; unknown fields preserved; decode errors |
| `oplog/validate` | Chain + ops + `now` → status of every op copy (each code of §6 in order), `State` CBOR and `state_digest` |
| `oplog/merge` | LWW ties by `(Time, Author, op_hash)`, Tombstone vs earlier / later Put, monotonic Revoke, signature-variant copies, permutations and duplicates of one set → one digest |

`validate` and `merge` share one format: `input.aums` (the chain path, hex, in order), `input.ops`
(op copies, hex), `input.now`, optional `input.orders` (permutations of op indices, with repeats);
`expect.statuses` (one per op copy, in input order), `expect.state` (hex), `expect.digest` (hex).
Every order must give `expect.state`.

```sh
python3 -I spec/vectors/oplog/gen_reference.py          # rewrite spec/vectors/oplog/*.json
python3 -I spec/vectors/oplog/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/oplog/read_reference.py         # exit 1 if any case does not re-verify
```

## 9. Open points (v0-draft)

- Forward-removed keys can still sign ops with an old `TrustHead`; closing this needs author chains
  across incarnations or a TrustHead freshness rule (CONTROL_PLANE §4.7 step 2).
- `SetAdd` / `SetRemove` for convenience sets (tags, groups) are reserved; v0 sets them whole by `Put`.
- Field `status` of Node and Device (CONTROL_PLANE §4.6) is replaced by `Revoke` for now.
- The digest is not yet bound to a chain head; a `Checkpoint` (§4.9) will carry `cut` + digest.
