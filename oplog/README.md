# Config log `Op` record and single-author merge (spec v0-draft)

> **Status: v0-draft** (2026-12-15). Byte definition of the `Op` record of
> `docs/CONTROL_PLANE.md` §4.3 and of the merge rules §4.5 for single-author operation (ADR-0027).
> Until volunteer migration this format may change without a new ADR (`spec/CHANGELOG.md`). When
> text and vectors disagree, the vectors win and the text is fixed.
>
> Defined by: CONTROL_PLANE §4.3-4.7, ADR-0003, ADR-0016 (canonical CBOR), ADR-0017/0021
> (signature-free identity, `key_id`, domain-separated signatures), ADR-0018 (AWG leases),
> ADR-0027 (implementation order), ADR-0030 (device slots, public transport params, `AwgLease`),
> ADR-0032 and ADR-0033 (proposed: `Resource`, `SeatLease`, `Group`, `ResourcePolicy`, `QuotaPool`,
> scopes `res:*` with `@own`).
> Vectors: `spec/vectors/oplog/` (vectors for entities `7..11` and the new User/Node fields pending a
> separate commit). Implementation: `core/oplog`.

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
Invite, Secret, PinnedCredential, Checkpoint; plus proposed ADR-0032/ADR-0033 entities
`7 Resource`, `8 SeatLease`, `9 Group`, `10 ResourcePolicy`, `11 QuotaPool` and fields `User.groups`,
`User.tags`, `Node.groups`, whose schemas are specified in §5, §5.2 and §5.3 below while reference
vectors and implementation are deferred until the ADRs are accepted), authors that
are `Node.sign_key`s, equivocation alarms, incarnations, `Reassert`, checkpoints and compaction,
delayed application with HLC observation.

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
                 //         | 7 Resource | 8 SeatLease | 9 Group | 10 ResourcePolicy | 11 QuotaPool
                 //         (7..11 proposed by ADR-0032, ADR-0033)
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
| | | 11 | groups | [bytes 16], sorted; `Group` ids of kind `node` *(proposed, ADR-0033)* |
| | | 12 | exit_trust | uint, `0..100`: how legitimate the exit IP looks (ADR-0032 §10); omitted = unknown *(proposed)* |
| 3 TransportProfile | 1..32 bytes | 1 | protocol | text, non-empty (names of `creds/protocols`) |
| | | 2 | params | map text -> text / bytes / uint / bool |
| 4 User | 1..32 bytes | 1 | display_name | text |
| | | 2 | status | uint 1 active, 2 suspended |
| | | 3 | cred_gen | uint, `0..2^63-1` (global user generation `c`, CONTROL_PLANE §5.2) |
| | | 4 | cred_grace | uint, `0..2^63-1` seconds: `c_grace` of the change to field 3; only in a `Put` that also carries field 3 |
| | | 5 | groups | [bytes 16], sorted; `Group` ids of kind `user` *(proposed, ADR-0033)* |
| | | 6 | tags | [text], sorted, each a tag (§5.3) *(proposed, ADR-0033)* |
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
| 7 Resource *(proposed, ADR-0032)* | resource_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes, sanitized non-secret name |
| | | 2 | provider | text, opt, 1..64 bytes (`[a-z0-9._-]`); logical provider failure domain (`spec/extsub` §3.3) |
| | | 3 | kind | uint: `1 ext_sub`, `2 node_traffic` (reserved) |
| | | 4 | source_kind | uint: `1 http_url`, `2 inline` (`ext_sub` only) |
| | | 5 | source_sealed | bytes, `>= 40`: AEAD ciphertext of `ExternalSourcePayload` under `extsub_secret[secret_gen]` (`spec/extsub` §3.2) |
| | | 6 | secret_gen | uint, `0..2^63-1` (generation `g` of `extsub_secret[g]`) |
| | | 7 | source_gen | uint, `0..2^63-1`: incremented on every source replacement; omitted = 0 |
| | | 8 | delivery | uint: `1 gateway` (default), `2 direct` |
| | | 9 | capacity_mode | uint: `1 fixed`, `2 unknown`, `3 unlimited` |
| | | 10 | capacity | uint, `1..65535`: seat count (`fixed`) or soft cap (`unknown`, default 4); absent for `unlimited` |
| | | 11 | owner_user | bytes, 16 (`user_id` of a contributing member); omitted = owned by the network |
| | | 12 | pool_seats | uint, `0..65535`: seats contributed to the network pool; only with field 11 |
| | | 13 | creator_key | bytes, 32 (`key_id`); only together with field 14 (§5.2) |
| | | 14 | id_nonce | bytes, 16; only together with field 13 (§5.2) |
| | | 15 | lifetime | uint: `1 term`, `2 renewing`, `3 unknown` |
| | | 16 | period | `Period` (§5.3) |
| | | 17 | quota_bytes | uint, `0..2^63-1`; omitted = no operator quota (provider `total` still applies) |
| | | 18 | expire_at | uint, Unix seconds (operator expiry) |
| | | 19 | coherence | uint: `1 none`, `2 country`, `3 asn` |
| | | 20 | home_cohort | text, 1..32 bytes: `CC` or `CC/AS<n>` (ISO 3166-1 alpha-2, ASN); omitted = majority of current holders |
| | | 21 | rebind_policy | uint: `1 never`, `2 manual_only`, `3 after_cooldown` |
| | | 22 | cooldown_sec | uint, `0..2^63-1`: hold before a seat's next epoch |
| | | 23 | min_dwell_sec | uint, `0..2^63-1`: minimum life of an assignment (default 604800 for `direct`) |
| | | 24 | allocator_node | bytes, 32 (`node_id` of the sole authority allowed to write leases; omitted = admin keys only) |
| | | 25 | fetcher_node | bytes, 32 (`node_id` of the preferred fetcher; omitted = lowest live authority `node_id`) |
| | | 26 | refresh_sec | uint, `900..86400` (omitted for `inline`) |
| | | 27 | allow_insecure_tls | bool (omitted/`false` by default) |
| | | 28 | status | uint: `1 active`, `2 paused`, `3 drained` |
| | | 29 | tags | [text], sorted, each a tag (§5.3) |
| | | 30 | monitor | `MonitorParams` (§5.3); omitted = defaults of ADR-0032 §11 |
| | | 31 | pacing | `PacingParams` (§5.3); omitted = defaults of ADR-0033 §4.2 |
| | | 32 | loan | `LoanParams` (§5.3); omitted = loans of `direct` seats disabled |
| | | 33 | exit_trust | uint, `0..100`, as `Node.exit_trust`; omitted = unknown |
| 8 SeatLease *(proposed, ADR-0032)* | lease_id, 32 bytes (§5.2) | 1 | resource | bytes, 16 (`Resource` entity id) |
| | | 2 | seat_idx | uint, `0..65534` |
| | | 3 | lease_epoch | uint, `0..2^63-1`: monotonic per `(resource, seat_idx)` |
| | | 4 | holder_kind | uint: `1 device`, `2 node` |
| | | 5 | holder_id | bytes, 1..32 (`device_id` or 32-byte `node_id`) |
| | | 6 | slot | uint, `0..2^63-1` (`Device.slot`); present iff `holder_kind == 1` |
| | | 7 | state | uint: `1 active`, `2 cooldown`, `3 released`, `4 draining` (loan protocol, ADR-0032 §7) |
| | | 8 | cooldown_until | uint (HLC): no next epoch for this seat before it |
| | | 9 | profile_sealed | bytes, `>= 40`: AEAD ciphertext of `DeviceProfile` under `extsub_secret[secret_gen]` (`spec/extsub` §4.2) |
| | | 10 | secret_gen | uint, `0..2^63-1`; present iff field 9 is present |
| | | 11 | beneficiary | bytes, 16 (`user_id` whose seat this is); omitted = network pool |
| | | 12 | source_gen | uint, `0..2^63-1`: `Resource.source_gen` the profile was derived for |
| | | 13 | not_after | uint, Unix seconds: temporary assignment ends at this time |
| | | 14 | loan_of_epoch | uint, `0..2^63-1`: present iff this epoch is a loan; the owner's epoch it returns to |
| 9 Group *(proposed, ADR-0033)* | group_id, 16 bytes | 1 | name | text, 1..64 bytes |
| | | 2 | kind | uint: `1 user`, `2 node`; first-writer by op order (§5.2) |
| | | 3 | rank | uint, `0..65535`: ordering key (shrink order, `by_group_rank` weights) |
| | | 4 | tags | [text], sorted, each a tag (§5.3) |
| 10 ResourcePolicy *(proposed, ADR-0033)* | policy_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes |
| | | 2 | resources | `ResourceSelector` (§5.3) |
| | | 3 | subjects | `Selector` (§5.3) |
| | | 4 | role | uint: `1 beneficiary`, `2 borrower`, `3 holder_candidate` |
| | | 5 | effect | uint: `1 allow`, `2 deny` |
| | | 6 | priority | uint, `0..65535` |
| | | 7 | max_seats | uint, `1..65535`, per subject |
| | | 8 | classes | [text], sorted; whole-value set of allowed traffic classes |
| | | 9 | shrink_order | [uint], each a shrink key (§5.3), no duplicates, in priority order |
| | | 10 | lend | `LendParams` (§5.3) |
| | | 11 | not_after | uint, Unix seconds |
| | | 12 | creator_key | bytes, 32; only together with field 13 (§5.2) |
| | | 13 | id_nonce | bytes, 16; only together with field 12 (§5.2) |
| 11 QuotaPool *(proposed, ADR-0033)* | pool_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes |
| | | 2 | resources | `ResourceSelector` (§5.3) |
| | | 3 | side | uint: `1 users`, `2 nodes` |
| | | 4 | parent | bytes, 16 (`QuotaPool` id of the same side); omitted = top-level pool of its side |
| | | 5 | members | `Selector` (§5.3) |
| | | 6 | guaranteed_ppm | uint, `0..1000000` |
| | | 7 | ceil_ppm | uint, `0..1000000`, `>= guaranteed_ppm` |
| | | 8 | weight | uint, `1..65535` (omitted = 1) |
| | | 9 | weight_mode | uint: `1 equal`, `2 by_group_rank`, `3 extension` |
| | | 10 | member_cap_bytes | uint, `0..2^63-1` per member per period |
| | | 11 | slack | uint: `1 lend` (default), `2 keep` |
| | | 12 | creator_key | bytes, 32; only together with field 13 (§5.2) |
| | | 13 | id_nonce | bytes, 16; only together with field 12 (§5.2) |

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

### 5.2. Resources, seats, groups, policies and pools (proposed, ADR-0032, ADR-0033)

Supplements entity types `7..11` above (sealed payloads and the parser live in
`spec/extsub/README.md`). No reference vectors exist for these entities yet; they will be added in
a separate commit once ADR-0032 and ADR-0033 are accepted.

- **Creator-derived ids.** `Resource`, `ResourcePolicy` and `QuotaPool` ids may be derived from their
  creator:

  ```text
  entity_id = BLAKE2b-256(L(label) ‖ lp(creator_key) ‖ lp(id_nonce))[0:16]
  label     = "resource-id" | "policy-id" | "pool-id"
  ```

  A `Put` carrying `creator_key` and `id_nonce` must satisfy the derivation for its `Entity.ID`
  (else `bad_body`). Because the id fixes the creator, `creator_key` is immutable without a separate
  rule. Ids created without these fields (by full-scope keys) are 16 random bytes and have no owner
  for `@own`.
- **`@own` scopes.** A key that holds `res:write@own`, `res:lease@own` or `res:policy@own` but not
  the unqualified scope passes step 3 of §6 only provisionally; after step 5 the op must satisfy the
  ownership condition, else `not_owner`:
  - `Resource`: the entity id derives from `creator_key = Author.Key` (fields 13/14 in the op itself
    or in a `Deps` op of the same entity);
  - `SeatLease`: the op carries fields `1..3`, and its `Deps` contain a valid `Resource` op of that
    `resource` carrying `creator_key = Author.Key` with a matching derivation;
  - `ResourcePolicy`, `QuotaPool`: the entity id derives from `creator_key = Author.Key`; field
    `resources` lists only `Resources` (no `Tags`, no `Kinds`), each with a creation op in `Deps` as
    for `SeatLease`.
  A full-scope key may set `creator_key` to another key (creating an entity owned by a delegate).
- **Deterministic `SeatLease` id:**

  ```text
  lease_id = BLAKE2b-256(L("seat-lease") ‖ lp(resource_id) ‖ u64(seat_idx) ‖ u64(lease_epoch))
  ```

  When a `Put` carries all three identity fields `(1, 2, 3)`, `Entity.ID` must equal `lease_id`
  (else `bad_body`). Partial `Put` updates (e.g. moving `state` to `cooldown`) still require
  `len(Entity.ID) == 32`.
- **Single-allocator rule.** If `Resource.allocator_node` is set, an authority issuer key may write
  `SeatLease` ops for that resource only if it belongs to `allocator_node`; admin and service keys
  holding `res:lease` remain authorized. Otherwise issuer keys may not write leases.
- **Sticky holder and cooldown (projection rule).** A seat's holder changes only through a higher
  `lease_epoch`. After the previous epoch moves to `state = 2 (cooldown)` or `3 (released)`:
  - `rebind_policy = 1 (never)`: no higher epoch is ever projected for that seat;
  - `rebind_policy = 2 (manual_only)`: a higher epoch is projected only if written by a key holding
    `res:write` (or `res:write@own` on its own resource) with `Deps` containing the previous epoch's
    `cooldown`/`released` op;
  - `rebind_policy = 3 (after_cooldown)`: a higher epoch is projected only when
    `now >= previous.cooldown_until` and its `Deps` contain that op.
- **Conflict resolution.** If two valid `active` leases exist for one `(resource, seat_idx)`, anchored
  leases (whose `Deps` include the winning `Resource` op, plus the previous epoch's
  `cooldown`/`released` op when `lease_epoch > 0`, with `Time > max(Deps.Time)`) beat unanchored
  ones regardless of HLC; within a class the smallest `(HLC of the creating op, op_hash)` wins. The
  loser is never compiled into `ClientView`, `DeviceCreds` or `NodeExtCreds` and raises
  `seat_conflict`.
- **Loans of `direct` seats (ADR-0032 §7).** Only if `Resource.loan.Enabled`. A loan epoch `e+1`
  (field 14 = `e`) is projected only if its `Deps` contain the op moving epoch `e` to `released`
  after `draining`, and it stops being compiled at `not_after`. The return epoch (holder = the holder
  of epoch `e`) is projected only when `now >= cooldown_until` of the loan epoch, which is at least
  `LoanParams.CooldownS` (or `ReclaimGapS` on an owner reclaim) after the loan epoch left `draining`.
  Loans are exempt from `min_dwell_sec` and `rebind_policy`; they never create two active holders.
  An epoch in `draining` is compiled without the seat in the holder's balancer (credentials kept
  until drained or expired).
- **Capacity.** For `capacity_mode = 1 (fixed)` and `2 (unknown)`, active leases with
  `seat_idx >= capacity` are not compiled (they are shed by the allocator, ADR-0032 §8).
- **`Group.kind`** is taken from the valid `Put` with the smallest order key (§4) that carries field
  2; later different values are kept in `State` but ignored by logic and reported by `meshctl explain`.
  A `User.groups` entry naming a `node` group (or a `Node.groups` entry naming a `user` group) is
  ignored.
- **Confidentiality.** Subscription URLs, upstream credentials and device profiles never appear in
  plaintext fields (`source_sealed`, `profile_sealed` are AEAD-sealed, `spec/extsub` §3.2).

### 5.3. Records of the resource layer (proposed, ADR-0032, ADR-0033)

A **tag** is text matching `[a-z0-9._:-]{1,64}`, conventionally `namespace:value`.

```go
type Selector struct {           // union of its parts; empty = matches nothing
    Users      [][]byte // 1, opt: user ids, sorted
    UserGroups [][]byte // 2, opt: 16-byte Group ids (kind user), sorted
    Nodes      [][]byte // 3, opt: node ids, sorted
    NodeGroups [][]byte // 4, opt: 16-byte Group ids (kind node), sorted
    Tags       []string // 5, opt: tags, sorted; match users and nodes carrying any of them
    All        uint8    // 6, opt: 1 all users, 2 all nodes, 3 both
}

type ResourceSelector struct {   // union of its parts; empty = matches nothing
    Resources [][]byte  // 1, opt: 16-byte Resource ids, sorted
    Tags      []string  // 2, opt: tags, sorted
    Kinds     []uint64  // 3, opt: Resource.kind values, sorted
}

type Period struct {
    Anchor uint64 // 1, req: Unix seconds of the start of some period
    Unit   uint8  // 2, req: 1 calendar_month (same day each month), 2 days (fixed length), 3 rolling window
    Days   uint32 // 3, opt: 1..366; req iff Unit is 2 or 3
}

type LendParams struct {         // ADR-0032 §7; gateway seats only
    Enabled     bool     // 1, opt: omitted = false
    To          Selector // 2, opt: borrowers
    OwnDegraded bool     // 3, opt: also lend to users whose cohort is flagged own_degraded
    IdleWindowS uint32   // 4, opt: default 7200
    IdleBytes   uint64   // 5, opt: default 1048576
    Return      uint8    // 6, opt: 1 immediate (default), 2 after_dwell
    DwellS      uint32   // 7, opt: required iff Return == 2
}

type TierParams struct {         // ADR-0032 §11; 0 or omitted = tier default, 0xFFFFFFFF = probe off
    PingS      uint32  // 1, opt
    ConnectS   uint32  // 2, opt
    PageS      uint32  // 3, opt
    HeavyS     uint32  // 4, opt
    BudgetBPH  uint64  // 5, opt: probe bytes per hour per seat
}

type MonitorParams struct {
    Profile uint8      // 1, opt: 1 standard, 2 frugal; omitted = automatic (ADR-0032 §11)
    T0      TierParams // 2, opt
    T1      TierParams // 3, opt
    Frugal  TierParams // 4, opt
}

type PacingParams struct {       // ADR-0033 §4.2; omitted fields take the defaults
    LoPPM       uint32 // 1, opt: default 700000
    TargetPPM   uint32 // 2, opt: default 750000
    HiPPM       uint32 // 3, opt: default 850000
    CapPPM      uint32 // 4, opt: default 950000; Lo <= Target <= Hi <= Cap <= 1000000
    Share       uint8  // 5, opt: 1 on (default), 2 off — surplus to the neediest (ADR-0033 §4.2)
    ShareBonusMaxPPM uint32 // 6, opt: default 50000, maximum cost bonus, needy consumers only
    BurstS      uint32 // 7, opt: default 1800, token-bucket burst window
    IntervalS   uint32 // 8, opt: default 900, evaluation interval
}

type LoanParams struct {         // ADR-0032 §7; direct seats only
    Enabled       bool   // 1, opt: omitted = false
    DrainTimeoutS uint32 // 2, opt: default 600
    CooldownS     uint32 // 3, opt: default 1800, rest after a loan before return
    ReclaimGapS   uint32 // 4, opt: default 300, rest when the owner reclaims
    MaxLoanS      uint32 // 5, opt: default 86400
    RecoveredS    uint32 // 6, opt: default 900, borrower's own paths healthy this long = need ended
}
```

Shrink keys (`ResourcePolicy.shrink_order`): `1 policy_priority_desc`, `2 beneficiary_is_owner_desc`,
`3 last_active_desc`, `4 lease_age_desc`, `5 group_rank_asc`, `6 usage_asc` (least-used first, for
`share`). The tie-break `lease_id asc` is
always appended. Unknown key values are ignored by logic.

Secrets never appear in plaintext in fields (CONTROL_PLANE §4.8): credentials are derived, keys are public, and external subscription sources/profiles are AEAD-sealed under `extsub_secret[g]`.

Actions and the scope each needs (CONTROL_PLANE §3.3):

| Entity | Put | Tombstone | Revoke |
|---|---|---|---|
| Network | `network:write` | — | — |
| Node | `nodes:write` | `nodes:write` | `nodes:revoke` |
| TransportProfile | `nodes:write` | `nodes:write` | — |
| User | `users:write` | `users:write` | — |
| Device | `users:write` | `users:write` | `users:write` |
| AwgLease | `awg:lease` | `awg:lease` | — |
| Resource *(proposed)* | `res:write` | `res:write` | `res:write` |
| SeatLease *(proposed)* | `res:lease` | `res:lease` | — |
| Group *(proposed)* | `users:write` | `users:write` | — |
| ResourcePolicy *(proposed)* | `res:policy` | `res:policy` | — |
| QuotaPool *(proposed)* | `res:policy` | `res:policy` | — |

Each `res:*` scope may instead be held with the qualifier `@own` (`res:write@own`, …), which limits
it to entities the author owns (§5.2). New fields `User.groups`/`User.tags` need `users:write`,
`Node.groups` needs `nodes:write`, like the other fields of their entity.

"—", `SetAdd`, `SetRemove` and unknown entity types are `unsupported_body`.

## 6. Validation (CONTROL_PLANE §4.7 for v0)

Input: the chain (a valid AUM path from Genesis to its head, `core/chain`), the set of decoded ops
(deduplicated by `op_hash`), and `now` (HLC, the recipient's clock). Which copies enter the set is
decided by the storage rule of `spec/proto/authority/README.md` §4.1 (decode, network, author
signature under a key from any known AUM); everything below is evaluation and never removes an op
from the set. Each op copy gets the status of the **first** failing check strictly in the order `0`, `1-2a`..`1-2f`,
`3` (`unsupported_body` before `no_scope`), `4`, `5`, `6`, `7`, `8`, else `ok`; an op (`op_hash`) is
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
   the scope → `no_scope` (a key holding only the `@own` variant of the scope passes here and is
   checked at step 8).
4. `PrevByAuthor` names an op present in the set whose `Author` differs or whose `Seq ≠ Seq − 1`
   → `bad_prev`. A missing previous op is not an error (slices of the log, CONTROL_PLANE §8.4).
5. A `Deps` element is not in the set or is not valid → `missing_deps`.
6. `Time.physical > now.physical + Δ`, Δ = 300 000 ms → `future` (applied once `now` catches up;
   the HLC of the recipient is not advanced by it).
7. Body, else `bad_body`: `Put` has non-empty `Fields`; `Tombstone` and `Revoke` have none; a Network
   entity id equals `Network`; an `AwgLease` entity id is 32 bytes (and equals `lease_id` when
   fields `1..4` are all present); `Resource`, `Group`, `ResourcePolicy` and `QuotaPool` entity ids
   are 16 bytes, and creator fields satisfy the derivation of §5.2 when present (each only with its
   pair); a `Resource` has `source_sealed` length `>= 40`, `pool_seats` only with `owner_user`,
   `refresh_sec` in `900..86400` when present; a `SeatLease` entity id is 32 bytes (and equals
   `lease_id` when fields `1..3` are all present; `profile_sealed` requires `secret_gen` and length
   `>= 40`; `slot` present iff `holder_kind == 1`); a `QuotaPool` has `ceil_ppm >= guaranteed_ppm`
   when both are in the op; `User` field 4 only with field 3, `Device` field 8 only with field 6;
   known fields have the types and constraints of §5 and §5.3.
8. Ownership (only for authors whose scope is `@own`-qualified, §5.2) → `not_owner`.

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
Every order must give `expect.state`. Reference vectors for proposed entities `7..11` and fields
`User.groups`, `User.tags`, `Node.groups` (ADR-0032, ADR-0033) are not yet generated and will be
added in a separate commit after the ADRs are accepted.

```sh
python3 -I spec/vectors/oplog/gen_reference.py          # rewrite spec/vectors/oplog/*.json
python3 -I spec/vectors/oplog/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/oplog/read_reference.py         # exit 1 if any case does not re-verify
```

## 9. Open points (v0-draft)

- Forward-removed keys can still sign ops with an old `TrustHead`; closing this needs author chains
  across incarnations or a TrustHead freshness rule (CONTROL_PLANE §4.7 step 2).
- `SetAdd` / `SetRemove` for convenience sets (tags, groups) are reserved; v0 sets them whole by `Put`.
- Whole-value lists (`User.groups`, `User.tags`, `Node.groups`, selectors) lose concurrent edits to the
  same list until `SetAdd` / `SetRemove` exist (ADR-0033).
- Field `status` of Node and Device (CONTROL_PLANE §4.6) is replaced by `Revoke` for now.
- The digest is not yet bound to a chain head; a `Checkpoint` (§4.9) will carry `cut` + digest.
