# Config log `Op` record and single-author merge (spec v0-draft)

> **Status: v0-draft** (2026-12-15). Byte definition of the `Op` record of
> `docs/CONTROL_PLANE.md` §4.3 and of the merge rules §4.5 for single-author operation (ADR-0027).
> Until volunteer migration this format may change without a new ADR (`spec/CHANGELOG.md`). When
> text and vectors disagree, the vectors win and the text is fixed.
>
> Defined by: CONTROL_PLANE §4.3-4.7, ADR-0003, ADR-0016 (canonical CBOR), ADR-0017/0021
> (signature-free identity, `key_id`, domain-separated signatures), ADR-0018 (AWG leases),
> ADR-0027 (implementation order), ADR-0030 (device slots, public transport params, `AwgLease`),
> ADR-0032 and ADR-0033 (`Resource`, `SeatLease`, `Group`, `ResourcePolicy`, `QuotaPool`, scopes
> `res:*` with `@own`, the seat projection).
> Vectors: `spec/vectors/oplog/`. Implementation: `core/oplog`.

## 1. Scope

The record layout is the **final** one: every field of CONTROL_PLANE §4.3 has its number, including
the ones that are not used yet. What is implemented now (ADR-0027, left column):

- authors are chain keys (`SignerID.Key` = `key_id`, ADR-0021); `Incarnation` is carried and is part
  of the author, but no incarnation logic exists;
- actions `Put`, `Tombstone`, `Revoke`; entities `Network`, `Node`, `TransportProfile`, `User`,
  `Device`, `AwgLease`, `AuthorityList` (§5.5) and the resource layer `Resource`, `SeatLease`, `Group`, `ResourcePolicy`,
  `QuotaPool` (§5, §5.2, §5.3), scopes `res:*` with the `@own` qualifier (§6 step 8);
- state = pure function `(chain, set of ops, now)`; merge by LWW over `(HLC, Author, op_hash)` plus a
  monotonic revoked set (§7); property: any delivery order and any duplicates give one state digest;
- the seat projection (§5.4): at most one current epoch per seat, a pure function of the same inputs.

Authorities write ops (`AwgLease`, and `SeatLease` for resources whose `allocator_node` they are)
with their own **issuer key**, which is a chain key like any other author
(`spec/proto/authority/README.md` §2.4), so no separate author kind is needed.

Not yet (the format allows them; an op using them is stored and reported `unsupported_*`, §6):
`Delegation` (session keys), `SetAdd` / `SetRemove`, other entity types (Plan, Policy, Tactic,
Invite, Secret, PinnedCredential, Checkpoint), authors that are `Node.sign_key`s, equivocation alarms, incarnations, `Reassert`, checkpoints and compaction,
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
                 //         | 12 AuthorityList (ADR-0042); 7..11: ADR-0032, ADR-0033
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
During authority sync, merged and normalised AUM signature sets are re-forwarded through the pull
flow described in `spec/proto/authority/README.md` §7.1; fork selection remains the rule in
`CONTROL_PLANE.md` §3.6.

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
| | | 11 | groups | [bytes 16], sorted; `Group` ids of kind `node` *(ADR-0033)* |
| | | 12 | exit_trust | uint, `0..100`: how legitimate the exit IP looks (ADR-0032 §10); omitted = unknown |
| 3 TransportProfile | 1..32 bytes | 1 | protocol | text, non-empty (names of `creds/protocols`) |
| | | 2 | params | map text -> text / bytes / uint / bool |
| 4 User | 1..32 bytes | 1 | display_name | text |
| | | 2 | status | uint 1 active, 2 suspended |
| | | 3 | cred_gen | uint, `0..2^63-1` (global user generation `c`, CONTROL_PLANE §5.2) |
| | | 4 | cred_grace | uint, `0..2^63-1` seconds: `c_grace` of the change to field 3; only in a `Put` that also carries field 3 |
| | | 5 | groups | [bytes 16], sorted; `Group` ids of kind `user` *(ADR-0033)* |
| | | 6 | tags | [text], sorted, each a tag (§5.3) *(ADR-0033)* |
| | | 7 | creator_key | bytes, 32 (`key_id`); only together with field 8 (§5.2, ADR-0041 addendum) |
| | | 8 | id_nonce | bytes, 16; only together with field 7 (§5.2, ADR-0041 addendum) |
| 5 Device | device_id, 1..32 bytes | 1 | user | bytes 1..32, a User entity id |
| | | 2 | box_key | bytes, 32 (X25519, recipient of sealed device creds; omitted for `manual = true` slots) |
| | | 3 | kind | uint 1 android, 2 windows, 3 linux, 4 openwrt |
| | | 4 | label | text |
| | | 5 | slot | uint, `0..2^63-1` (device slot index `d`, ADR-0030) |
| | | 6 | slot_gen | uint, `0..2^63-1` (per-slot rotation counter `c_d`, ADR-0030) |
| | | 7 | manual | bool (`true` for third-party-client / raw-config slots; `false` or omitted for native client) |
| | | 8 | slot_grace | uint, `0..2^63-1` seconds: `c_d_grace` of the change to field 6; only in a `Put` that also carries field 6 |
| | | 9 | creator_key | bytes, 32 (`key_id`); only together with field 10 (§5.2, ADR-0041 addendum) |
| | | 10 | id_nonce | bytes, 16; only together with field 9 (§5.2, ADR-0041 addendum) |
| 6 AwgLease | lease_id, 32 bytes | 1 | node | bytes, 32 (`node_id`) |
| | | 2 | uid | bytes, 16 (`uid_N`, never `user_id`) |
| | | 3 | slot | uint, `0..2^63-1` (device slot index `d`) |
| | | 4 | slot_gen | uint, `0..2^63-1` (per-slot rotation counter `c_d`) |
| | | 5 | ipv4 | bytes, 4 (pinned IPv4 inside the node's `/16` AWG pool, ADR-0018) |
| 7 Resource *(ADR-0032)* | resource_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes, sanitized non-secret name |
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
| | | 18 | expire_at | uint, `0..2^63-1`, Unix seconds (operator expiry) |
| | | 19 | coherence | uint: `1 none`, `2 country`, `3 asn` |
| | | 20 | home_cohort | text matching `[A-Z]{2}(/AS[1-9][0-9]{0,9})?`: `CC` or `CC/AS<n>` (ISO 3166-1 alpha-2, ASN); omitted = majority of current holders |
| | | 21 | rebind_policy | uint: `1 never`, `2 manual_only`, `3 after_cooldown`; omitted = `3` |
| | | 22 | cooldown_sec | uint, `0..2^63-1`: hold before a seat's next epoch; omitted = 0 |
| | | 23 | min_dwell_sec | uint, `0..2^63-1`: minimum life of an assignment; omitted = 604800 for `direct`, 0 for `gateway` |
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
| | | 34 | max_sources_per_period | uint, `0..65535`: per-seat source budget (§5.4, ADR-0032 third round); omitted = 2 |
| | | 35 | source_period_sec | uint, `1..2^63-1`: window of the source budget; omitted = 2592000 (30 days) |
| 8 SeatLease *(ADR-0032)* | lease_id, 32 bytes (§5.2) | 1 | resource | bytes, 16 (`Resource` entity id) |
| | | 2 | seat_idx | uint, `0..65534` |
| | | 3 | lease_epoch | uint, `0..2^63-1`: monotonic per `(resource, seat_idx)` |
| | | 4 | holder_kind | uint: `1 device`, `2 node` |
| | | 5 | holder_id | bytes, 1..32 (`device_id` or 32-byte `node_id`) |
| | | 6 | slot | uint, `0..2^63-1` (`Device.slot`); present iff `holder_kind == 1` |
| | | 7 | state | uint: `1 active`, `2 cooldown`, `3 released`, `4 draining` (loan protocol, ADR-0032 §7) |
| | | 8 | cooldown_until | uint, `0..2^63-1` (HLC): no next epoch for this seat before it |
| | | 9 | profile_sealed | bytes, `>= 40`: AEAD ciphertext of `DeviceProfile` under `extsub_secret[secret_gen]` (`spec/extsub` §4.2) |
| | | 10 | secret_gen | uint, `0..2^63-1`; present iff field 9 is present |
| | | 11 | beneficiary | bytes, 16 (`user_id` whose seat this is); omitted = network pool |
| | | 12 | source_gen | uint, `0..2^63-1`: `Resource.source_gen` the profile was derived for |
| | | 13 | not_after | uint, `0..2^63-1`, Unix seconds: temporary assignment ends at this time |
| | | 14 | loan_of_epoch | uint, `0..2^63-1`: present iff this epoch is a loan; the owner's epoch it returns to |
| 9 Group *(ADR-0033)* | group_id, 16 bytes | 1 | name | text, 1..64 bytes |
| | | 2 | kind | uint: `1 user`, `2 node`; first-writer by op order (§5.2) |
| | | 3 | rank | uint, `0..65535`: ordering key (shrink order, `by_group_rank` weights) |
| | | 4 | tags | [text], sorted, each a tag (§5.3) |
| 10 ResourcePolicy *(ADR-0033)* | policy_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes |
| | | 2 | resources | `ResourceSelector` (§5.3) |
| | | 3 | subjects | `Selector` (§5.3) |
| | | 4 | role | uint: `1 beneficiary`, `2 borrower`, `3 holder_candidate` |
| | | 5 | effect | uint: `1 allow`, `2 deny` |
| | | 6 | priority | uint, `0..65535` |
| | | 7 | max_seats | uint, `1..65535`, per subject |
| | | 8 | classes | [text], sorted, each non-empty; whole-value set of allowed traffic classes |
| | | 9 | shrink_order | [uint], each `1..255` (shrink key, §5.3), no duplicates, in priority order |
| | | 10 | lend | `LendParams` (§5.3) |
| | | 11 | not_after | uint, `0..2^63-1`, Unix seconds |
| | | 12 | creator_key | bytes, 32; only together with field 13 (§5.2) |
| | | 13 | id_nonce | bytes, 16; only together with field 12 (§5.2) |
| 11 QuotaPool *(ADR-0033)* | pool_id, 16 bytes (§5.2) | 1 | label | text, 1..64 bytes |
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
| 12 AuthorityList *(ADR-0042)* | `= Network` (network_id) | 1 | entries | [`AuthorityEntry`] (§5.5), 1..32, sorted by node_id |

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
credentials, slots or tokens (`bad_length` at derivation, reported by `meshctl explain`). A `User`/
`Device` id created with `creator_key`/`id_nonce` (§5.2, `users:create`) is likewise 16 bytes (the
creator derivation is truncated to 16 bytes), so it needs no special case here.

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

### 5.2. Resources, seats, groups, policies and pools (ADR-0032, ADR-0033)

Supplements entity types `7..11` above (sealed payloads and the parser live in
`spec/extsub/README.md`). The checks named here run at §6 steps 7 and 8; the seat rules run in the
projection of §5.4.

- **Creator-derived ids.** `Resource`, `ResourcePolicy`, `QuotaPool`, `User` and `Device` ids may be
  derived from their creator:

  ```text
  entity_id = BLAKE2b-256(L(label) ‖ lp(creator_key) ‖ lp(id_nonce))[0:16]
  label     = "resource-id" | "policy-id" | "pool-id" | "user-id" | "device-id"
  ```

  A `Put` carrying `creator_key` and `id_nonce` (`Resource` fields 13/14, `ResourcePolicy` and
  `QuotaPool` fields 12/13, `User` fields 7/8, `Device` fields 9/10) must carry both and satisfy the
  derivation for its `Entity.ID` (§6 step 7, else `bad_body`). Because the id fixes the creator,
  `creator_key` is immutable without a separate rule. Ids created without these fields (by
  full-scope keys) are 16 random bytes and have no owner for `@own` or `users:create` (§6 step 8c);
  `meshctl` keeps creating plain random `User`/`Device` ids for people, as before (§5 "`user_id`
  length"). `creator_key`/`id_nonce` on `User`/`Device` exist only to support the `users:create`
  scope below and carry no meaning for keys holding full `users:write`.
- **`@own` scopes.** A key that holds `res:write@own`, `res:lease@own` or `res:policy@own` but not
  the unqualified scope passes §6 step 3 provisionally and must then pass the ownership check of §6
  step 8a (`not_owner`). A full-scope key may set `creator_key` to another key (creating an entity
  owned by a delegate).
- **`users:create` scope (ADR-0041 addendum).** A key that holds `users:create` but not
  `users:write` passes §6 step 3 for `(User, Put)` and `(Device, Put)` only (every other
  `User`/`Device`/`Group` action — `Tombstone`, `Revoke`, `Group` of any action — still needs
  `users:write` and is `no_scope` otherwise) and must then pass the creation check of §6 step 8c
  (`not_creator`): the op must carry `creator_key = Author.Key` and `id_nonce` (so `Entity.ID` is
  self-derived, checked already at step 7e), and for `Device` the op's `Deps` must also contain a
  `Put` of the named `User` (field 1) that itself carries `creator_key = Author.Key`. This lets the
  key create a new `User` and enroll its first `Device` in one logical step (two ops, linked by
  `Deps`, §6 step 5), signing nothing else: no edit or tombstone of a `User`/`Device` it did not
  create itself, no device revocation, no `Group` of any kind. Like `res:write@own` elsewhere in
  this scope family, a `users:create` key can still re-`Put` a `User`/`Device` id it created earlier
  (the derivation only proves it created *that* id, not that this is the first `Put` of it); that is
  the scope's documented boundary, not a defect — it can amend only what it created, nothing it did
  not create.
- **Deterministic `SeatLease` id:**

  ```text
  lease_id = BLAKE2b-256(L("seat-lease") ‖ lp(resource_id) ‖ u64(seat_idx) ‖ u64(lease_epoch))
  ```

  When a `Put` carries all three identity fields `(1, 2, 3)`, `Entity.ID` must equal `lease_id`
  (else `bad_body`). Partial `Put` updates (e.g. moving `state` to `cooldown`) still require
  `len(Entity.ID) == 32`. A `Put` that assigns a holder (fields 4 and 5) always carries the identity
  fields and the state (fields 1, 2, 3, 7), so every assignment names its seat and epoch.
- **Single-allocator rule.** An **authority issuer key** is a chain key whose `KeyDef` at the op's
  `TrustHead` has `Role = 4 service` and `Label = "authority " ‖ hex(node_id)` (64 lowercase hex
  digits, `spec/proto/authority/README.md` §2.4); that `node_id` is the key's node. An issuer key
  that holds `res:lease` may write a `SeatLease` op only for a resource whose `allocator_node` names
  its node, shown by a `Resource` op in the lease op's `Deps` (§6 step 8b, `not_allocator`); without
  such an op it cannot write leases at all. Admin and service keys that are not issuer keys
  (including the hosted admin service key, ADR-0033 §5) are not limited by this rule. The check is
  local to the op: an authority demoted from `allocator_node` keeps the ability to write leases that
  cite the older `Resource` op until its issuer key loses `res:lease` (`UpdateKey`); such leases
  compete in the projection like any other (§5.4) and a demotion is therefore followed by the
  `UpdateKey`.
- **`Group.kind`** is taken from the valid `Put` with the smallest order key (§4) that carries field
  2; later different values are kept in `State` but ignored by logic and reported by `meshctl explain`.
  A `User.groups` entry naming a `node` group (or a `Node.groups` entry naming a `user` group) is
  ignored.
- **Confidentiality.** Subscription URLs, upstream credentials and device profiles never appear in
  plaintext fields (`source_sealed`, `profile_sealed` are AEAD-sealed, `spec/extsub` §3.2).

### 5.3. Records of the resource layer (ADR-0032, ADR-0033)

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

**Record checks** (§6 step 7c). Every record above is a CBOR map with unsigned integer keys; unknown
keys are ignored; a field absent from the record takes its default. A known field must have the
listed type and range: `[]byte` lists are arrays of byte strings, strictly ascending bytewise, with
the lengths given (`Users`, `Nodes` 1..32 bytes; `UserGroups`, `NodeGroups`, `Resources` 16 bytes);
`Tags` are arrays of tags (`[a-z0-9._:-]{1,64}`), strictly ascending; `Kinds` an array of uints,
strictly ascending; `bool` fields are CBOR booleans; `uint8` and `uint32` fields fit their width,
`uint64` fields are `0..2^63-1`; `Selector.All` is `1..3`. Further:

- `Period`: `Anchor` and `Unit` present; `Unit` `1..3`; `Days` `1..366`, present iff `Unit` is 2 or 3;
- `LendParams`: `To` a valid `Selector`; `Return` `1..2`; `DwellS` present iff `Return = 2`;
- `MonitorParams`: `Profile` `1..2`; `T0`, `T1`, `Frugal` valid `TierParams`;
- `PacingParams`: `LoPPM`, `TargetPPM`, `HiPPM`, `CapPPM`, `ShareBonusMaxPPM` `0..1000000`, and with
  omitted values replaced by their defaults `Lo ≤ Target ≤ Hi ≤ Cap`; `Share` `1..2`;
  `BurstS`, `IntervalS` `1..2^32-1`;
- `LoanParams`: no constraint beyond the types.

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
| User | `users:write`¹ | `users:write` | — |
| Device | `users:write`¹ | `users:write` | `users:write` |
| AwgLease | `awg:lease` | `awg:lease` | — |
| Resource | `res:write` | `res:write` | `res:write` |
| SeatLease | `res:lease` | `res:lease` | — |
| Group | `users:write` | `users:write` | — |
| ResourcePolicy | `res:policy` | `res:policy` | — |
| QuotaPool | `res:policy` | `res:policy` | — |

Each `res:*` scope may instead be held with the qualifier `@own` (`res:write@own`, …), which limits
it to entities the author owns (§5.2, §6 step 8a). New fields `User.groups`/`User.tags` need `users:write`,
`Node.groups` needs `nodes:write`, like the other fields of their entity.

¹ `Put` of a `User` or `Device` may instead be authorized by the narrower scope `users:create`
(§5.2, §6 step 8c, ADR-0041 addendum): create-only, self-owned, no `Tombstone`/`Revoke` and no
`Group` of any kind.

"—", `SetAdd`, `SetRemove` and unknown entity types are `unsupported_body`.

### 5.4. Seat projection (ADR-0032 §5, §7, §8 and third round)

The **seat projection** decides, for every seat `(resource_id, seat_idx)`, the one current epoch and
its holder. Authorities, the bundle compiler and `meshctl explain` use it; credentials are compiled
only for a seat whose current epoch is `Compiled` (below), so a seat never has two holders. It is a
pure function of `(chain, set of op copies, now)`: it reads the valid ops (§6), their `Time`, `Deps`
and authors, and `State` (§7). Every time comparison uses op HLCs, `phys(t) = t >> 16` (ms), except
`not_after`, which is compared with `now`. Arithmetic is on unbounded integers (an implementation
with fixed-width integers saturates instead of wrapping). Any delivery order and any duplicates give
the same projection bytes.

**Definitions.**

- **Resource parameters** of `r`: the visible fields of entity `(7, r)` in `State`, with the
  defaults of §5 for omitted fields: `delivery` 1, `rebind_policy` 3, `cooldown_sec` 0,
  `min_dwell_sec` 604800 if `delivery = 2` else 0, `loan` disabled, `max_sources_per_period` 2,
  `source_period_sec` 2592000. Omitted `capacity_mode` means `2 unknown`; omitted `capacity` means 4
  for `unknown` and 0 for `fixed`.
- `r` **has seats** if `(7, r)` exists in `State` and its visible `kind` is `1 ext_sub`.
- An **assignment** is a valid `Put` of a `SeatLease` that carries field 4 (so also 1, 2, 3, 5 and 7,
  §6 step 7d) and whose resource (field 1) has seats. Its seat is `(field 1, field 2)`, its epoch
  field 3, its **holder** the tuple `(field 4, field 5, field 6 or none)`.
- An **epoch** is a `SeatLease` entity that has at least one assignment. Its **holder op** `h(E)` is
  the smallest of its assignments in the conflict order below; the epoch's holder, `Time` and
  `Deps` are those of `h(E)`. Its **state** is the visible field 7 of `(8, E)` in `State`, or
  `3 released` if the entity does not exist or field 7 is not visible; its `cooldown_until` is the
  visible field 8, else 0.
- A **release op** of epoch `E` is a valid `Put` of entity `E` that carries field 7 with value
  `2 cooldown` or `3 released`. Epoch `E` is **linked** to epoch `P` of the same seat (`P ≠ E`) if
  `Deps` of `h(E)` contain a release op of `P`; `link(E, P)` is then the one with the greatest order
  key (§4) among them. An epoch linked to no epoch of its seat is a **root**.
- `h(E)` is **anchored** if its `Deps` contain a valid `Put` of `(7, r)` carrying field 3 and its
  `Time` is greater than the `Time` of every op in its `Deps` (a linked epoch also has its link op
  there). Any creation op of the resource counts, not only the current winner, so a later edit of
  the resource does not change the outcome of past conflicts.
- **Conflict order** of assignments (and of epochs by their holder ops): anchored before unanchored,
  then smaller `Time`, then smaller `op_hash` (bytewise), then smaller holder (`holder_kind`
  numeric, `holder_id` bytewise, absent `slot` before any `slot`, `slot` numeric). The smallest
  wins. This is the order of `AwgLease` conflicts (§5.1) with the holder as the final key.
- The holder of epoch `E` is **gone** if, for `holder_kind = 1`, the entity `(5, holder_id)` does not
  exist in `State` (revoked or tombstoned) or its visible `slot` differs from the lease `slot`; for
  `holder_kind = 2`, the entity `(2, holder_id)` does not exist.

**Algorithm**, for every seat that has at least one epoch, in this order:

1. **Assignments of one epoch.** Every assignment of an epoch `E` other than `h(E)` whose holder
   differs from the holder of `h(E)` raises `seat_conflict` (with its own `op_hash`). Assignments
   with the same holder are repetitions and raise nothing.
2. **Root.** If the seat has no root, it has no current epoch and every epoch raises
   `seat_conflict` (with `op_hash` of `h(E)`). Otherwise the root epoch that is smallest in the
   conflict order becomes the current epoch `cur`; the chain is `[cur]`; every other root raises
   `seat_conflict`.
3. **Successors.** While the state of `cur` is `2 cooldown` or `3 released`: let `N` be the
   undecided epochs linked to `cur` (an epoch is **decided** once it joins the chain or raises an
   alarm in steps 2–3). For each `n ∈ N` (`L = link(n, cur)`), the checks
   below run in this order; the first failing one gives the alarm of `n` and removes it from `N`:
   a. `epoch(n) > epoch(cur)`, else `seat_rebind_blocked`;
   b. loans (ADR-0032 §7). `n` is a **return** if `h(cur)` carries field 14 `loan_of_epoch`: then
      the holder of `n` must equal the holder of the chain epoch before `cur` (none: blocked), else
      `seat_rebind_blocked`. `n` is a **loan** if `h(n)` carries field 14: then `loan.Enabled` must
      be true, `h(cur)` must not carry field 14, field 14 of `h(n)` must equal `epoch(cur)` and `L` must
      set state `3 released`, else `seat_rebind_blocked`;
   c. rebind policy, skipped for a loan or a return: `1 never` → `seat_rebind_blocked`;
      `2 manual_only` → the author of `h(n)` must hold `res:write` at its `TrustHead`, or hold
      `res:write@own` while the visible `creator_key` (field 13) of `(7, r)` equals its key, else
      `seat_rebind_blocked`; `3 after_cooldown` → no condition beyond step d;
   d. cooldown: `Time(h(n)) ≥ cooldown_until(cur)`, and, unless `n` is a loan or a return,
      `phys(Time(h(n))) ≥ phys(Time(L)) + 1000 · cooldown_sec`, else `seat_rebind_blocked`;
   e. minimum dwell, skipped for a loan or a return and when the holder of `cur` is gone:
      `phys(Time(h(n))) ≥ phys(Time(h(cur))) + 1000 · min_dwell_sec`, else `seat_rebind_blocked`;
   f. source budget, skipped when the holder of `cur` is gone: let `k` be the number of chain epochs
      other than the first whose `phys(Time)` is greater than
      `phys(Time(h(n))) − 1000 · source_period_sec`; if `k ≥ max_sources_per_period`, then
      `seat_source_budget`.

   If `N` is empty, the walk ends. Otherwise the epoch of `N` that is smallest in the conflict
   order is appended to the chain and becomes `cur`; every other epoch of `N` raises
   `seat_conflict`.
4. **Leftovers.** Every undecided epoch of the seat raises `seat_rebind_blocked` if it is linked to `cur` (a successor written while `cur` is
   `active` or `draining`, e.g. after an aborted loan), else `seat_conflict` (a descendant of an
   epoch that lost).

Every new epoch is a new source for the provider (the synthetic `x-hwid` includes `lease_epoch`,
`spec/extsub` §4.2), so step 3f counts every epoch after the first, loans and returns included; a
loan and its return use two of the default two sources per 30 days. Revocation of the holder lifts
`min_dwell_sec` and the source budget but not `rebind_policy` or the cooldown.

**Output.** For each seat with a current epoch, a `SeatView`; `Compiled` is true iff the state of
`cur` is `1 active` or `4 draining`, the holder is not gone, the resource `status` is omitted or
`1 active`, the seat is not shed (`capacity_mode` `1 fixed` or `2 unknown` and
`seat_idx ≥ capacity`), and the visible `not_after` of `cur` (field 13), if any, is greater than
`floor(phys(now) / 1000)`. A seat whose current epoch is not `Compiled` has no holder: its
credentials are not compiled into `ClientView`, `DeviceCreds` or `NodeExtCreds`. An epoch in
`draining` is compiled without the seat in the holder's balancer (credentials kept until drained or
expired). Alarms are listed per op.

```go
type SeatProjection struct {
    Network []byte      // 1, req: 32 bytes
    Seats   []SeatView  // 2, req (may be []): sorted by (Resource bytewise, SeatIdx)
    Alarms  []SeatAlarm // 3, opt: sorted by (Resource, SeatIdx, Code bytewise, Op bytewise)
}

type SeatView struct {
    Resource []byte  // 1, req: 16 bytes
    SeatIdx  uint64  // 2, req
    Epoch    uint64  // 3, req: lease_epoch of the current epoch
    LeaseID  []byte  // 4, req: 32 bytes, its entity id
    HolderOp []byte  // 5, req: 32 bytes, op_hash of h(cur)
    State    uint8   // 6, req: state of cur (1..4)
    Holder   []any   // 7, req: [holder_kind, holder_id] or [holder_kind, holder_id, slot]
    Compiled bool    // 8, req
    Sources  uint64  // 9, req: chain epochs after the first (the budget count k at the end of the walk,
                     //         counted against the last epoch's Time)
}

type SeatAlarm struct { // a CBOR array, not a map
    _        struct{} `cbor:",toarray"`
    Resource []byte  // 16 bytes
    SeatIdx  uint64
    Code     string  // "seat_conflict" | "seat_rebind_blocked" | "seat_source_budget"
    Op       []byte  // 32 bytes: op_hash of the assignment concerned
}

projection_digest = BLAKE2b-256(canonical CBOR of SeatProjection)
```

`Sources` at the end of the walk is `k` computed as in step 3f with `n = cur` (the epochs other than
the first whose `phys(Time)` is greater than `phys(Time(h(cur))) − 1000 · source_period_sec`).

### 5.5. `AuthorityList` (entity 12, ADR-0042)

One per network, `Entity.ID = network_id`. Only `Put` is defined; writing it needs the scope
`network:write`. Field `1 entries` is one whole-value LWW register, never merged per entry:

```go
entries []AuthorityEntry   // 1..32, strictly ascending by NodeID

type AuthorityEntry struct {
    NodeID  []byte         // 1, req: 32 bytes
    SignKey []byte         // 2, req: 32 bytes, Ed25519 Node.sign_key (TLS pin)
    URLs    []AuthorityURL // 3, req: 1..4, strictly ascending by url (bytewise)
}

type AuthorityURL struct {
    URL    string          // 1, req: at most 256 bytes, form below
    WebPKI bool            // 2, opt: CA-verified TLS replaces the key pin on this URL
}
```

`url` is `https://` host [`:` port] path: host is a bracketed IPv6 literal (`[0-9A-Fa-f:.]+` inside
brackets) or a non-empty run of `[A-Za-z0-9.-]`; port is `1..65535` without leading zeros; path is
zero or more `/segment`, each segment a non-empty run of `[A-Za-z0-9._~-]` other than `.` and `..`.
No trailing `/`, userinfo, query, fragment or percent-encoding. The path is the authority's secret
base path (`spec/proto/authority/README.md` §2.6). The order of entries carries no priority. Unknown
keys of both records are preserved and ignored. Any violation is `bad_body` (§6 step 7), so an empty
list is invalid. Delivery and recipient rules: `spec/proto/authority/README.md` §4.8.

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
3. `(Entity.Type, Action)` not in the table of §5 (`AuthorityList` defines only `Put`, scope `network:write`) → `unsupported_body`; the key at `TrustHead` holds
   neither the scope nor, for a `res:*` scope, its `@own` variant, nor, for `(User, Put)` or
   `(Device, Put)`, `users:create` → `no_scope`. A key holding only the `@own` variant passes here
   and is checked at step 8a; a key holding only `users:create` passes here and is checked at step 8c.
4. `PrevByAuthor` names an op present in the set whose `Author` differs or whose `Seq ≠ Seq − 1`
   → `bad_prev`. A missing previous op is not an error (slices of the log, CONTROL_PLANE §8.4).
5. A `Deps` element is not in the set or is not valid → `missing_deps`.
6. `Time.physical > now.physical + Δ`, Δ = 300 000 ms → `future` (applied once `now` catches up;
   the HLC of the recipient is not advanced by it).
7. Body, else `bad_body`. The sub-steps run in this order (all give `bad_body`):
   a. shape: a `Put` has non-empty `Fields`; `Tombstone` and `Revoke` have none;
   b. entity id: a `Network` id and an `AuthorityList` id equal `Network`; `AwgLease` and `SeatLease` ids are 32 bytes;
      `Resource`, `Group`, `ResourcePolicy` and `QuotaPool` ids are 16 bytes;
   c. fields: each known field of the entity (§5) has its type and range, records per §5.3, lists
      strictly ascending where §5 says sorted; `Resource.source_sealed` and
      `SeatLease.profile_sealed` at least 40 bytes; tags match `[a-z0-9._:-]{1,64}`; unknown field
      ids are not checked; an `AuthorityList` `Put` carries field 1 valid per §5.5 and the op has no
      `Deps`;
   d. combinations inside the op: `User` field 4 only with 3; `Device` field 8 only with 6;
      `Resource` field 12 only with 11, fields 13 and 14 only together, field 10 not with field 9
      = 3, field 26 not with field 4 = 2; `SeatLease` fields 4 and 5 only together and only with
      fields 1, 2, 3 and 7, field 6 present iff field 4 is present and equals 1, fields 9 and 10
      only together, field 14 only with field 3 and less than it, field 5 32 bytes when field 4 = 2;
      `ResourcePolicy` and `QuotaPool` fields 12 and 13 only together; `QuotaPool` field 7 ≥ field 6
      when both are present;
   e. derived ids: an `AwgLease` id equals `lease_id` of §5 when fields `1..4` are all present; a
      `SeatLease` id equals `lease_id` of §5.2 when fields `1..3` are all present; a `Resource`,
      `ResourcePolicy`, `QuotaPool`, `User` or `Device` id equals the creator derivation of §5.2 when
      its creator fields are present.
8. Authorization by content, in this order:
   a. **ownership**, only when the key holds the `@own` variant of the needed scope and not the scope
      itself → else `not_owner`. The **creation op** of entity `X` for this op is the op itself or a
      `Put` of `X` among its `Deps`, carrying the creator field (`Resource` 13, `ResourcePolicy` and
      `QuotaPool` 12); the **identity** of a `SeatLease` op is fields 1..3 of the op itself or of a
      `Put` of the same entity among its `Deps`:
      - `Resource`: some creation op of the entity has `creator_key = Author.Key`;
      - `SeatLease`: the op has an identity, and its `Deps` contain a `Put` of `(7, resource)`
        carrying `creator_key = Author.Key`;
      - `ResourcePolicy`, `QuotaPool`: some creation op of the entity has
        `creator_key = Author.Key`; and if the op carries field 2 (`resources`), that selector has
        no `Tags` and no `Kinds`, and for every id in `Resources` the `Deps` contain a `Put` of
        `(7, id)` carrying `creator_key = Author.Key`.
   b. **allocator**, only for `SeatLease` ops whose author is an authority issuer key (§5.2) → else
      `not_allocator`: the op has an identity (as in 8a) and its `Deps` contain a `Put` of
      `(7, resource)` carrying `allocator_node` (field 24) equal to the issuer key's node.
   c. **creation**, only for `(User, Put)` and `(Device, Put)` ops whose author holds `users:create`
      and not `users:write` (§5.2, ADR-0041 addendum) → else `not_creator`: the op itself carries
      `creator_key = Author.Key` and `id_nonce` (so `Entity.ID` matches the derivation of §5.2,
      already checked at step 7e; an op missing `creator_key` fails here, not silently as `bad_body`,
      because step 7e's id check only applies when the fields are present); for `Device` the op's
      `Deps` additionally contain a `Put` of `(4, user)` (field 1 of this op) that itself carries
      `creator_key = Author.Key`.

   `Deps` ops are valid by step 5 and their bodies by their own step 7, so these checks read only
   the op and its `Deps`; they do not depend on the merged state.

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
| `oplog/resources` | Entities `7..11` and fields `User.groups`, `User.tags`, `Node.groups`: scopes and `@own` (`not_owner`), the single-allocator rule (`not_allocator`), the `users:create` scope and creation check (`not_creator`), body checks of §6 step 7, `State` |
| `oplog/authority_list` | `AuthorityList` (§5.5): recipient acceptance and codes, version floor, usable entries, winning op (`input.kind` = `accept`, `usable` or `state`; `state` uses the `validate` format) |
| `oplog/seats` | The seat projection of §5.4: conflicts (anchored vs unanchored, tie-breaks), successors, `rebind_policy`, cooldown, `min_dwell_sec`, loans, capacity, the source budget → `SeatProjection` and its digest |

`validate` and `merge` share one format: `input.aums` (the chain path, hex, in order), `input.ops`
(op copies, hex), `input.now`, optional `input.orders` (permutations of op indices, with repeats);
`expect.statuses` (one per op copy, in input order), `expect.state` (hex), `expect.digest` (hex).
Every order must give `expect.state`. `resources` uses the same format. `seats` adds
`expect.projection` (hex of the canonical `SeatProjection`) and `expect.projection_digest`; every
order must also give `expect.projection`. The resource suites use a longer chain path (the same
keys plus resource-layer keys), carried in `input.aums` like every case.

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
