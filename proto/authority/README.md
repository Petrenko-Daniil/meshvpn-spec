# Authority and Sync Protocol v1 (`spec/proto/authority`, v0-draft)

> **Status: v0-draft** (2026-12-15). Contract C2 / authority HTTP API (`docs/ARCHITECTURE.md` §3). Until the volunteer migration milestone this format may change without a new ADR, following the v0-draft rules (`spec/CHANGELOG.md`): vectors regenerated in a separate commit, an entry in `spec/CHANGELOG.md`, and a clarification here. When text and vectors disagree, the vectors win and the text is fixed.
>
> Defined by: [ADR-0031](../../../docs/adr/0031-authority-sync-v1.md), [ADR-0003](../../../docs/adr/0003-control-plane-crdt.md), [ADR-0004](../../../docs/adr/0004-secrets-and-credentials.md), [ADR-0016](../../../docs/adr/0016-canonical-cbor-rules.md), [ADR-0017](../../../docs/adr/0017-key-admission-and-signature-free-identity.md), [ADR-0021](../../../docs/adr/0021-aum-wire-format.md), [ADR-0027](../../../docs/adr/0027-control-plane-order-and-bundle.md), `spec/oplog/README.md`, `spec/bundle/README.md`, `docs/CONTROL_PLANE.md` §3–5, §8–9.
> Vectors: `spec/vectors/authority/`. Implementation: `core/sync`, `core/cmd/meshctl`, `server/` (`meshd`), `client/` (`meshvpn`).

---

## 1. Scope and topology model

- **N ≥ 1 authorities:** Every authority maintains a full replica of the network's trust chain (`core/chain`) and config log (`core/oplog`). Development and MVP acceptance use `N = 3`, but the protocol makes no assumption on `N` (works identically for `N = 1`, `N = 2`, `N = 3`, or more). There is no leader and no quorum.
- **Configurable placement:** Running `authority` on a host is an operator configuration choice (`meshd` roles). An authority MAY run on a dedicated server or co-located with an `entry`/`exit`/`relay` node (ADR-0031; ADR-0004's warning against co-locating on a public entry is enforced only as an operational warning in `meshctl doctor`). On a node with the `entry` role the listener rules of §2.5 apply.
- **Any-live-authority routing:**
  - `meshctl` submits signed `Op`s (and optional accompanying `AUM`s) to **any** live authority (`SubmitOp`).
  - Authorities converge asynchronously via periodic and triggered set reconciliation (`SyncDigest` + `SyncOps`).
  - Nodes and devices fetch `NetworkBundle`s from **any** live authority (`GetBundle`), or from caches/mirrors (`ADR-0027`).
  - Third-party clients fetch subscriptions from **any** live authority or subscription mirror (`GetSubscription`).
- **Node onboarding (ADR-0027):** Nodes are added in MVP via `meshd init-keys` → `meshctl node add` → node `NetworkBundle`. `Invite` / `DeviceEnroll` / `UserToken` are post-MVP and not part of v1.

---

## 2. Transport and authentication

### 2.1. Transport: HTTPS (HTTP/1.1 and HTTP/2 over TLS 1.3)

All authority endpoints run over **HTTPS (TLS 1.3 minimum)** using standard `net/http` / `crypto/tls` semantics:

- **Works directly, over the overlay, and through our own tunnel:** Callers (`meshctl`, `meshd`, `meshvpn`, third-party clients) dial the authority directly, over node-to-node overlay links, or by tunneling a TCP/CONNECT stream through an active `mesh` path to the authority endpoint. TLS terminates **end-to-end** at the authority, so intermediate entry/relay/exit nodes cannot read or forge control-plane traffic.
- **Unified stack with third-party subscriptions:** Third-party clients (`v2rayN`, `Hiddify`, `sing-box`, Clash/mihomo) only speak standard HTTPS for subscription URLs (`GetSubscription`). Using HTTPS across the whole authority surface eliminates gRPC/protobuf runtime dependencies.

### 2.2. Server TLS authentication

An authority exposes two TLS verification modes (on the same or separate listeners):

1. **Pinned / Chain-verified Ed25519 TLS (native control-plane listener):**
   - The authority presents a self-signed X.509 certificate whose SubjectPublicKeyInfo (SPKI) is its Ed25519 `Node.sign_key` (registered in the `Node` entity with `"authority"` in `Node.roles`).
   - Callers disable WebPKI CA verification and verify in `VerifyPeerCertificate` that:
     - TLS version is TLS 1.3;
     - the leaf certificate's raw 32-byte Ed25519 public key matches either an active, non-revoked `"authority"` `Node.sign_key` in the caller's verified state, or a pinned bootstrap authority key / `node_id` (`SHA-256(L("node-id") || lp(pk_enroll))`).
2. **WebPKI HTTPS (optional public / CDN-fronted listener for `GetSubscription` and mirror `GetBundle`):**
   - Standard CA-signed TLS certificate (e.g. ACME/Let's Encrypt) when third-party subscription clients or CDN mirrors terminate TLS at the edge.
   - `GetBundle` responses carry an end-to-end signed `NetworkBundle`, so an edge proxy or mirror cannot tamper with bundle contents; `GetSubscription` relies on the edge TLS channel.

### 2.3. Caller authentication and authorization

Five caller classes exist; native control-plane endpoints authenticate callers at the TLS 1.3 handshake via **mutual TLS (Ed25519 client certificate)** unless noted otherwise:

| Caller class | Credential presented | Verified against |
|---|---|---|
| **admin** (`meshctl`) | Ed25519 mTLS client cert (`root`, `recovery`, `admin`, or `service` key) | Active key in current winning trust chain (`ChainHead`), not revoked; `SubmitOp` additionally checks the `Op` signature & scope per `spec/oplog/README.md` §6 |
| **peer authority** (`meshd`) | Ed25519 mTLS client cert (`Node.sign_key`) | Non-revoked `Node` entity in current oplog state with `"authority"` in `Node.roles` |
| **node** (`meshd`) | Ed25519 mTLS client cert (`Node.sign_key`) | Non-revoked `Node` entity in current oplog state |
| **device** (`meshvpn`) | `bundle_token` (`Authorization: Bearer <token>`, §5.4) over server-auth TLS (or **admin** mTLS) | `sub_secret[g]`-derived token matching an active, non-revoked `Device` whose parent `User` has `status == active (1)` |
| **anonymous-with-token** (3rd-party client) | `sub_token` in URL path or `Authorization: Bearer <token>` (§5.5) | `sub_secret[g]`-derived token matching an active `User` (and non-revoked `Device`, if device-scoped) |

**Authorization matrix per endpoint:**

| Endpoint | Method & Path | Allowed callers | Notes |
|---|---|---|---|
| `SubmitOp` | `POST /v1/ops` | **admin**, **peer authority** | Peer authority or admin may submit signed ops; op signature & scopes still checked independently against trust chain |
| `SyncDigest` | `POST /v1/sync/digest` | **peer authority**, **admin** | Admin allowed for `meshctl status` / digest audit |
| `SyncOps` | `POST /v1/sync/ops` | **peer authority**, **admin** | Admin allowed for full-replica sync (`CONTROL_PLANE`) |
| `GetBundle` | `POST /v1/bundle` | **node** (own `node_id` only), **device** (own `device_id` via `bundle_token`), **admin** (any audience) | Reject cross-node/cross-device requests with `403 forbidden` |
| `GetSubscription` | `GET /v1/sub/{token}` | **anonymous-with-token** (`sub_token`) | Also accepts `GET /v1/sub` with `Authorization: Bearer <token>` |
| `Health` | `GET /v1/health` | Unauthenticated (or any authenticated caller) | Anonymous callers get only `{Version, OK}`; authenticated callers (admin, peer authority, node mTLS) also get `network_id`, `authority_id`, `time_hlc`, `chain_head`, `ops_digest`, protocol range (§4.6) |

Note on `GetBundle` for devices: because `Device` in `spec/oplog/README.md` §5 holds only an X25519 `box_key` (no Ed25519 key) and `UserToken` is post-MVP (ADR-0027), `device` authenticates with a `sub_secret[g]`-derived `bundle_token` so unauthenticated callers cannot enumerate `device_id`s or scrape `ClientView.Entries` IP addresses. How the device obtains and refreshes the token: §5.4.

### 2.4. Issuer keys of authorities (`bundle:issue`, `awg:lease`)

Every bundle an authority returns from `GetBundle` is freshly minted and signed (§4.4), and authorities write `AwgLease` re-leases (`spec/oplog/README.md` §5.1). For that **each authority holds its own chain key**, the *issuer key*:

- an Ed25519 key generated on the authority host by `meshd init-keys` next to `Node.sign_key`; the private key never leaves the host;
- admitted by the owner with an `AddKey` AUM (`chain:*`, i.e. root or the recovery quorum): `Role = service`, `Weight = 0` (it never counts towards an AUM threshold), `Scopes = ["awg:lease", "bundle:issue"]` exactly, `Label = "authority <node_id hex>"`;
- recipients check bundle signatures and lease authors **only against the chain** (`spec/bundle/README.md` §6 step 5, `spec/oplog/README.md` §6): an issuer key outside the chain state, or without the scope, gives `unauthorized_issuer` / `no_scope`. `Node.roles` containing `"authority"` grants no signing right by itself.

**Separate from `Node.sign_key`.** `Node.sign_key` is the TLS / mTLS identity of the host (§2.2–§2.3) and lives in the config log, writable with `nodes:write`; the issuer key is a chain key, so the right to issue bundles stays under the root threshold (`chain:*`) and is listed with every other signing right in one place. The two keys are rotated and revoked independently. This separation does not protect against a compromise of the host itself: whoever owns the host has both keys (§8 p. 2).

**Revocation.** `meshctl authority remove` (and `meshctl node revoke` of an authority) writes `RemoveKey(issuer key)` into the chain together with `Revoke(node)` in the log: `forward` for a planned decommission (bundles and leases signed before stay valid), `full` on compromise (its `AwgLease` ops become invalid, so affected peers lose their leases until another authority re-leases them, `spec/oplog/README.md` §5.1; bundles signed by it fail `unauthorized_issuer` for recipients at a chain head that includes the removal). A full compromise also needs `RotateSecret(g+1)` (§8 p. 2).

The owner key keeps `bundle:issue` as well (offline bundles: `meshctl bundle export`, ADR-0027).

### 2.5. Authority on a public entry node

An authority on a host with the `entry` role (allowed by ADR-0031, warned by `meshctl doctor`) MUST NOT expose its listener on a public address:

- the native control-plane listener binds **only** to the overlay address of the node or to loopback; callers reach it through the tunnel (CONTROL_PLANE §8.1: control traffic has no open port of its own). Its self-signed Ed25519 certificate is then never visible to active probing of the public address;
- anonymous `Health` returns only `{Version, OK}` (§4.6); `network_id`, `authority_id` and digests go only to mTLS-authenticated callers;
- `GetSubscription` on such a node is served only through the tunnel or the entry cache (CONTROL_PLANE §5.5 p. 1–2), never as a public WebPKI listener on the entry's address.

---

## 3. Message encoding and validation rules

All CBOR endpoints use `Content-Type: application/cbor` (`Accept: application/cbor`) and **canonical CBOR per ADR-0016** and `spec/bundle/README.md` §2:

- Every message is a CBOR map with unsigned integer keys (`1..N`).
- `"req"` fields are always present (even as `0`, `false`, `""`, `h''`, or `[]`).
- `"opt"` fields are omitted when empty (`0`, `false`, `""`, `h''`, `[]`, `{}`) and never written empty or `null`.
- Unknown integer keys are ignored by logic; `Version` (field `1`) MUST equal `1` (`bad_version` otherwise).
- Byte strings and text strings sort **bytewise lexicographically** (a proper prefix sorts first); `"sorted"` means strictly ascending (no duplicates).
- `HLC` values are `uint64` (`physical_ms << 16 | counter`); `0 <= n < 2^64` (integers in `L`/`u64` derivations must satisfy `0 <= n <= 2^63 - 1`, `CONTROL_PLANE §5.1a`).

**Decode validation order** (first failing check determines the error code):

1. Canonical CBOR (`core/cbor` codes: `non_minimal`, `key_order`, `duplicate_key`, `indefinite_length`, `float`, `tag`, `simple_value`, `invalid_utf8`, `trailing_bytes`, `truncated`, `malformed`, `int_range`, `key_type`, `record_key`) and schema checks (`checkRecord` traverses each record's fields in ascending integer key order `1..N`, recursively for nested records: non-map → `type`, non-uint key → `record_key`, absent `"req"` field → `missing_field`, `null` or empty `"opt"` field → `non_canonical_record`, wrong field CBOR/scalar type → `type`).
2. `Version == 1`, else `bad_version`.
3. Field lengths, else `bad_length` (§4).
4. Field value ranges, else `bad_value` (§4).
5. Field presence combinations, else `bad_fields` (§4).
6. List sorting / uniqueness, else `bad_order` (§4).

---

## 4. Schemas and endpoints

Notation: `// <field>, req|opt: <meaning>`.

### 4.1. `SubmitOp` — `POST /v1/ops`

Submits one signed `Op` (and optionally accompanying `AUM` records needed for its `TrustHead`) to any live authority.

```go
type SubmitOpRequest struct {
    Version   uint8    // 1, req: always 1
    NetworkID []byte   // 2, req: 32 bytes
    Op        []byte   // 3, req: non-empty canonical CBOR Op (spec/oplog/README.md)
    AUMs      [][]byte // 4, opt: non-empty canonical CBOR AUM records in topological order
}

type SubmitOpResponse struct {
    Version uint8   // 1, req: always 1
    Status  uint8   // 2, req: 1 accepted | 2 duplicate | 3 rejected | 4 stored
    OpHash  []byte  // 3, req: 32 bytes, op_hash of the submitted Op (see p. 2 for a rejected AUM)
    Reason  string  // 4, opt: error code; req iff Status is 3 (rejected) or 4 (stored), forbidden otherwise
}
```

**Storage rule (one rule for `SubmitOp` and sync).** An op copy is **stored** iff it passes these time-independent checks, in order:

1. `oplog.Decode` succeeds (`spec/oplog/README.md` §2), else the decode code; `Seq`, `Author.Incarnation` and `Time` are `<= 2^63 - 1` (they enter `frontier_hash`, §5), else `bad_integer`;
2. `Op.Network == network_id`, else `wrong_network`;
3. some AUM known to the authority's chain store (any branch, including fork losers, and keys removed later) declares a key with `key_id = Author.Key`, else `unknown_author`;
4. the signature pair whose `key_id = Author.Key` is present and verifies (ZIP-215 over `L("op") ‖ op_hash`) under that key, else `bad_signature`.

Before storing, the copy's field 23 is reduced to that single author pair (pairs of other keys are ignored by evaluation, `spec/oplog/README.md` §6 step 1d, and would let anyone mint unbounded distinct copies). At most `4` copies per `op_hash` are kept: the ones with the bytewise smallest author signatures (§5.2). The predicate depends only on the op bytes and the chain store, which itself only grows and converges (§7.2), so every replica eventually stores the same set.

Everything else — `unknown_trust_head`, `not_authorized`, `author_revoked`, `key_expired`, `no_scope`, `bad_prev`, `missing_deps`, `future`, `bad_body`, `unsupported_*` — is **evaluation**, not storage: the op is stored, not applied, and re-evaluated whenever the chain, the set or `now` changes (`spec/oplog/README.md` §6). Copies that fail the storage rule are not stored; their `(op_hash, copies_hash)` go to the negative cache of §7.1.

**Semantics and idempotency:**
1. `NetworkID != authority.network_id` → HTTP `400` (`wrong_network`).
2. If `AUMs` is present: the AUMs are **staged** — validated and applied in order with `core/chain.Add` to a copy of the chain store, not to the store itself. A malformed AUM → HTTP `400` (decode error code); an invalid one → HTTP `422`, `SubmitOpResponse{Status: 3, Reason: <chain_code>}`. If the `Op` bytes decode, `OpHash` is their `op_hash`; otherwise `OpHash` is 32 zero bytes. Nothing is stored.
3. `Op` is decoded per `spec/oplog/README.md` §2. Malformed `Op` bytes return `HTTP 400` (`bad_op`, detail = oplog decode code); staged AUMs are discarded.
4. `op_hash = BLAKE2b-256(unsigned Op)` is computed. If the op fails the storage rule (above) against the staged chain store → HTTP `422`, `Status = 3`, `Reason = bad_integer | wrong_network | unknown_author | bad_signature`; staged AUMs are **rolled back** (discarded), so a rejected request changes nothing.
5. Otherwise the staged AUMs and the copy are committed atomically. Then:
   - the normalized copy was already stored → HTTP `200`, `Status = 2` (`duplicate`);
   - the op evaluates `ok` (`spec/oplog/README.md` §6 at the authority's `now`) → HTTP `200`, `Status = 1` (`accepted`);
   - otherwise → HTTP `200`, `Status = 4` (`stored`), `Reason` = the current evaluation code (e.g. `missing_deps`, `future`, `not_authorized`). `meshctl` reports it as "stored, not applied" and shows the reason.
6. On commit (statuses 1 and 4 and a new copy under status 2) the authority starts an immediate sync pass towards its peers (§7.1). There is no notification endpoint: the pass uses `SyncDigest` / `SyncOps`.

A request with several AUMs commits all of them or none (p. 2, 4). AUMs that are valid on their own are not lost on a rejected `Op`: the caller resubmits them (or they arrive by chain sync).

### 4.2. `SyncDigest` — `POST /v1/sync/digest`

Exchanges compact state digests between replicas to detect divergence and narrow missing items.

```go
type SyncDigestRequest struct {
    Version   uint8   // 1, req: always 1
    NetworkID []byte  // 2, req: 32 bytes
    Mode      uint8   // 3, req: 1 summary | 2 buckets | 3 hashes | 4 chain
    Prefix    []byte  // 4, opt: 1..4 bytes; allowed only when Mode is 2 or 3
    Cursor    []byte  // 5, opt: opaque pagination cursor from previous NextCursor
    Limit     uint32  // 6, opt: >= 1; server clamps to per-mode cap (authors: 256, hashes/chain: 1024)
}

type SyncDigestResponse struct {
    Version         uint8              // 1, req: always 1
    NetworkID       []byte             // 2, req: 32 bytes
    ChainHead       []byte             // 3, req: 32 bytes, winning aum_hash
    ChainTreeDigest []byte             // 4, req: 32 bytes (§5.1)
    OpsDigest       []byte             // 5, req: 32 bytes (§5.2)
    OpCount         uint64             // 6, req: count of distinct op_hashes
    StateDigest     []byte             // 7, opt: 32 bytes, materialized oplog.State digest at now
    Authors         []AuthorFrontier   // 8, opt: Mode 1 only; sorted by (Key, Incarnation)
    Buckets         []BucketDigest     // 9, opt: Mode 2 only; sorted by Prefix
    Hashes          []OpDigestEntry    // 10, opt: Mode 3 only; sorted by OpHash, strictly ascending
    ChainEntries    []ChainDigestEntry // 11, opt: Mode 4 only; sorted by AUMHash
    NextCursor      []byte             // 12, opt: present iff more pages remain
}

type AuthorFrontier struct {
    Key           []byte  // 1, req: 32 bytes (SignerID.Key)
    Incarnation   uint64  // 2, req: SignerID.Incarnation
    ContiguousSeq uint64  // 3, req: largest S such that every seq 1..S exists for this author (0 if gap at 1)
    MaxSeq        uint64  // 4, req: >= ContiguousSeq; largest Seq stored for this author
    MaxHLC        uint64  // 5, req: maximum Op.Time among ops of this author
    FrontierHash  []byte  // 6, req: 32 bytes (§5.3)
}

type BucketDigest struct {
    Prefix []byte  // 1, req: 1..4 bytes (op_hash prefix)
    Count  uint64  // 2, req: >= 1
    Hash   []byte  // 3, req: 32 bytes (§5.2)
}

type ChainDigestEntry struct {
    AUMHash  []byte  // 1, req: 32 bytes
    SigsHash []byte  // 2, req: 32 bytes, BLAKE2b-256(canonical CBOR of normalized field 23)
}

type OpDigestEntry struct {
    OpHash     []byte  // 1, req: 32 bytes
    CopiesHash []byte  // 2, req: 32 bytes, copies_hash of the stored copies of this op (§5.2)
}
```

At most one of `Authors`, `Buckets`, `Hashes`, `ChainEntries` may be present in a `SyncDigestResponse` (`bad_fields` otherwise).

### 4.3. `SyncOps` — `POST /v1/sync/ops`

Fetches missing AUMs and signed ops, bounded by count and byte budgets.

```go
type SyncOpsRequest struct {
    Version   uint8         // 1, req: always 1
    NetworkID []byte        // 2, req: 32 bytes
    AUMIDs    [][]byte      // 3, opt: 32B aum_hashes, strictly ascending
    OpIDs     [][]byte      // 4, opt: 32B op_hashes, strictly ascending
    Ranges    []AuthorRange // 5, opt: sorted by (Key, Incarnation)
    MaxOps    uint32        // 6, opt: >= 1 (default 256, server cap 1024)
    MaxBytes  uint32        // 7, opt: >= 1 (default 2 MiB, server cap 4 MiB)
    Cursor    []byte        // 8, opt: pagination cursor from previous NextCursor
}

type AuthorRange struct {
    Key         []byte  // 1, req: 32 bytes
    Incarnation uint64  // 2, req
    AfterSeq    uint64  // 3, req: return ops with Seq > AfterSeq
}

type SyncOpsResponse struct {
    Version    uint8    // 1, req: always 1
    NetworkID  []byte   // 2, req: 32 bytes
    AUMs       [][]byte // 3, opt: non-empty canonical CBOR AUMs in topological order (parents before children)
    Ops        [][]byte // 4, opt: non-empty canonical CBOR Ops
    MissingIDs [][]byte // 5, opt: 32B IDs from AUMIDs/OpIDs not found locally, strictly ascending
    NextCursor []byte   // 6, opt: present iff truncated by MaxOps/MaxBytes
}
```

In `SyncOpsRequest`, at least one of `AUMIDs`, `OpIDs`, `Ranges`, or `Cursor` must be present (`bad_fields` otherwise).

**Content and pagination.**
- For every op returned, the response carries **all** stored copies of that `op_hash` (at most 4, §4.1), consecutively; copies of one op are never split across pages.
- The server drains, in this order, `AUMIDs`, then `OpIDs`, then `Ranges`, and stops a page before the next record (an AUM, or all copies of one op) would exceed `min(MaxOps, server cap)` records or `min(MaxBytes, server cap)` bytes. **Forward progress:** the first record of a page is always included even if it alone exceeds the caller's `MaxBytes`, as long as the response stays within the server cap (4 MiB; a single op is ≤ 64 KiB, so this always holds for ops). `MaxOps` counts op copies and AUMs.
- `MissingIDs` is computed **per page**: it lists the IDs of `AUMIDs` / `OpIDs` that this page examined and found absent locally. IDs not yet examined stay in the cursor and are reported on a later page. Absent IDs do not count against the budgets.
- `NextCursor` is present iff unexamined IDs or ranges remain. A cursor is opaque, bound to the request it came from, and valid for at least 60 s.

### 4.4. `GetBundle` — `POST /v1/bundle`

Conditional fetch of a signed `NetworkBundle` (`spec/bundle/README.md`) for a `node` or `device` audience.

```go
type GetBundleRequest struct {
    Version         uint8    // 1, req: always 1
    NetworkID       []byte   // 2, req: 32 bytes
    Audience        Audience // 3, req: {1: Kind (1 device | 2 node), 2: ID (1..64 bytes)}
    KnownSeq        uint64   // 4, opt: >= 1, caller's current local NetworkBundle.Seq
    KnownBundleHash []byte   // 5, opt: 32 bytes, local bundle_hash
    KnownChainHead  []byte   // 6, opt: 32 bytes, local ChainHead
    KnownOpsDigest  []byte   // 7, opt: 32 bytes, ops_digest corresponding to local bundle
    KnownOpCount    uint64   // 8, opt: >= 1, op_count corresponding to local bundle
}

type Audience struct {
    Kind uint8   // 1, req: 1 device | 2 node
    ID   []byte  // 2, req: 1..64 bytes
}

type GetBundleResponse struct {
    Version   uint8   // 1, req: always 1
    Status    uint8   // 2, req: 1 ok | 2 not_modified | 3 stale
    ChainHead []byte  // 3, req: 32 bytes, authority's current winning ChainHead
    OpsDigest []byte  // 4, req: 32 bytes, authority's current ops_digest
    Bundle    []byte  // 5, opt: canonical CBOR NetworkBundle; req iff Status == 1, forbidden otherwise
    Seq       uint64  // 6, opt: >= 1, authority's issued Seq for this audience
}
```

**Conditional and anti-rollback interplay across N ≥ 1 authorities:**
1. **Stale authority check (`Status = 3 stale`):** The authority MUST return `Status = 3` (`stale`) with no bundle iff it is behind the caller: `KnownChainHead` is present and is **not in the authority's chain store** (the caller has seen an AUM the authority has not), OR `ChainHead` equals `KnownChainHead`, `KnownOpsDigest != ops_digest` and `KnownOpCount > op_count`. The caller keeps its fresher local bundle and tries another live authority.
   - `KnownChainHead` in the chain store but **not on the winning path** (the caller is on a fork branch that lost, CONTROL_PLANE §3.6) is **not** stale: the authority issues a bundle on the winning branch (`Status = 1`). The recipient gets `chain_diverged` at `spec/bundle/README.md` §6 step 8, hands both branches to its chain store, and after fork resolution accepts the bundle. Answering `stale` here would leave a device on a losing branch stale forever.
2. **Not modified (`Status = 2 not_modified`):** If the authority's state matches the caller's (`KnownChainHead == ChainHead` and `KnownOpsDigest == ops_digest`, or `KnownBundleHash == current_bundle_hash` when no credentials/soft-state refresh is due), the authority returns `Status = 2` (`not_modified`) without sending the bundle payload. (We use HTTP `200` with `Status = 2` rather than HTTP `304` so the CBOR metadata `ChainHead` and `OpsDigest` are always delivered.)
3. **New bundle (`Status = 1 ok`):** When issuing a fresh bundle across `N ≥ 1` independent authorities, `NetworkBundle.Seq` MUST be strictly greater than `max(authority_last_seq[(network_id, audience)], KnownSeq)` (`Seq = max(last_seq, KnownSeq) + 1`). This guarantees that switching from a dead authority A (at `Seq = 10`) to a freshly synced authority B produces `Seq >= 11` instead of triggering `rollback` or `seq_conflict` in `spec/bundle/README.md` §6 step 8. The bundle is signed with the authority's issuer key (§2.4).
   - Node bundles carry `NodeKeys` (field 14) and `NodeSlots` (field 15, `spec/bundle/README.md` §4.1.1), computed by the authority; device bundles carry `DeviceCreds` with the current `bundle_token` (§5.4).
   - **Polling.** Nodes call `GetBundle` every 30 s (jitter ±5 s) and devices every 5 min while connected (both within §6.2). End-to-end revocation latency on a node is then bounded by `SubmitOp` → peer sync (≤ 10 s, §7.1) + node poll (≤ 35 s) + engine apply (2 s): target ≤ 50 s with live authorities.
4. **Recipient verification:** The caller always executes the full `spec/bundle/README.md` §6 verification pipeline and merges the returned `Chain` and `Ops` into its local store.

### 4.5. `GetSubscription` — `GET /v1/sub/{token}?format={fmt}`

Serves third-party client configurations over HTTPS using a `sub_secret[g]`-derived token (§5.5). Also accepts `GET /v1/sub?format={fmt}` with `Authorization: Bearer {token}`.

- **Supported `format` values** (default `links`):
  - `links` — base64-encoded newline-separated share URIs (`vless://`, `hysteria2://`, etc.), `Content-Type: text/plain; charset=utf-8`
  - `xray` — Xray JSON config, `Content-Type: application/json; charset=utf-8`
  - `singbox` — sing-box JSON config, `Content-Type: application/json; charset=utf-8`
  - `clash` — Clash / mihomo YAML profile, `Content-Type: text/yaml; charset=utf-8`
  - `awg` — AmneziaWG `.conf`, `Content-Type: text/plain; charset=utf-8`
- **Payload definition:** Exact rendered contents for each format are defined by `core/compile` and its golden suites (`docs/ARCHITECTURE.md` §3 contract C6).
- **Headers:** `Cache-Control: private, no-store`, `Vary: Authorization`, optional `Profile-Update-Interval` (hours) and `Subscription-Userinfo`.
- **Errors:** Unknown `format` → HTTP `400`; missing token → HTTP `401`; unknown, revoked-device, or suspended-user token → HTTP `404` (plain text body, never CBOR, so third-party clients do not render binary garbage).

### 4.6. `Health` — `GET /v1/health`

Lightweight liveness and clock-skew endpoint.

```go
type HealthResponse struct {
    Version     uint8   // 1, req: always 1
    OK          bool    // 2, req
    NetworkID   []byte  // 3, opt: 32 bytes
    AuthorityID []byte  // 4, opt: 32 bytes (node_id of this authority)
    TimeHLC     uint64  // 5, opt: authority's current HLC timestamp
    ChainHead   []byte  // 6, opt: 32 bytes
    OpsDigest   []byte  // 7, opt: 32 bytes
    ProtoMin    uint16  // 8, opt: >= 1 (1 in v1)
    ProtoMax    uint16  // 9, opt: >= ProtoMin (1 in v1)
}
```

Fields 3–9 are present **all together or not at all** (`bad_fields` otherwise): an anonymous caller gets `{1, 2}` only, so the endpoint reveals neither the network nor the authority to a prober (§2.5); an mTLS-authenticated caller (admin, peer authority, node) gets all of them. `Health` is unsigned and serves liveness and clock skew only; it is not evidence for detecting a malicious authority (§8 p. 3).

### 4.7. `ErrorResponse`

Returned on HTTP `4xx`/`5xx` by all CBOR endpoints (except `SubmitOp` HTTP `422`, which returns `SubmitOpResponse`, and `GetSubscription`, which returns plain text).

```go
type ErrorResponse struct {
    Version uint8   // 1, req: always 1
    Code    string  // 2, req: non-empty machine-readable error code
    Message string  // 3, opt: human-readable diagnostic (never contains secrets)
    Detail  string  // 4, opt: underlying spec error code (e.g. core/cbor or oplog code)
}
```

---

## 5. Digest and token derivations

All primitives `L(name)`, `lp(x)`, and `u64(n)` are defined in `docs/CONTROL_PLANE.md` §5.1a (`0 <= n <= 2^63 - 1`, else `bad_integer`). This range applies to **every** integer that enters a hash or token below — counts, `seq`, `incarnation`, HLC values — even where the wire field is a CBOR `uint64` that may carry larger values: a record whose integer must be hashed and is `>= 2^63` is rejected with `bad_integer` (for ops: not stored, storage rule step 1 of §4.1; integer fields of `AuthorFrontier` and `AuthorRange` `>= 2^63` → `bad_value` at decode, §3 step 4). All hashes below use **BLAKE2b-256** (`core/crypto.Sum`); tokens use **HMAC-SHA256**.

### 5.1. `chain_tree_digest`

Over all accepted AUMs in the authority's `Chain`, sorted strictly ascending by `aum_hash`:
- For each AUM, let `sigs_hash = BLAKE2b-256(canonical CBOR of normalized field 23)`. (Note: `Genesis` and every valid AUM has a non-empty normalized signature set.)
- For `m` AUMs `(aum_hash_0, sigs_hash_0), ..., (aum_hash_{m-1}, sigs_hash_{m-1})`:

```
chain_tree_digest = BLAKE2b-256( L("sync/chain-tree") || u64(m) || (aum_hash_0 || sigs_hash_0) || ... || (aum_hash_{m-1} || sigs_hash_{m-1}) )
```

### 5.2. `copies_hash`, `ops_digest` and `bucket_hash`

The op set of a replica is a set of **(op_hash, stored copies)**: two replicas with the same `op_hash`es but different signature copies must not report equal digests, or sync would never transfer the second copy. Stored copies are normalized to the author pair and capped at 4 per op (§4.1).

For one op with stored copies whose author signatures (64 bytes each) are, sorted bytewise and distinct, `s_0 < s_1 < ... < s_{k-1}` (`1 <= k <= 4`; when more valid copies are known, only the 4 bytewise smallest are kept, so every replica converges on the same 4):

```
copies_hash = BLAKE2b-256( L("sync/op-copies") || u64(k) || s_0 || s_1 || ... || s_{k-1} )
```

Over all distinct `op_hash`es stored in `oplog.Set`, sorted strictly ascending `h_0 < h_1 < ... < h_{n-1}`, with `c_i = copies_hash(h_i)`:

```
ops_digest = BLAKE2b-256( L("sync/ops-set") || u64(n) || (h_0 || c_0) || (h_1 || c_1) || ... || (h_{n-1} || c_{n-1}) )
```

For a prefix `p` (`1..4` bytes), let `b_0 < b_1 < ... < b_{k-1}` (`k >= 1`) be the sorted `op_hash`es starting with `p`, with copies hashes `d_i`:

```
bucket_hash(p) = BLAKE2b-256( L("sync/bucket") || lp(p) || u64(k) || (b_0 || d_0) || ... || (b_{k-1} || d_{k-1}) )
```

`op_count` and `BucketDigest.Count` count distinct `op_hash`es, not copies. `SyncDigest(mode=hashes)` returns `OpDigestEntry{OpHash, CopiesHash}`, so a caller can see which ops differ only in their copies and fetch them by `SyncOps(OpIDs)` (which returns all copies, §4.3).

In `SyncDigest(mode=buckets, prefix="")`, the authority partitions by the first byte `op_hash[0]` (`len(p) == 1`, up to 256 non-empty buckets). If a bucket still exceeds the pagination target, the caller recursively queries `mode=buckets` with `prefix = p` (extending to 2..4 bytes) or paginates `mode=hashes` with `cursor`.

### 5.3. `frontier_hash`

For an author `(key, incarnation)` with `r >= 1` distinct ops `(seq_i, op_hash_i)` sorted ascending by `(seq_i, op_hash_i)`:

```
frontier_hash = BLAKE2b-256( L("sync/author") || lp(key) || u64(incarnation) || u64(r) || (u64(seq_0) || op_hash_0) || ... || (u64(seq_{r-1}) || op_hash_{r-1}) )
```

- `contiguous_seq` is the largest `S` such that every integer `1..S` appears as `seq_i` for some op in the list (`0` if `seq == 1` is absent).
- `max_seq` is `max(seq_i)`. `max_hlc` is `max(Op.Time)` across those ops.

### 5.4. Device `bundle_token` (`GetBundle`)

```
raw          = HMAC-SHA256(key = sub_secret[g], msg = L("bundle-token") || lp(user_id) || lp(device_id))[0:24]
bundle_token = base64url_nopad(raw)   // 32 ASCII characters (RFC 4648 §5, no '=')
```

- `user_id` (exactly 16 bytes, CONTROL_PLANE §5.1a; other lengths → `bad_length`) is `Device.user`; `device_id` (`1..32` bytes) is the `Device` entity ID.
- The authority accepts `g` and (while `now < g_rotated_at + g_grace`) `g - 1`.
- **Delivery.** The raw 24-byte token of the current generation `g` travels in `DeviceCreds.BundleToken` (field 4, `spec/bundle/README.md` §4.3), i.e. sealed for the device key inside every device bundle, including the first one the device imports (`meshctl device add` → bundle file / QR, ADR-0027). The device sends `Authorization: Bearer base64url_nopad(raw)` and replaces its stored token with the one from every bundle it accepts.
- **Refresh after `RotateSecret(g+1)`.** The device still holds the `g` token; the authority accepts it during `g_grace` and answers with a bundle whose `DeviceCreds` carry the `g+1` token. A device offline for longer than `g_grace` loses bundle access and is re-provisioned with a new bundle file (`meshctl device export`); revoking the `Device` or suspending the `User` invalidates the token at once.
- The token is a secret: never logged, never put in a URL, stored like the device's X25519 key.

### 5.5. Subscription `sub_token` (`GetSubscription`)

```
raw       = HMAC-SHA256(key = sub_secret[g], msg = L("sub-token") || lp(user_id) || lp(device_id))[0:24]
sub_token = base64url_nopad(raw)   // 32 ASCII characters (RFC 4648 §5, no '=')
```

- `device_id` may be `b""` (0 bytes, user-level subscription) or `1..32` bytes (device-specific subscription); `user_id` is exactly 16 bytes.
- Because `c` (`User.cred_gen`) is NOT an input to `sub_token`, planned credential rotation updates the credentials served by the same subscription URL; revoking the `Device` or suspending the `User` immediately invalidates the token (`404`), and `RotateSecret(g+1)` rotates all tokens (with `g_grace` transition window for `g - 1`).

### 5.6. Device enrollment invite (v1, `v0-draft`)

Self-contained bootstrap artifact handed out-of-band to a native client (`meshvpn enroll <file-or-uri>`, `client/enroll/invite.go`) so it can connect to an authority and call `GetBundle` (§4.4) without TOFU. This is distinct from the post-MVP signed `Invite` config-log entity (§1, `CONTROL_PLANE §4.6`).

**Representations:**

1. **JSON document** (e.g. `invite.json`, UTF-8):

   | Field | JSON type | Presence | Encoding & constraints |
   |---|---|---|---|
   | `version` | integer | req | Must equal `1` |
   | `network_id` | string | req | 64 hex chars encoding the 32-byte `NetworkID` (`aum_hash(Genesis)`); encoders emit lowercase hex |
   | `device_id` | string | req | Even-length hex encoding 1..64 bytes (`Device` entity ID / `Audience.ID`); encoders emit lowercase hex |
   | `bundle_token` | string | req | 32 ASCII chars, unpadded base64url (RFC 4648 §5, no `'='`) encoding the 24-byte `bundle_token` (§5.4) |
   | `authorities` | array of `Authority` | req | Non-empty (`len >= 1`) |

   Each `Authority` object:

   | Field | JSON type | Presence | Encoding & constraints |
   |---|---|---|---|
   | `url` | string | req | Non-empty `https` URL with a non-empty `host` |
   | `pin_key` | string | opt | 64 hex chars encoding the 32-byte Ed25519 `Node.sign_key` (§2.2); omitted when empty; encoders emit lowercase hex |
   | `pin_id` | string | opt | 64 hex chars encoding the 32-byte `node_id = SHA-256(L("node-id") ‖ lp(pk_enroll))` (ADR-0019); omitted when empty; encoders emit lowercase hex |
   | `webpki` | bool | opt | `true` allows CA-verified WebPKI TLS 1.3 without an Ed25519 pin; omitted when `false` |

   Every `Authority` MUST set at least one of `pin_key`, `pin_id`, or `webpki: true`. If both `pin_key` and `pin_id` are set, the client checks both against the peer certificate during the TLS 1.3 handshake.

2. **URI form** (CLI argument, copy-paste, QR code):

   ```text
   meshvpn-invite:<base64url_nopad(utf8_json_bytes)>
   ```

   Encoders serialize the `Invite` struct as compact UTF-8 JSON (with optional empty `Authority` fields omitted) and encode the bytes with unpadded base64url (RFC 4648 §5, no `'='`).

**Parse and validation order** (first failing check gives the result code in `authority/invite`):

1. Strip leading and trailing whitespace. If the argument starts with `"meshvpn-invite:"`, decode the suffix as unpadded base64url (rejecting padding `'='` or invalid characters with `bad_base64`); otherwise treat the argument as raw JSON bytes.
2. Parse the bytes as a JSON `Invite` object (`bad_json` on syntax or JSON type error).
3. `version == 1`, else `bad_version`.
4. `network_id` is valid hex of 32 bytes, else `bad_length`.
5. `device_id` is valid hex of 1..64 bytes, else `bad_length`.
6. `bundle_token` is valid unpadded base64url of 24 bytes (no `'='` padding), else `bad_length`.
7. `len(authorities) >= 1`, else `bad_value`.
8. For each element of `authorities` in array order:
   a. `url` parses with scheme `"https"` and non-empty `host`, else `bad_value`;
   b. `pin_key` (if non-empty) is valid hex of 32 bytes, else `bad_length`;
   c. `pin_id` (if non-empty) is valid hex of 32 bytes, else `bad_length`;
   d. at least one of `pin_key != ""`, `pin_id != ""`, or `webpki == true` holds, else `bad_fields`.

**Security:** `bundle_token` is a bearer capability secret (§5.4); implementations MUST redact it in `String()`, `LogValue()`, and error messages.

---

## 6. Limits, error model, and versioning

### 6.1. Size limits and timeouts

| Limit | Value | Notes |
|---|---|---|
| Max `SubmitOp` request body | 256 KiB | Single `Op` ≤ 64 KiB, `AUMs` ≤ 16 items |
| Max `SyncDigest` request body | 16 KiB | — |
| Max `SyncDigest` response body | 1 MiB | `Limit` capped at 256 authors / 1024 hashes or chain entries |
| Max `SyncOps` request body | 64 KiB | ≤ 256 `AUMIDs`, ≤ 1024 `OpIDs`, ≤ 256 `Ranges` |
| Max `SyncOps` response body | 4 MiB | `MaxOps` capped at 1024, `MaxBytes` capped at 4 MiB |
| Max `GetBundle` request body | 4 KiB | — |
| Max `GetBundle` response body | 8 MiB | Accommodates `NetworkBundle` up to 8 MiB |
| Max `GetSubscription` response body | 1 MiB | — |
| TLS handshake / header read timeout | 10 s / 5 s | — |
| Request timeout (`SubmitOp`/`SyncDigest`/`Health`) | 15 s | `SyncOps` / `GetBundle` / `GetSubscription`: 30 s |

### 6.2. Rate limits (default token buckets, configurable)

| Endpoint | Limit | Key |
|---|---|---|
| `SubmitOp` | 60 req/min (burst 20) for admin; 300 req/min for peer authority | `key_id` / `node_id` |
| `SyncDigest` / `SyncOps` | 120 req/min (burst 30) | `node_id` / `key_id` |
| `GetBundle` | 30 req/min (burst 5) | `Audience` (`node_id` or `device_id`) |
| `GetSubscription` | 30 req/min (burst 5) per token; 120 req/min per source IP | `sub_token` + source IP |
| `Health` | 60 req/min (burst 15) | source IP |

Exceeding a rate limit returns `HTTP 429 Too Many Requests` with `Retry-After` header and `ErrorResponse{Code: "rate_limited"}`.

### 6.3. HTTP status & error codes

| HTTP Status | `ErrorResponse.Code` | When |
|---|---|---|
| `400` | `bad_cbor`, `non_canonical_record`, `missing_field`, `bad_version`, `bad_length`, `bad_value`, `bad_fields`, `bad_order`, `wrong_network`, `bad_op`, `bad_format` | Malformed CBOR/schema, invalid query parameter, or mismatched `NetworkID` |
| `401` | `unauthorized` | Missing or invalid mTLS certificate or bearer token |
| `403` | `forbidden` | Valid identity lacks endpoint/audience permission, or node/device/key is revoked |
| `404` | `not_found` | Unknown subscription token, unknown audience, or unknown path |
| `413` | `payload_too_large` | Request body exceeds endpoint limit |
| `415` | `unsupported_media_type` | `Content-Type` is not `application/cbor` on CBOR POST endpoints |
| `422` | `rejected` (returned as `SubmitOpResponse` on `SubmitOp`) | Signed `Op` or `AUM` failed semantic validation |
| `429` | `rate_limited` | Rate limit exceeded |
| `503` | `unavailable` | Authority starting up, shutting down, or store unavailable |

### 6.4. Versioning

- Major breaking wire changes increment the URL prefix (`/v2/...`) and message `Version` field.
- Additive fields in v1 use unused integer map keys (≥ next free key) as optional fields; older receivers ignore unknown keys without error. `HealthResponse` advertises `[ProtoMin, ProtoMax]`.

---

## 7. Convergence, availability, and ordering guarantees

### 7.1. Reconciliation algorithm (peer authority sync loop)

Every authority periodically (default every 10 s, plus immediately on `SubmitOp` acceptance) runs a **chain-first** sync pass against live peers:

1. Call `SyncDigest(Mode: 1 summary)`. If `peer.ChainTreeDigest == local.ChainTreeDigest` and `peer.OpsDigest == local.OpsDigest`, stop (1 RTT).
2. **Chain reconciliation** (if `peer.ChainTreeDigest != local.ChainTreeDigest`):
   - Paginate `SyncDigest(Mode: 4 chain)` to collect peer `(aum_hash, sigs_hash)` pairs.
   - Request all missing or signature-differing `AUMIDs` via `SyncOps(AUMIDs: ...)`.
   - Apply returned AUMs in topological order via `chain.Add` (merges signatures and resolves forks deterministically per `CONTROL_PLANE §3.6`).
3. **Op log reconciliation** (if `peer.OpsDigest != local.OpsDigest`):
   - **Fast path:** Compare `peer.Authors` vs local `AuthorFrontier`s. For any author where `peer.FrontierHash != local.FrontierHash` and `peer.ContiguousSeq == peer.MaxSeq > local.MaxSeq` (and `local.ContiguousSeq == local.MaxSeq` with prefix match), fetch via `SyncOps(Ranges: [{Key, Incarnation, AfterSeq: local.MaxSeq}])`.
   - **Exact set fallback:** Whenever `OpsDigest` still differs (gaps in `Seq`, out-of-order delivery, or author equivocation where `MaxSeq` matches but `FrontierHash` differs), call `SyncDigest(Mode: 2 buckets)` (256 buckets by `op_hash[0]`), recurse/paginate `SyncDigest(Mode: 3 hashes, Prefix: b)` for each differing bucket, compute `peer_hashes \ local_hashes`, and fetch missing ops via `SyncOps(OpIDs: ...)`.
   - Store fetched copies by the **storage rule of §4.1** — the same rule as `SubmitOp`: decode, network, author signature under a key from any known AUM. Ops that are `future`, `missing_deps`, `unknown_trust_head`, `not_authorized`, etc. **are stored** and evaluated later (`spec/oplog/README.md` §6); storage never depends on `now`.
   - **Negative cache.** A fetched copy that fails the storage rule is not stored; its `(op_hash, copies_hash)` enters a bounded negative cache (LRU, at least 65 536 entries). The sync loop does not request hashes in the cache again. Entries that failed to decode or are for another network stay until evicted; entries that failed the signature check (unknown author key, bad signature) are dropped whenever the local chain store changes (a new AUM may introduce the key). So a peer advertising junk hashes costs one fetch per junk hash, not one per round; the digests of honest replicas still converge among themselves, and the peer with junk stays visibly divergent (§8 p. 3).

### 7.2. Convergence argument

- **Chain convergence:** Both `Chain.Add` and signature normalization (`ADR-0017`) are associative, commutative, and idempotent over `(aum_hash, normalized_sigs)`. Once partitions heal and connected peers run step 2, every authority obtains the union of valid AUMs and signatures → equal `chain_tree_digest` → identical `ChainHead`.
- **Op log convergence:** `oplog.Set` is a grow-only set of content-addressed `op_hash`es (`SyncDigest` compares exact sorted `op_hash` sets via `ops_digest` and 256-bucket hashes, NOT just `(author, max_seq)`). Therefore, after any partition heals — even with arbitrary packet drops, out-of-order `Seq`s, duplicates, or author equivocation — all live connected authorities converge to the exact same `op_hash` set and equal `ops_digest`. Once all `future` timestamps pass `now + Δ`, `oplog.Evaluator` is a pure function `(chain, set, now)` producing the exact same `State` and `state_digest` everywhere.
- **Cost at ≤ 100k ops:** Steady-state check is 1 `summary` RTT (~150 B–2 KB). Incremental catch-up uses `AuthorRange` (0 bucket overhead). Worst-case full bucket scan transfers 256 × 43 B ≈ 11 KB for `Mode: 2`, and ~390 × 32 B ≈ 12.5 KB per differing bucket for `Mode: 3`. Computing `ops_digest` over 100k × 32 B hashes takes ~3 ms and can be cached until `Set` mutates.

### 7.3. Behaviour when an authority is down & ordering guarantees

- **Partial failure (`k < N` authorities down):** All remaining live authorities serve `SubmitOp`, `GetBundle`, `GetSubscription`, and `Health` without blocking or coordination. On recovery, the restarted authority reconciles with any live peer via `SyncDigest`/`SyncOps`.
- **Total failure (`N` of `N` down):** Nodes and devices keep operating on cached `NetworkBundle`s; `meshctl` keeps its local replica (`CONTROL_PLANE`) and can submit signed ops when any authority returns.
- **Ordering guarantees:** **None beyond op-log rules.** Authorities do not serialize concurrent writes across replicas. Per-author incarnation order is tracked by `(Seq, PrevByAuthor)`; cross-op causality by `Deps`; concurrent entity/field writes merge deterministically by LWW `(Op.Time, Author.Key, Author.Incarnation, op_hash)` and monotonic `Revoke` (`spec/oplog/README.md` §4, §7).

---

## 8. Security model

1. **Authorities are NOT trusted to forge state:**
   - Every `AUM` is signed by `root`/`recovery`, and every admin `Op` by an active chain key (`admin`/`root`/`service`). Authorities do not possess `master_secret` (`CONTROL_PLANE §4.8`) or the owner's chain keys. Their only signing key besides the TLS identity is their own **issuer key** (§2.4): a `service` chain key with weight 0 and exactly `bundle:issue` + `awg:lease`. It cannot sign AUMs, users, nodes or policy; any forged or altered `Op`/`AUM` fails ZIP-215 or scope checks at peer authorities, `meshctl`, nodes, and devices.
2. **What a malicious or compromised authority CAN do:**
   - **Withhold or delay:** Freeze its view by refusing to serve or sync newer ops/AUMs (e.g. hiding a `Node` revocation or a new node).
   - **Under-serve or miscompile** with its issuer key: omit `Ops` in slices, withhold or invent `NodeSlots` entries (`spec/bundle/README.md` §4.1.1), miscompile `ClientView` / `GetSubscription` (e.g. point clients at entries it controls, within the bucket rules), and write `AwgLease` ops that disturb AWG addresses (`spec/oplog/README.md` §5.1 bounds this).
   - **Expose current-generation secrets:** `cred_secret[g]`, `pseudo_secret`, and `sub_secret[g]`, i.e. the credentials of every user on every node and every subscription / bundle token.
   - **A compromised authority on a public entry node** (§2.5) gets all of the above plus the full config log, i.e. **every entry address** of every bucket, and sees client IPs and session times as any entry does. This is why ADR-0004 recommends against the placement and `meshctl doctor` warns.
   - Remediation: `RemoveKey(issuer key, full)` + `Revoke(node)` + `RotateSecret(g+1)` (`ADR-0004`, `CONTROL_PLANE §7.5`), then rotating the entry addresses it knew if they are at risk.
3. **Detection and mitigation:**
   - **From signed bundles, not from `Health`.** Clients and nodes keep the last signed bundle from each authority they used. Each one is a signed, transferable statement of that authority's view: its `ChainHead`, `Seq`, `Created` and the ops of the slice. A signed bundle whose `ChainHead` stays a strict ancestor of a head in a newer signed bundle from another authority (for longer than the sync period + poll interval), or whose slice lacks an op present in another authority's signed bundle of the same audience with an older `Created`, is reported as lagging/withholding (`meshvpn status`, `meshd` alarm, uploaded to the admin). Two bundles from one issuer key with one `Seq` and different hashes are an equivocation alarm (`seq_conflict`). `Health` is unsigned and is not used as evidence (§4.6).
   - **Admin view:** `meshctl` compares `SyncDigest` (`ChainHead`, `ChainTreeDigest`, `OpsDigest`) across live authorities over mTLS bound to each authority's key; persistent divergence of one authority while others agree exposes withholding or junk.
   - **Client/node anti-rollback (`spec/bundle/README.md` §6 step 8):** Recipients never accept a `ChainHead` behind their local head or `Seq < local.seq`, and always merge `Chain` and `Ops` from valid bundles — so a stale or malicious authority cannot resurrect a revoked node or key.

---

## 9. Vectors

| Suite | What it pins down |
|---|---|
| `authority/encoding` | Canonical CBOR bytes of every request/response record (§4), unknown fields preserved/ignored, and deterministic decode error cases (§3) |
| `authority/digest` | `chain_tree_digest`, `copies_hash`, `ops_digest`, `bucket_hash`, `frontier_hash` (§5.1–§5.3), and `bundle_token` / `sub_token` derivations from `sub_secret[g]` (§5.4–§5.5) |
| `authority/invite` | Device enrollment invite JSON and `meshvpn-invite:<base64url>` encoding, round-trip parsing, and deterministic validation order (§5.6) |

```sh
python3 -I spec/vectors/authority/gen_reference.py          # rewrite spec/vectors/authority/*.json
python3 -I spec/vectors/authority/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/authority/read_reference.py         # exit 1 if any case does not re-verify
```
