# Authority and Sync Protocol v1 (`spec/proto/authority`, v0-draft)

> **Status: v0-draft** (2026-12-15). Contract C2 / authority HTTP API (`docs/ARCHITECTURE.md` §3). Until the volunteer migration milestone this format may change without a new ADR, following the v0-draft rules (`spec/CHANGELOG.md`): vectors regenerated in a separate commit, an entry in `spec/CHANGELOG.md`, and a clarification here. When text and vectors disagree, the vectors win and the text is fixed.
>
> **Draft addition (§10):** `SubmitTelemetry` (`POST /v1/telemetry`) is **draft** (`v0-draft`, part of proposed [ADR-0032](../../../docs/adr/0032-external-subscriptions.md)), with no reference vectors yet.
>
> **Draft addition (§4.4, §4.4a, §5.4.1):** `GetBundle` device Proof of Possession (`GetBundleChallenge` at `POST /v1/bundle/challenge` and `GetBundleRequest.Pop`) is **draft** (`v0-draft`, part of proposed [ADR-0036](../../../docs/adr/0036-sealed-device-view-and-pop.md)). Wire encoding vectors are in `spec/vectors/authority/encoding.json`; challenge sealing, `request_hash`, proof, and verification state-machine vectors are in `spec/vectors/devicepop/pop.json`.
>
> Defined by: [ADR-0031](../../../docs/adr/0031-authority-sync-v1.md), [ADR-0003](../../../docs/adr/0003-control-plane-crdt.md), [ADR-0004](../../../docs/adr/0004-secrets-and-credentials.md), [ADR-0016](../../../docs/adr/0016-canonical-cbor-rules.md), [ADR-0017](../../../docs/adr/0017-key-admission-and-signature-free-identity.md), [ADR-0020](../../../docs/adr/0020-sealed-box-format.md), [ADR-0021](../../../docs/adr/0021-aum-wire-format.md), [ADR-0027](../../../docs/adr/0027-control-plane-order-and-bundle.md), [ADR-0036](../../../docs/adr/0036-sealed-device-view-and-pop.md) (proposed), `spec/oplog/README.md`, `spec/bundle/README.md`, `docs/CONTROL_PLANE.md` §3–5, §8–9.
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
   - `GetBundle` responses carry an end-to-end signed `NetworkBundle` whose `SealedView` and `DeviceCreds` are encrypted to the device's key (`spec/bundle/README.md` §5.1, §5.4), so an edge proxy or mirror can neither tamper with bundle contents nor read entry addresses, SNIs, transport parameters, or credentials; `GetSubscription` relies on the edge TLS channel.

### 2.3. Caller authentication and authorization

Five caller classes exist; native control-plane endpoints authenticate callers at the TLS 1.3 handshake via **mutual TLS (Ed25519 client certificate)** unless noted otherwise:

| Caller class | Credential presented | Verified against |
|---|---|---|
| **admin** (`meshctl`) | Ed25519 mTLS client cert (`root`, `recovery`, `admin`, or `service` key) | Active key in current winning trust chain (`ChainHead`), not revoked; `SubmitOp` additionally checks the `Op` signature & scope per `spec/oplog/README.md` §6 |
| **peer authority** (`meshd`) | Ed25519 mTLS client cert (`Node.sign_key`) | Non-revoked `Node` entity in current oplog state with `"authority"` in `Node.roles` |
| **node** (`meshd`) | Ed25519 mTLS client cert (`Node.sign_key`) | Non-revoked `Node` entity in current oplog state |
| **device** (`meshvpn`) | `bundle_token` (`Authorization: Bearer <token>`, §5.4) over server-auth TLS, plus X25519 PoP (`Pop`, §4.4a, §5.4.1) on `GetBundle` (or **admin** mTLS) | `sub_secret[g]`-derived token matching an active, non-revoked `Device` whose parent `User` has `status == active (1)`; for `GetBundle`, single-use PoP verified against `Device.box_key` |
| **anonymous-with-token** (3rd-party client) | `sub_token` in URL path or `Authorization: Bearer <token>` (§5.5) | `sub_secret[g]`-derived token matching an active `User` (and non-revoked `Device`, if device-scoped) |

**Authorization matrix per endpoint** (paths are relative to the authority URL, §2.6):

| Endpoint | Method & Path | Allowed callers | Notes |
|---|---|---|---|
| `SubmitOp` | `POST /v1/ops` | **admin**, **peer authority** | Peer authority or admin may submit signed ops; op signature & scopes still checked independently against trust chain |
| `SyncDigest` | `POST /v1/sync/digest` | **peer authority**, **admin** | Admin allowed for `meshctl status` / digest audit |
| `SyncOps` | `POST /v1/sync/ops` | **peer authority**, **admin** | Admin allowed for full-replica sync (`CONTROL_PLANE`) |
| `GetBundleChallenge` *(proposed, ADR-0036)* | `POST /v1/bundle/challenge` | **device** (`bundle_token`) | Issues a single-use sealed-box PoP challenge for `Device.box_key` (§4.4a) |
| `GetBundle` | `POST /v1/bundle` | **node** (mTLS, own `node_id` only), **device** (own `device_id` via `bundle_token` + `Pop`), **admin** (mTLS, any audience) | Reject cross-node/cross-device requests with `403 forbidden`; missing/expired/invalid device `Pop` → `401` |
| `GetSubscription` | `GET /v1/sub/{token}` | **anonymous-with-token** (`sub_token`) | Also accepts `GET /v1/sub` with `Authorization: Bearer <token>` |
| `Health` | `GET /v1/health` | Unauthenticated (or any authenticated caller) | Anonymous callers get only `{Version, OK}`; authenticated callers (admin, peer authority, node mTLS) also get `network_id`, `authority_id`, `time_hlc`, `chain_head`, `ops_digest`, protocol range (§4.6) |
| `SubmitTelemetry` *(proposed, ADR-0032)* | `POST /v1/telemetry` | **device** (`bundle_token`), **node** (mTLS `Node.sign_key`) | Canonical CBOR quality & traffic report (§10); `SenderID` must match authenticated identity |

Note on `GetBundle` for devices: because `Device` in `spec/oplog/README.md` §5 holds only an X25519 `box_key` (no Ed25519 key) and `UserToken` is post-MVP (ADR-0027), `device` authenticates with **both** a `sub_secret[g]`-derived `bundle_token` (pre-PoP anti-DoS gate and revocation factor) and a single-use X25519 PoP challenge-response over `Device.box_key` (§4.4a, §5.4.1). Requiring PoP ensures that copying `bundle_token` alone (e.g., from `state.json`) does not allow fetching future bundles without access to the device's private key (ADR-0036). How the device obtains and refreshes `bundle_token`: §5.4.

### 2.4. Issuer keys of authorities (`bundle:issue`, `awg:lease`, `res:lease`)

Every bundle an authority returns from `GetBundle` is freshly minted and signed (§4.4), authorities write `AwgLease` re-leases (`spec/oplog/README.md` §5.1), and an authority named as a resource's `allocator_node` writes its `SeatLease` ops (`spec/oplog/README.md` §5.2, ADR-0032 §5). For that **each authority holds its own chain key**, the *issuer key*:

- an Ed25519 key generated on the authority host by `meshd init-keys` next to `Node.sign_key`; the private key never leaves the host;
- admitted by the owner with an `AddKey` AUM (`chain:*`, i.e. root or the recovery quorum): `Role = service`, `Weight = 0` (it never counts towards an AUM threshold), `Scopes = ["awg:lease", "bundle:issue"]` exactly, plus `"res:lease"` only while the authority is the `allocator_node` of at least one resource (granted and withdrawn by `UpdateKey`), `Label = "authority " ‖ hex(node_id)` (64 lowercase hex digits). The label is normative: it binds the issuer key to its node for the single-allocator rule (`spec/oplog/README.md` §5.2, §6 step 8b), so a `SeatLease` op signed by an issuer key is valid only for resources whose `allocator_node` is that node;
- recipients check bundle signatures and lease authors **only against the chain** (`spec/bundle/README.md` §6 step 5, `spec/oplog/README.md` §6): an issuer key outside the chain state, or without the scope, gives `unauthorized_issuer` / `no_scope`. `Node.roles` containing `"authority"` grants no signing right by itself.

**Separate from `Node.sign_key`.** `Node.sign_key` is the TLS / mTLS identity of the host (§2.2–§2.3) and lives in the config log, writable with `nodes:write`; the issuer key is a chain key, so the right to issue bundles stays under the root threshold (`chain:*`) and is listed with every other signing right in one place. The two keys are rotated and revoked independently. This separation does not protect against a compromise of the host itself: whoever owns the host has both keys (§8 p. 2).

**Revocation.** `meshctl authority remove` (and `meshctl node revoke` of an authority) writes `RemoveKey(issuer key)` into the chain together with `Revoke(node)` in the log: `forward` for a planned decommission (bundles and leases signed before stay valid), `full` on compromise (its `AwgLease` ops become invalid, so affected peers lose their leases until another authority re-leases them, `spec/oplog/README.md` §5.1; bundles signed by it fail `unauthorized_issuer` for recipients at a chain head that includes the removal). A full compromise also needs `RotateSecret(g+1)` (§8 p. 2).

The owner key keeps `bundle:issue` as well (offline bundles: `meshctl bundle export`, ADR-0027).

### 2.5. Authority on a public entry node

An authority on a host with the `entry` role (allowed by ADR-0031, warned by `meshctl doctor`) MUST NOT expose its listener on a public address:

- the native control-plane listener binds **only** to the overlay address of the node or to loopback; callers reach it through the tunnel (CONTROL_PLANE §8.1: control traffic has no open port of its own). Its self-signed Ed25519 certificate is then never visible to active probing of the public address;
- anonymous `Health` returns only `{Version, OK}` (§4.6); `network_id`, `authority_id` and digests go only to mTLS-authenticated callers;
- `GetSubscription` on such a node is served only through the tunnel or the entry cache (CONTROL_PLANE §5.5 p. 1–2), never as a public WebPKI listener on the entry's address.

### 2.6. Secret base paths and requests outside them (ADR-0043)

**Paths.** Every authority has an **API path** and a **subscription path**. A generated path is `/` followed by the unpadded base64url encoding of 16 bytes from a CSPRNG (22 characters). They are generated on the authority host, are independent of each other, of other authorities and of network keys, and are never derived or synchronized. A configured non-empty path MUST match `(/[A-Za-z0-9._~-]+)+` without `.` or `..` segments and be at least 23 bytes; no API path may equal a subscription path. An authority accepts a list of each (current first, for rotation). The empty string in a list means the root, kept only for migration (ADR-0043 §2.6).

**Authority URL.** The API path is part of the authority URL wherever one is carried (invite §5.6, `AuthorityList` §4.8, peer and node configuration). A caller builds a request URL by removing every trailing `/` from the URL's path and appending the endpoint path (`/v1/...`), keeping scheme, host, port and the base path; userinfo, query and fragment are dropped. The path is not a credential (§2.3 is unchanged), but implementations MUST redact it to `scheme://host:port` in logs, error messages and status output.

**Classification.** The server compares the request path **as received** (no percent-decoding, no cleaning, no redirect), in constant time over the secret part, on every listener:

| Listener | Request path | Class |
|---|---|---|
| main | `{api}/v1/` followed by anything, for an accepted API path | API: `/v1/...` is routed as in §4; unknown paths here give the CBOR `404` |
| main | `{sub}/v1/sub`, or `{sub}/v1/sub/{token}` with one segment other than `.` / `..` (it may be empty) | subscription (§4.5) |
| public subscription | the same two subscription forms only | subscription |
| any | everything else | **site** |

An API path is tried before a subscription path.

**Site requests** are answered by the website alone: the operator's static site, or, when none is configured, `404` with `Content-Type: text/plain; charset=utf-8` and body `404 page not found` followed by one newline, for every path and method. The response MUST NOT depend on whether the path resembles an endpoint. It carries no `ErrorResponse`, no status or header produced by the API (`401`, `403`, `405`, `415`, `WWW-Authenticate`, `Allow`, `Retry-After` of API rate limits), no project-specific header, and no message body is interpreted. No default page specific to this software exists. Rate limits and timeouts applied to site requests are the same for all of them.

Status codes of §4 and §6.3 apply **inside** the API and subscription paths only.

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
6. On commit (statuses 1 and 4 and a new copy under status 2) the authority starts an immediate sync pass towards its peers (§7.1). There is no notification endpoint: the pass uses `SyncDigest` / `SyncOps`. An accepted or merged `AUM` attached to an exact-duplicate `Op` copy (status 2, no new op copy) is still committed and persisted (updating `sigs_hash` and `chain_tree_digest`), but does not by itself trigger an immediate sync pass; peers pull it on the next periodic pass.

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

**Pagination and prefix checks (caller side):**
- If `NextCursor` is non-empty, `NextCursor` MUST differ from the request `Cursor` and the mode's result list (`Authors`, `ChainEntries`, `Buckets`, or `Hashes`) MUST be non-empty (`bad_value` otherwise).
- In `Mode: 2` (`buckets`), each returned `BucketDigest.Prefix` is checked against the queried `Prefix` (`b""` for the root query): if `len(query_prefix) < 4`, `pb.Prefix` MUST have length `len(query_prefix) + 1` and begin with `query_prefix`; if `len(query_prefix) == 4`, `pb.Prefix` MUST equal `query_prefix` (`bad_value` otherwise).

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
- **List and cursor limits (server side):** `AUMIDs` (`≤ 256`), `OpIDs` (`≤ 1024`), and `Ranges` (`≤ 256`) are enforced on both the request (§6.1) and any decoded cursor (`413 payload_too_large`). When a decoded cursor carries a range-resume skip hash (`RangeSkipHash`), its length MUST be `0` or `32` bytes (`400 bad_length` otherwise).
- **Cursor progress (caller side):** If `NextCursor` is non-empty, `NextCursor` MUST differ from the request `Cursor` and the response MUST make progress — non-empty `Ops` for `Ranges`, non-empty `AUMs` or `MissingIDs` for `AUMIDs`, or non-empty `Ops` or `MissingIDs` for `OpIDs` (`bad_value` otherwise).

### 4.4. `GetBundle` — `POST /v1/bundle`

Conditional fetch of a signed `NetworkBundle` (`spec/bundle/README.md`) for a `node` or `device` audience.

```go
type GetBundleRequest struct {
    Version         uint8      // 1, req: always 1
    NetworkID       []byte     // 2, req: 32 bytes
    Audience        Audience   // 3, req: {1: Kind (1 device | 2 node), 2: ID (1..64 bytes)}
    KnownSeq        uint64     // 4, opt: >= 1, <= 2^63 - 1, caller's current local NetworkBundle.Seq
    KnownBundleHash []byte     // 5, opt: 32 bytes, local bundle_hash
    KnownChainHead  []byte     // 6, opt: 32 bytes, local ChainHead
    KnownOpsDigest  []byte     // 7, opt: 32 bytes, ops_digest corresponding to local bundle
    KnownOpCount    uint64     // 8, opt: >= 1, <= 2^63 - 1, op_count corresponding to local bundle
    Pop             *BundlePop // 9, opt (proposed, ADR-0036): X25519 PoP (§5.4.1); required iff caller
                               //          authenticates as device (bundle_token), forbidden for node/admin mTLS
}

type BundlePop struct {
    ChallengeID []byte // 1, req: 16 bytes, from GetBundleChallengeResponse.ChallengeID
    Proof       []byte // 2, req: 32 bytes, HMAC-SHA256 proof (§5.4.1)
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

**Device PoP verification and replay protection (before conditional checks, proposed ADR-0036):**
- For **node** and **admin** callers (Ed25519 mTLS, which already proves key possession at the TLS handshake), `Pop` MUST be omitted (`400 bad_fields` if present). At wire decode, `Pop` with `Audience.Kind == 2` (node) is likewise rejected as `bad_fields`.
- For **device** callers (`Authorization: Bearer <bundle_token>`), after verifying `bundle_token` (`401 unauthorized`), active `User` / non-revoked `Device`, `Audience == {1, token.device_id}` (`403 forbidden`), and that `Device.manual != true` with 32-byte `Device.box_key` (`403 forbidden`):
  1. `Pop` MUST be present, else `401` with `ErrorResponse{Code: "pop_required"}`.
  2. The authority atomically looks up **and deletes** `Pop.ChallengeID` from its pending challenge store (single-use consumption: a failed attempt burns the challenge and cannot be retried or replayed).
  3. If `ChallengeID` is unknown or already consumed → `401` (`ErrorResponse{Code: "pop_invalid"}`).
  4. If `authority_now_unix_s > entry.expires_at` → `401` (`ErrorResponse{Code: "pop_expired"}`).
  5. If `entry.device_id != Audience.ID` → `401` (`ErrorResponse{Code: "pop_invalid"}`).
  6. Compute expected `Proof` over `(entry.nonce, Pop.ChallengeID, entry.expires_at, GetBundleRequest)` per §5.4.1 and compare in constant time; mismatch → `401` (`ErrorResponse{Code: "pop_invalid"}`).
- Challenges are authority-local and never synced across authorities (`N >= 1`): on failover or `pop_expired`, the client requests a new challenge from the target authority via `GetBundleChallenge` (§4.4a).

**Conditional and anti-rollback interplay across N ≥ 1 authorities:**
1. **Stale authority check (`Status = 3 stale`):** The authority MUST return `Status = 3` (`stale`) with no bundle iff it is behind the caller: `KnownChainHead` is present and is **not in the authority's chain store** (the caller has seen an AUM the authority has not), OR `ChainHead` equals `KnownChainHead`, `KnownOpsDigest != ops_digest` and `KnownOpCount > op_count`. The caller keeps its fresher local bundle and tries another live authority.
   - `KnownChainHead` in the chain store but **not on the winning path** (the caller is on a fork branch that lost, CONTROL_PLANE §3.6) is **not** stale: the authority issues a bundle on the winning branch (`Status = 1`). The recipient gets `chain_diverged` at `spec/bundle/README.md` §6 step 8, hands both branches to its chain store, and after fork resolution accepts the bundle. Answering `stale` here would leave a device on a losing branch stale forever.
2. **Not modified (`Status = 2 not_modified`):** If the authority's state matches the caller's (`KnownChainHead == ChainHead` and `KnownOpsDigest == ops_digest`, or `KnownBundleHash == current_bundle_hash` when no credentials/soft-state refresh is due), the authority returns `Status = 2` (`not_modified`) without sending the bundle payload. (We use HTTP `200` with `Status = 2` rather than HTTP `304` so the CBOR metadata `ChainHead` and `OpsDigest` are always delivered.)
3. **New bundle (`Status = 1 ok`):** When issuing a fresh bundle across `N ≥ 1` independent authorities, `NetworkBundle.Seq` MUST be strictly greater than `max(authority_last_seq[(network_id, audience)], KnownSeq)` (`Seq = max(last_seq, KnownSeq) + 1`). This guarantees that switching from a dead authority A (at `Seq = 10`) to a freshly synced authority B produces `Seq >= 11` instead of triggering `rollback` or `seq_conflict` in `spec/bundle/README.md` §6 step 8. The bundle is signed with the authority's issuer key (§2.4).
   - Node bundles carry `NodeKeys` (field 14) and `NodeSlots` (field 15, `spec/bundle/README.md` §4.1.1), computed by the authority; device bundles carry `SealedView` (field 17, `purpose = "device-view"`) and `DeviceCreds` (field 12, `purpose = "device-creds"`) with the current `bundle_token` (§5.4).
   - **Polling.** Nodes call `GetBundle` every 30 s (jitter ±5 s) and devices every 5 min while connected (both within §6.2; devices precede `GetBundle` with `GetBundleChallenge`). End-to-end revocation latency on a node is then bounded by `SubmitOp` → peer sync (≤ 10 s, §7.1) + node poll (≤ 35 s) + engine apply (2 s): target ≤ 50 s with live authorities.
4. **Recipient verification:** The caller always executes the full `spec/bundle/README.md` §6 verification pipeline and merges the returned `Chain` and `Ops` into its local store.

### 4.4a. `GetBundleChallenge` — `POST /v1/bundle/challenge` *(proposed, ADR-0036)*

Issues a short-lived, single-use X25519 challenge sealed to `Device.box_key` so a device caller can prove key possession in `GetBundle` (§4.4).

```go
type GetBundleChallengeRequest struct {
    Version   uint8  // 1, req: always 1
    NetworkID []byte // 2, req: 32 bytes
    DeviceID  []byte // 3, req: 1..64 bytes, Device entity id
}

type GetBundleChallengeResponse struct {
    Version     uint8  // 1, req: always 1
    ChallengeID []byte // 2, req: 16 bytes, opaque single-use challenge id
    Box         []byte // 3, req: 80 bytes, sealed box v2 (ADR-0020, purpose "pop-challenge")
                       //         encrypting raw 32-byte nonce to Device.box_key
    ExpiresAt   uint64 // 4, req: >= 1, <= 2^63 - 1, Unix seconds at which the challenge expires
}
```

**Semantics and limits:**
1. Decode and check `GetBundleChallengeRequest` per §3 (`NetworkID != authority.network_id` → `400 wrong_network`).
2. Authenticate caller via `Authorization: Bearer <bundle_token>` (§5.4): missing/invalid/expired token → `401 unauthorized`; revoked `Device`, suspended `User`, `DeviceID != token.device_id`, `Device.manual == true`, or missing 32-byte `Device.box_key` → `403 forbidden`.
3. Generate a fresh 16-byte random `ChallengeID` and 32-byte random `nonce`, set `ExpiresAt = authority_now_unix_s + 60` (default TTL `60 s`, configurable up to `120 s`), and seal `nonce` to `Device.box_key` per §5.4.1 (`Box` is `32 + 48 = 80` bytes).
4. Store `(ChallengeID -> {device_id, nonce, expires_at})` in a bounded in-memory pending-challenge cache (cap `<= 8` active challenges per `device_id`, evicting the oldest for that device; global cap `>= 65 536` entries with expired/LRU eviction).
5. Return HTTP `200` with canonical CBOR `GetBundleChallengeResponse`.

### 4.5. `GetSubscription` — `GET /v1/sub/{token}?format={fmt}`

Serves third-party client configurations over HTTPS using a `sub_secret[g]`-derived token (§5.5). Also accepts `GET /v1/sub?format={fmt}` with `Authorization: Bearer {token}`. The URL handed to a third-party client is `https://host[:port]{sub}/v1/sub/{token}` with the subscription path of §2.6.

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

Lightweight liveness and clock-skew endpoint. It exists only under an API path (§2.6).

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

### 4.8. Authority list (ADR-0042)

The `AuthorityList` entity (`spec/oplog/README.md` §5.5) is the admin-signed list of authorities of a network. It is replaced as a whole and is never compiled or edited by an authority.

**Delivery.** The authority takes the winning valid `AuthorityList` op (greatest order key, `spec/oplog/README.md` §4) and attaches its **signed bytes unchanged**: to a device bundle as `ClientView` field 11, to a node bundle returned by `GetBundle` over mTLS as `NetworkBundle` field 18 (`spec/bundle/README.md` §4). Without such an op the field is omitted. The op is never placed in the `Ops` of any bundle, and a node bundle written to a file or mirror omits field 18, because neither is sealed. The config log has no node trust level yet; until it does, every node is operated by the network owner and receives the list.

**Acceptance.** An absent field means "keep what you have". The recipient checks a present op against the chain of the verified bundle and the stored list's op, if any. The first failing check gives the result:

1. canonical `Op` decode (`spec/oplog/README.md` §2), else the decode code;
2. `Op.Network == network_id`, else `wrong_network`;
3. `Body.Entity.Type == 12`, else `not_authority_list`;
4. `spec/oplog/README.md` §6 steps 1-2 (signer), 3 (`unsupported_body`, `no_scope` with `network:write`), 6 (`future`) and 7 (`bad_body`). Steps 4, 5 and 8 do not apply (the recipient does not hold the log; an `AuthorityList` op has no `Deps`);
5. equal `op_hash` as the stored op → `unchanged`; order key not greater than the stored op's → `stale_list`. A stored op whose author is revoked in `full` mode in this chain no longer sets this floor.

Otherwise the result is `accepted` and the list replaces the stored one. A rejected list is ignored and reported; the rest of the bundle is unaffected. The stored list is re-checked for revocation of its author whenever the chain changes; a revoked list stays usable until a valid one arrives.

**Use.** Skip an entry whose node has no active issuer key in the chain (§2.4: role `service`, scope `bundle:issue`, label `authority <node_id>`). If that would skip every entry, skip none. Until an entry of a new list has answered with a valid bundle, the previous list stays as a last-resort fallback. A stored list is never replaced by an empty one.

**Selection and failover** (devices, nodes, `meshctl`):

- try the last successful entry first, then the rest in random order; at least once an hour start a round with a different entry;
- connect timeout 5 s per address; when a round runs out of time, the next starts with the entries not yet tried;
- on `stale`, rejection, HTTP error (including a plain `404` from a wrong or outdated path) or `not_modified` without a local bundle, try the next entry;
- `GetBundleChallenge` and the following `GetBundle` go to the same authority.

Nodes use the union of configured addresses and the list. Authorities add listed peers to their sync peers; peers still authenticate by the `Node` entity, not by the list.

A device that fetched no bundle while every authority address it knows was replaced, or the paths were rotated (§2.6), needs a new invite.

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
- **Delivery.** The raw 24-byte token of the current generation `g` travels in `DeviceCreds.BundleToken` (field 4, `spec/bundle/README.md` §4.3), i.e. sealed for the device key inside every device bundle, including the first one the device imports (`meshctl device add` → bundle file / QR, ADR-0027) or the enrollment invite (§5.6). The device sends `Authorization: Bearer base64url_nopad(raw)` together with PoP (§5.4.1) on `GetBundle`, and replaces its stored token with the one from every bundle it accepts.
- **Refresh after `RotateSecret(g+1)`.** The device still holds the `g` token; the authority accepts it during `g_grace` and answers with a bundle whose `DeviceCreds` carry the `g+1` token. A device offline for longer than `g_grace` loses bundle access and is re-provisioned with a new bundle file (`meshctl device export`); revoking the `Device` or suspending the `User` invalidates the token at once.
- The token is a secret: never logged, never put in a URL, stored like the device's X25519 key. With PoP (§5.4.1), `bundle_token` alone is insufficient to call `GetBundle`.

### 5.4.1. Device `GetBundle` PoP challenge and proof *(proposed, ADR-0036)*

1. **Challenge sealing (`GetBundleChallengeResponse.Box`):**
   The authority seals the raw 32-byte random `nonce` to the device's X25519 `Device.box_key` using sealed box v2 (ADR-0020):
   ```text
   purpose      = "pop-challenge"
   aad          = L("sealedbox/pop-challenge") ‖ lp(network_id) ‖ lp(device_id) ‖ u64(expires_at)
   recipient_id = device_id
   generation   = expires_at
   plaintext    = nonce   // 32 bytes; Box length = 80 bytes
   ```
   The device opens `Box` with its private key (`KeyStore.Open`, passing `purpose = "pop-challenge"` so a challenge can never be confused with `device-creds` or `device-view`).

2. **Proof computation (`BundlePop.Proof`):**
   All integers entering the derivation (`audience.Kind`, `known_seq`, `known_op_count`, `expires_at`) MUST satisfy `0 <= n <= 2^63 - 1` (`bad_value` otherwise); omitted `KnownSeq` and `KnownOpCount` encode as `0`, and omitted `Known*Hash`/`Known*Digest` encode as `b""`:
   ```text
   request_hash = BLAKE2b-256(
       L("bundle-pop-req")
       ‖ lp(network_id)
       ‖ u64(audience.Kind)
       ‖ lp(audience.ID)
       ‖ u64(known_seq)
       ‖ lp(known_bundle_hash)
       ‖ lp(known_chain_head)
       ‖ lp(known_ops_digest)
       ‖ u64(known_op_count)
   )
   proof = HMAC-SHA256(
       key = nonce,
       msg = L("bundle-pop") ‖ lp(challenge_id) ‖ u64(expires_at) ‖ request_hash
   )   // 32 bytes
   ```
   Binding `request_hash` prevents a TLS-terminating proxy from altering `Known*` or `Audience` fields under a captured proof, and hashing `nonce` via HMAC ensures `nonce` itself is never sent in plaintext.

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
   | `url` | string | req | Non-empty `https` URL with a non-empty `host`; its path is the authority's secret base path (§2.6) and MUST be kept as is. Encoders emit no userinfo, query or fragment |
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

**Security:** `bundle_token` is a bearer capability secret (§5.4); implementations MUST redact it in `String()`, `LogValue()`, and error messages. Authority URL paths are redacted likewise (§2.6).

The invite stays version `1`: an invite whose URLs have no path is valid and works while the authority accepts the root. When an `AuthorityList` is published, `meshctl` fills `authorities` from it.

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
| Max `GetBundleChallenge` request body *(proposed)* | 4 KiB | — |
| Max `GetBundleChallenge` response body *(proposed)* | 4 KiB | — |
| Max `GetBundle` request body | 4 KiB | — |
| Max `GetBundle` response body | 8 MiB | Accommodates `NetworkBundle` up to 8 MiB |
| Max `GetSubscription` response body | 1 MiB | — |
| Max `SubmitTelemetry` request body *(proposed)* | 32 KiB | `Paths` ≤ 64 items, `Usage` ≤ 128 items (§10.4) |
| Max `SubmitTelemetry` response body *(proposed)* | 4 KiB | — |
| TLS handshake / header read timeout | 10 s / 5 s | — |
| Request timeout (`SubmitOp`/`SyncDigest`/`GetBundleChallenge`/`Health`) | 15 s | `SyncOps` / `GetBundle` / `GetSubscription`: 30 s |

### 6.2. Rate limits (default token buckets, configurable)

| Endpoint | Limit | Key |
|---|---|---|
| `SubmitOp` | 60 req/min (burst 20) for admin; 300 req/min for peer authority | `key_id` / `node_id` |
| `SyncDigest` / `SyncOps` | 120 req/min (burst 30) | `node_id` / `key_id` |
| `GetBundleChallenge` *(proposed)* | 30 req/min (burst 5) per `device_id` (plus 120 req/min per source IP pre-auth guard) | `device_id` + source IP |
| `GetBundle` | 30 req/min (burst 5) | `Audience` (`node_id` or `device_id`) |
| `GetSubscription` | 30 req/min (burst 5) per token; 120 req/min per source IP | `sub_token` + source IP |
| `Health` | 60 req/min (burst 15) | source IP |
| `SubmitTelemetry` *(proposed)* | 12 req/h (burst 3) for device; 60 req/h (burst 10) for node | `device_id` / `node_id` (plus in-memory IP guard, §10.4) |

Exceeding a rate limit returns `HTTP 429 Too Many Requests` with `Retry-After` header and `ErrorResponse{Code: "rate_limited"}`.

### 6.3. HTTP status & error codes

| HTTP Status | `ErrorResponse.Code` | When |
|---|---|---|
| `400` | `bad_cbor`, `non_canonical_record`, `missing_field`, `bad_version`, `bad_length`, `bad_value`, `bad_fields`, `bad_order`, `wrong_network`, `bad_op`, `bad_format` | Malformed CBOR/schema, invalid query parameter, or mismatched `NetworkID` |
| `401` | `unauthorized`, `pop_required`, `pop_expired`, `pop_invalid` | Missing or invalid mTLS certificate or bearer token; missing, expired, or invalid device `GetBundle` PoP (§4.4, §4.4a) |
| `403` | `forbidden` | Valid identity lacks endpoint/audience permission, or node/device/key is revoked |
| `404` | `not_found` | Unknown subscription token, unknown audience, or unknown path inside an API path (§2.6) |
| `409` | `stale_seq`, `replay`, `overlapping_interval` (returned as `SubmitTelemetryResponse`) | Monotonic sequence or interval replay check failed (§10.4) |
| `413` | `payload_too_large` | Request body exceeds endpoint limit |
| `415` | `unsupported_media_type` | `Content-Type` is not `application/cbor` on CBOR POST endpoints |
| `422` | `rejected` (returned as `SubmitOpResponse` on `SubmitOp`; `bad_interval` / `clock_skew` as `SubmitTelemetryResponse` on `SubmitTelemetry`) | Signed `Op`, `AUM`, or telemetry interval failed semantic validation |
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
   - Apply returned AUMs in topological order via `chain.Add` (merges signatures per `CONTROL_PLANE §3.5` steps 5 and 7, and resolves forks deterministically per `CONTROL_PLANE §3.6`).
   - **Re-forwarding of merged signature sets:**
     - On a duplicate `aum_hash` (`chain.Add` outcome `merged`, `CONTROL_PLANE §3.5` step 5), the existing and incoming field 23 lists are merged and re-normalised (inactive and invalid pairs dropped, at most one valid pair per `key_id` — the bytewise smallest `sig` — sorted ascending by `key_id`, `ADR-0017`). Raw unnormalised signature pairs are never retained for forwarding.
     - On `merged`, the store persists the re-encoded merged AUM (`chain.Encoded`), invalidates `sigs_hash`, `chain_tree_digest`, and the state cache, and leaves `knownKeys` and `chainVersion` unchanged.
     - Propagation is **pull-only** (there is no separate push/re-forward RPC for merged signature sets): `SyncOps(AUMIDs: ...)` always serves each stored AUM re-encoded with its merged and normalised signature set, never the originally delivered bytes. Any peer whose `sigs_hash` differs pulls the AUM and merges it.
     - When two peers hold disjoint valid signature sets `{s₁}` and `{s₂}` for the same `aum_hash`, the first pull merges the pulling peer to `{s₁, s₂}` (producing a new `sigs_hash` and `chain_tree_digest`); the other peer sees the changed `sigs_hash` on a subsequent sync pass and pulls `{s₁, s₂}` as well.
     - Because `chain_tree_digest` changes on `merged`, `NegChain` entries in the negative cache (which track `chain_tree_digest`) are cleared and retried on the next pass.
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
   - Every `AUM` is signed by `root`/`recovery`, and every admin `Op` by an active chain key (`admin`/`root`/`service`). Authorities do not possess `master_secret` (`CONTROL_PLANE §4.8`) or the owner's chain keys. Their only signing key besides the TLS identity is their own **issuer key** (§2.4): a `service` chain key with weight 0 and exactly `bundle:issue` + `awg:lease`, plus `res:lease` while the authority is a resource's `allocator_node` (and then only for those resources, `spec/oplog/README.md` §6 step 8b). It cannot sign AUMs, users, nodes, resources or policy; any forged or altered `Op`/`AUM` fails ZIP-215 or scope checks at peer authorities, `meshctl`, nodes, and devices.
2. **What a malicious or compromised authority CAN do:**
   - **Withhold or delay:** Freeze its view by refusing to serve or sync newer ops/AUMs (e.g. hiding a `Node` revocation or a new node).
   - **Under-serve or miscompile** with its issuer key: omit `Ops` in slices, withhold or invent `NodeSlots` entries (`spec/bundle/README.md` §4.1.1), miscompile `ClientView` / `GetSubscription` (e.g. point clients at entries it controls, within the bucket rules), write `AwgLease` ops that disturb AWG addresses (`spec/oplog/README.md` §5.1 bounds this), and, as an `allocator_node`, write `SeatLease` ops that reassign or release seats of its resources (bounded by the sticky-holder, cooldown and source-budget rules of the seat projection, `spec/oplog/README.md` §5.4).
   - **Expose current-generation secrets:** `cred_secret[g]`, `pseudo_secret`, and `sub_secret[g]`, i.e. the credentials of every user on every node and every subscription / bundle token.
   - **A compromised authority on a public entry node** (§2.5) gets all of the above plus the full config log, i.e. **every entry address** of every bucket, and sees client IPs and session times as any entry does. This is why ADR-0004 recommends against the placement and `meshctl doctor` warns.
   - Remediation: `RemoveKey(issuer key, full)` + `Revoke(node)` + `RotateSecret(g+1)` (`ADR-0004`, `CONTROL_PLANE §7.5`), then rotating the entry addresses it knew if they are at risk.
3. **Detection and mitigation:**
   - **From signed bundles, not from `Health`.** Clients and nodes keep the last signed bundle from each authority they used. Each one is a signed, transferable statement of that authority's view: its `ChainHead`, `Seq`, `Created` and the ops of the slice. A signed bundle whose `ChainHead` stays a strict ancestor of a head in a newer signed bundle from another authority (for longer than the sync period + poll interval), or whose slice lacks an op present in another authority's signed bundle of the same audience with an older `Created`, is reported as lagging/withholding (`meshvpn status`, `meshd` alarm, uploaded to the admin). Two bundles from one issuer key with one `Seq` and different hashes are an equivocation alarm (`seq_conflict`). `Health` is unsigned and is not used as evidence (§4.6).
   - **Admin view:** `meshctl` compares `SyncDigest` (`ChainHead`, `ChainTreeDigest`, `OpsDigest`) across live authorities over mTLS bound to each authority's key; persistent divergence of one authority while others agree exposes withholding or junk.
   - **Client/node anti-rollback (`spec/bundle/README.md` §6 step 8):** Recipients never accept a `ChainHead` behind their local head or `Seq < local.seq`, and always merge `Chain` and `Ops` from valid bundles — so a stale or malicious authority cannot resurrect a revoked node or key.
   - **Device view confidentiality & PoP (ADR-0036, proposed):** Device `NetworkBundle`s seal both `ClientView` (`device-view`) and `DeviceCreds` (`device-creds`) to `Device.box_key`, and `GetBundle` requires single-use PoP of `Device.box_key` alongside `bundle_token`, preventing TLS-MITM/mirror scraping and `state.json`-only cloning.

---

## 9. Vectors

| Suite | What it pins down |
|---|---|
| `authority/encoding` | Canonical CBOR bytes of every request/response record (§4, including `GetBundleChallengeRequest`/`Response` and `GetBundleRequest.Pop`/`BundlePop`), unknown fields preserved/ignored, and deterministic decode error cases (§3) |
| `authority/digest` | `chain_tree_digest`, `copies_hash`, `ops_digest`, `bucket_hash`, `frontier_hash` (§5.1–§5.3), and `bundle_token` / `sub_token` derivations from `sub_secret[g]` (§5.4–§5.5). PoP challenge sealing, `request_hash`, `proof`, and authority verification order (§5.4.1) are covered by `devicepop/pop` (`spec/vectors/devicepop/pop.json`). |
| `authority/invite` | Device enrollment invite JSON and `meshvpn-invite:<base64url>` encoding, round-trip parsing, and deterministic validation order (§5.6) |
| `authority/url` | Request URL construction from an authority URL, validity of `AuthorityList` URLs, and classification of request paths as API, subscription or site (§2.6) |
| `oplog/authority_list` | `AuthorityList` op bytes, acceptance order and codes, version floor and revocation, winning op, usable entries (§4.8, `spec/oplog/README.md` §5.5) |

```sh
python3 -I spec/vectors/authority/gen_reference.py          # rewrite spec/vectors/authority/*.json
python3 -I spec/vectors/authority/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/authority/read_reference.py         # exit 1 if any case does not re-verify
```

---

## 10. Client and Holder Telemetry (`POST /v1/telemetry`, proposed, draft)

> **Status: draft (`v0-draft`, proposed).** Part of [ADR-0032](../../../docs/adr/0032-external-subscriptions.md) (§11, §14) and [ADR-0033](../../../docs/adr/0033-policy-groups-quotas.md) (§4.2). No test vectors exist yet; `authority/telemetry` vectors will be added in a separate commit after ADR-0032 is accepted.

### 10.1. Scope

`SubmitTelemetry` (`POST /v1/telemetry`) receives privacy-minimized, per-interval path/resource quality and seat traffic-volume reports from:

- native client devices (`meshvpn`) over server-authenticated TLS 1.3;
- gateway / holder nodes (`meshd`) over Ed25519 mTLS.

Before the native client MVP, the `meshmon` tester collector uses the same report format (ADR-0032 §14). All requests and responses use `Content-Type: application/cbor` (`Accept: application/cbor`) and canonical CBOR per [ADR-0016](../../../docs/adr/0016-canonical-cbor-rules.md) and §3.

### 10.2. Authentication and authorization

| Caller | Credential | Verified against | Constraints |
|---|---|---|---|
| **device** (`SenderKind = 1`) | `Authorization: Bearer <bundle_token>` (§5.4) | `sub_secret[g]` (accepting `g`, and `g - 1` during `g_grace`); `Device` unrevoked and parent `User.status == active (1)` | `SenderID` (`1..32` B) MUST equal the token's `device_id`, else `403 forbidden` |
| **node** (`SenderKind = 2`) | Ed25519 mTLS client cert (`Node.sign_key`, §2.3) | Non-revoked `Node` entity in current oplog state | `SenderID` (`32` B) MUST equal the mTLS `node_id`, else `403 forbidden` |

Missing or expired/unknown tokens return `401 unauthorized`; revoking a `Device` or suspending its `User` terminates telemetry acceptance immediately (`401`/`403`).

### 10.3. Schemas

```go
type SubmitTelemetryRequest struct {
    Version       uint8                // 1, req: always 1
    NetworkID     []byte               // 2, req: 32 bytes
    SenderKind    uint8                // 3, req: 1 device | 2 node
    SenderID      []byte               // 4, req: device_id (1..32 B) or node_id (32 B)
    Seq           uint64               // 5, req: 1..2^63-1, strictly monotonic per (SenderKind, SenderID)
    IntervalStart uint64               // 6, req: Unix seconds, IntervalStart % 60 == 0
    IntervalEnd   uint64               // 7, req: Unix seconds, IntervalEnd % 60 == 0, > IntervalStart
    OwnDegraded   bool                 // 8, opt: true when sender's own paths are suspect/failed or no_path
    Paths         []PathQualitySample  // 9, opt: <= 64 items, sorted by (TargetKind, TargetID, SeatIdx)
    Usage         []SeatTrafficSample  // 10, opt: <= 128 items, sorted by (ResourceID, SeatIdx, Consumer)
}

type PathQualitySample struct {
    TargetKind        uint8                // 1, req: 1 resource_seat | 2 native_path
    TargetID          []byte               // 2, req: 16 B resource_id (holders) or 1..32 B LogicalNode.Ref / provider_domain_id
    SeatIdx           uint16               // 3, opt: 0..65534; allowed iff TargetKind == 1 and sender holds the seat
    Tier              uint8                // 4, req: 1 T0 | 2 T1 | 3 T2 (monitoring tier, ADR-0032 §11)
    Profile           uint8                // 5, opt: 1 standard (default when omitted) | 2 frugal (ADR-0032 §11)
    RTTp50Ms          uint32               // 6, opt: median RTT in milliseconds
    RTTp95Ms          uint32               // 7, opt: 95th-percentile RTT in milliseconds (>= RTTp50Ms when both set)
    LossPPM           uint32               // 8, opt: 0..1_000_000, loss/failure ratio in ppm
    SuccessClass      uint8                // 9, opt: 1 ok | 2 partial | 3 degraded | 4 failed
    SuccessCount      uint32               // 10, opt: successful connections and probes in interval
    Failures          []FailureClassCount  // 11, opt: <= 16 items, failure counts by class, sorted by Class
    ThroughputBuckets []ThroughputBucket   // 12, opt: <= 8 items, momentary goodput histogram, sorted by Bucket
}

type FailureClassCount struct {
    Class uint8   // 1, req: 1 timeout | 2 rst | 3 ip_block | 4 sni_block | 5 fp_block
                  //         | 6 volume_freeze | 7 udp_blackhole | 8 throttle | 9 auth_failed | 10 other
    Count uint32  // 2, req: >= 1
}

type ThroughputBucket struct { // instantaneous live-flow or probe goodput histogram (kbps, no floats)
    Bucket uint8   // 1, req: 0 (< 128) | 1 (128..511) | 2 (512..2047) | 3 (2048..10239)
                   //         | 4 (10240..51199) | 5 (51200..199999) | 6 (>= 200000) kbps
    Count  uint32  // 2, req: >= 1, number of momentary samples in this bucket
}

type SeatTrafficSample struct {
    ResourceID []byte  // 1, req: 16-byte resource_id (or 1..32 B LogicalNode.Ref / provider_domain_id if SeatIdx omitted)
    SeatIdx    uint16  // 2, opt: 0..65534; present when reporting for a held seat
    Consumer   []byte  // 3, opt: 1..32 B (omitted for direct device; uid_N 16 B or node_id 32 B for gateway breakdown)
    UpBytes    uint64  // 4, req: bytes uploaded in [IntervalStart, IntervalEnd)
    DownBytes  uint64  // 5, req: bytes downloaded in [IntervalStart, IntervalEnd)
    ProbeBytes uint64  // 6, opt: monitoring probe bytes included in UpBytes + DownBytes (<= UpBytes + DownBytes)
    DemandBps  uint64  // 7, opt: EWMA offered rate before shaping in bytes/s (input to core/quota.Pace, ADR-0033 §4.2)
}

type SubmitTelemetryResponse struct {
    Version          uint8   // 1, req: always 1
    Status           uint8   // 2, req: 1 accepted | 2 duplicate | 3 rejected
    AcceptedSeq      uint64  // 3, req: highest accepted Seq for (SenderKind, SenderID) at this authority
    ServerTime       uint64  // 4, req: authority current Unix seconds
    NextMinIntervalS uint32  // 5, opt: server-advised minimum batch interval in seconds
    Reason           string  // 6, opt: error code; req iff Status == 3, forbidden otherwise
}
```

### 10.4. Replay protection, cadence, size caps, and rate limits

1. **Interval and clock skew:** `IntervalStart` and `IntervalEnd` MUST be multiples of `60`, with `0 < IntervalEnd - IntervalStart <= 3600` and `|IntervalEnd - authority_now| <= 600` s (`422`, `SubmitTelemetryResponse{Status: 3, Reason: "bad_interval" | "clock_skew"}`).
2. **Replay protection (`Seq` + `Interval`):** Each authority retains `(last_seq, last_interval_end, last_req_hash)` per `(SenderKind, SenderID)` across the raw retention window (14 days):
   - exact retry (`Seq == last_seq` and matching BLAKE2b-256 of the canonical request bytes) → HTTP `200`, `Status = 2` (`duplicate`);
   - `Seq <= last_seq` with a different payload → HTTP `409`, `Status = 3`, `Reason = "stale_seq"` (or `"replay"`);
   - `IntervalStart < last_interval_end` → HTTP `409`, `Status = 3`, `Reason = "overlapping_interval"`.
   - When failing over between live authorities, a sender keeps incrementing its local monotonic `Seq`, so the new authority sees `Seq > last_seq` without requiring synchronous cross-authority state.
3. **Reporting cadence:** Clients batch reports every **900 s** (15 min) in `T0` and every **300 s** (5 min) in `T1`/`T2` (ADR-0032 §14).
4. **Size caps:** Request body ≤ **32 KiB** (`413 payload_too_large`), `Paths` ≤ `64`, `Usage` ≤ `128`; response body ≤ **4 KiB**; request timeout `15 s`.
5. **Rate limits:** Default token buckets: **12 req/h** (burst `3`) per `device_id`; **60 req/h** (burst `10`) per `node_id`; plus an in-memory per-source-IP DDoS guard (`120 req/min`, burst `20`) with zero IP persistence. Excess returns `HTTP 429` (`Retry-After` + `ErrorResponse{Code: "rate_limited"}`).

### 10.5. Privacy invariants

- **No destinations:** Reports NEVER carry destination IPs, domain names, `eTLD+1` baselines (`CLIENT.md` §5.7), URLs, SNIs, or DNS queries.
- **No hardware identifiers:** Reports NEVER carry MAC addresses, hostnames, interface names, Wi-Fi SSIDs, or BSSIDs.
- **No client IP stored:** Authorities derive a coarse cohort `(country, ASN)` (optionally with `network_type` when known, written `CC/AS<n>` or `CC/AS<n>/<network_type>`) **server-side in memory** from the TLS peer IP via an offline IP→ASN database (`ROUTING.md` §7) and discard the peer IP immediately. Reverse proxies / CDNs in front of an authority MUST disable access-log IP retention.
- **Coarsened time and k-anonymity:** Timestamps are rounded to 60 s boundaries. Cohort quality aggregates require **≥ 5 distinct devices** (`DeviceCount >= 5`); smaller cohorts roll up (`CC/AS<n>/<network_type> → CC/AS<n> → CC → global`) and are never exposed below threshold.

### 10.6. Trust model, `StateRecord` aggregation, and retention

Client reports (`SenderKind = 1`) are **untrusted** (ADR-0032 §14):

1. **Trusted accounting wins:** Gateway node (`SenderKind = 2`) counters and provider counters (`ExternalSubSnapshot.QuotaUpload + QuotaDownload`) are authoritative. Client byte reports never overwrite gateway counters and in `direct` delivery only **split** the provider delta among active seats.
2. **Median quality with bounded weight:** Cohort quality is aggregated per `(resource_id, cohort)` only when `DeviceCount >= 5`, capping each `device_id` to at most one vote per window (weight `≤ 1/5`) and removing outliers via MAD (Median Absolute Deviation) before taking the median.
3. **Hint isolation:** One user's reports affect only that user's own hints (such as `OwnDegraded` for reclaiming a lent `direct` seat), never another user's routing view.
4. **Revocation:** Revoking `Device` or suspending `User` ends telemetry acceptance immediately (§10.2).

Authorities materialize accepted reports into State Gossip `StateRecord`s (`spec/extsub/README.md` §4.5, `<id>` = lowercase hex of 16-byte `resource_id`, `<period>` = decimal Unix second of period start):

- **`tele/<id>/<cohort>` (`TeleCohort`):** Published when `DeviceCount >= 5` in the aggregation window. Uses the quality fields of `MonState` 4–7 plus `DeviceCount`, `OwnDegraded`, and `Failures`:

```go
type TeleCohort struct {
    Version     uint8                // 1, req: always 1
    ResourceID  []byte               // 2, req: 16 bytes
    Cohort      string               // 3, req: "CC/AS<n>" or "CC/AS<n>/<network_type>"
    WindowEnd   uint64               // 4, req: Unix seconds (WindowEnd % 60 == 0)
    DeviceCount uint32               // 5, req: >= 5 distinct devices
    RTTp50Ms    uint32               // 6, opt: MAD-filtered median RTT (ms)
    RTTp95Ms    uint32               // 7, opt: MAD-filtered p95 RTT (ms)
    SuccessPPM  uint32               // 8, opt: 0..1_000_000, median success ratio
    Goodput     uint64               // 9, opt: median instantaneous goodput (bytes/s, derived from ThroughputBuckets)
    OwnDegraded bool                 // 10, opt: true when cohort quorum indicates own paths degraded (ADR-0032 §7/§11)
    Failures    []FailureClassCount  // 11, opt: aggregated failure classes, sorted by Class
}
```

- **`usage/res/<id>/<period>/<seat>` (`SeatUsage`) and `usage/res/<id>/<period>/attr` (`DirectUsageAttribution`):**
  - For **`gateway`** seats, the holding gateway node's `SeatUsage` (`spec/extsub/README.md` §4.5: `Up`, `Down`, `Probe`, `Consumers[]`, `LastActive`) is authoritative.
  - For **`direct`** seats, over each 15-minute window, let `Δ_provider` be the non-negative delta of `(QuotaUpload + QuotaDownload)` from `ExternalSubSnapshot` (`res/<id>/snap`), `C_s = UpBytes + DownBytes` reported by active seat `s`'s holder, and `Σ_client = Σ_s C_s`:
    - when `Σ_client >= 0.8 × Δ_provider` (or `Δ_provider == 0`), each active seat `s` receives attributed bytes `floor(Δ_provider × C_s / Σ_client)` (with remainder distributed deterministically by `seat_idx asc`) in `usage/res/<id>/<period>/<seat>` (`SeatUsage`), and `ShortfallStreak` resets to `0`;
    - when `Σ_client < 0.8 × Δ_provider` for **≥ 3 consecutive windows** (`ShortfallStreak >= 3`), the authority sets `Unreliable = true` (`attribution_unreliable`), raises an operator alert, and splits `Δ_provider` equally across the `N_active` active seats (`Δ_provider / N_active`).
  - `core/quota.Pace` (`pace/<id>`, ADR-0033 §4.2) consumes `U = max(provider_used, Σ trusted gateway counters + attributed direct usage)` and per-consumer `DemandBps`.

```go
// usage/res/<id>/<period>/attr — written by authorities for direct resources.
type DirectUsageAttribution struct {
    Version         uint8   // 1, req: always 1
    ResourceID      []byte  // 2, req: 16 bytes
    PeriodStart     uint64  // 3, req: Unix seconds
    WindowEnd       uint64  // 4, req: Unix seconds
    ProviderDelta   uint64  // 5, req: delta of provider (upload + download) in window, bytes
    ClientSum       uint64  // 6, req: sum of client-reported (UpBytes + DownBytes) in window, bytes
    ShortfallStreak uint16  // 7, req: consecutive windows with ClientSum < 0.8 * ProviderDelta
    Unreliable      bool    // 8, opt: true iff ShortfallStreak >= 3 (attribution_unreliable)
}
```

**Retention (ADR-0032 §14):** Raw accepted reports (and per-sender replay state / device hints) are retained for **14 days** and then purged; anonymized cohort aggregates (`tele/<id>/<cohort>`) and period usage summaries (`usage/res/<id>/<period>/...`) are retained for **180 days** and then purged.
