# `NetworkBundle` and `ClientView` (spec v0-draft)

> **Status: v0-draft** (2026-12-15). Contract C11 of `docs/ARCHITECTURE.md`. Until volunteer
> migration this format may change without a new ADR (`spec/CHANGELOG.md`). When text and vectors
> disagree, the vectors win and the text is fixed.
>
> Defined by: ADR-0027 (bundle over any channel, anti-rollback), ADR-0016 (canonical CBOR),
> ADR-0017/0021 (signature-free identity, `key_id`, domain-separated signatures), ADR-0020
> (sealed box v2), ADR-0030 (`k-node` delivery, `ProbeSink`, `Bucket` propagation),
> ADR-0032 (proposed: `NodeExtCreds` field 16, `LogicalNode.Provider` field 7, `LogicalNode.Standing` field 8),
> ADR-0036 (proposed: `SealedView` field 17, `device-view` sealed box),
> `docs/CLIENT.md` §6.4, §7, §9, §10. Vectors: `spec/vectors/bundle/`.

## 1. What this is

- **`NetworkBundle`** — the state of the network for **one recipient** (a device or a node), as a
  single signed container that may travel over **any** channel: inside a tunnel from any node, a
  mirror (CDN, static hosting), a file, a QR code. The channel is not trusted: the recipient checks
  the trust chain, the issuer's signature and rights, freshness and anti-rollback itself (§6).
- **`ClientView`** — the per-device projection a client works from: entry points of the device's
  bucket with public addresses and transports, logical identities of other nodes (no public
  addresses), candidate paths, filtered edge estimates, exit classes and tactics parameters. It is
  carried inside a device bundle sealed for the device key (`SealedView`, sealed box v2, purpose
  `device-view`, §5.4) or in an unsigned local debug fixture file (`ViewFixture`, §4.5,
  `meshvpn up --view <file>`). The client derives its **effective view** from it by dropping
  expired soft state (§7).
- **`DeviceCreds`** — the device's per-node credentials, sealed for the device key (sealed box v2,
  purpose `device-creds`, §5).
- **`EdgeSnapshot`** — a node-signed edge measurement (soft state, CLIENT §9). Raw snapshots go only
  to nodes; devices receive filtered `EdgeEstimate`s inside `ClientView`.

### 1.1. Why the view is issued, not computed from operations

ADR-0027 says the recipient "computes the state itself". For devices this is only partly possible:
- the device slice of the config log (CONTROL_PLANE §8.4) contains its own User / Device / Plan and
  tactics, but **not** the Node entities of the whole network — they would reveal every entry address
  to every client, which buckets forbid (CLIENT §7.2 p. 2);
- device credentials are values derived by the authority (CONTROL_PLANE §5.1), not operations.

So `ClientView` is a **derived record** signed by the issuer, exactly like `NodeSlots` in a node
bundle (§4.1.1, CONTROL_PLANE §8.4). The issuer's rights come from the trust chain (§6 step 5), so
a channel or mirror cannot forge it; a malicious issuer can only under-serve or miscompile. Issuers
are the **issuer keys of the authorities** — one chain key per authority, role `service`, weight 0,
scopes exactly `awg:lease` and `bundle:issue`, separate from `Node.sign_key`
(`spec/proto/authority/README.md` §2.4, which also covers revocation) — and the owner's key for
offline bundles (`meshctl bundle export`, ADR-0027 p. 1). The bundle also carries the original signed
operations of the device slice (`ops`), which the client verifies and applies per
`spec/oplog/README.md` (§8).

## 2. Encoding rules (common)

- Canonical CBOR per ADR-0016; decoders **reject** non-canonical input with the codes of `core/cbor`
  (`non_minimal`, `key_order`, `duplicate_key`, `indefinite_length`, `float`, `tag`,
  `simple_value`, `invalid_utf8`, `trailing_bytes`, `truncated`, `malformed`, `int_range`,
  `key_type`, `record_key`), and records not in their schema-canonical form with
  `non_canonical_record` (ADR-0016 amendment 2026-12-11).
- A **record** is a map with unsigned integer keys. "req" fields are always present (even as `0`,
  `""`, `h''` or `[]`); "opt" fields are omitted when empty (`0`, `false`, `""`, `h''`, `[]`, `{}`),
  never written empty or `null`. Field numbers are never reused.
- A value of the wrong CBOR type gives `type`.
- **Unknown fields** of every record are preserved byte for byte, are part of every hash and
  signature, and are ignored by logic. A decoder must re-encode a record (known + unknown fields) to
  exactly the input bytes.
- Hashes are BLAKE2b-256; `L`, `lp`, `u64` are the primitives of CONTROL_PLANE §5.1a.
- Times are HLC values (`uint64`, physical milliseconds `<< 16 | counter`), as in AUM `Created`.
  Durations are unsigned milliseconds. No floats: ratios are parts per million (`_ppm`).
- Independently signed records embedded in a bundle (AUM, `Op`, `EdgeSnapshot`) are carried as
  **byte strings** holding their own canonical encoding, so they are verified and forwarded without
  re-encoding. Parts covered only by the bundle signature (`NodeSlots`, and `ClientView` before
  sealing into `SealedView`) are nested maps or sealed canonical records.
- **Signatures** (field 23 of signed records) are as in AUM (ADR-0021 p. 2): an array of pairs
  `[key_id (32 bytes), sig (64 bytes Ed25519)]`; the record hash excludes field 23 (ADR-0017); the
  signed message is `L(<label>) ‖ hash` with a per-record domain label (§3).
- **Refs** (`ref`, `id`, `node`, `entry`, `exit`, `hops`, `from`, `to`, `target`) are opaque,
  view-scoped byte strings of 1..32 bytes. They are pseudonymous node / endpoint / path identifiers
  chosen by the issuer: they need not be `node_id`, and the issuer may use per-bucket pseudonyms.
  All refs of one `ClientView` (entry refs, node refs, overlay inbound refs,
  path ids) share **one namespace**.
- Byte strings and text strings are ordered **bytewise lexicographically** (a proper prefix sorts
  first); a list said to be "sorted" is strictly ascending (so it has no duplicates).

## 3. Hashes and signed messages

| Record | Hash (identity) | Signed message |
|---|---|---|
| `NetworkBundle` | `bundle_hash = BLAKE2b-256(CBOR without field 23)` | `L("bundle") ‖ bundle_hash` (= `00 11 ‖ "meshvpn/v1/bundle" ‖ bundle_hash`, 51 bytes) |
| `EdgeSnapshot` | `snapshot_hash = BLAKE2b-256(CBOR without field 23)` | `L("edge-snapshot") ‖ snapshot_hash` |
| `Op` (opaque here) | `op_hash = BLAKE2b-256(CBOR without field 23)` (CONTROL_PLANE §2) | `L("op") ‖ op_hash` (`spec/oplog/README.md`) |
| AUM | `aum_hash` (CONTROL_PLANE §3.4) | `L("aum") ‖ aum_hash` |

## 4. Schemas

Notation as in CONTROL_PLANE §3.4: `// <field>, req|opt: <meaning>`.

### 4.1. `NetworkBundle`

```go
type NetworkBundle struct {
    Version     uint8        // 1, req: always 1
    NetworkID   Hash         // 2, req: 32 bytes, aum_hash(Genesis)
    Audience    Audience     // 3, req: who this bundle is for
    Seq         uint64       // 4, req, >= 1: issuer's bundle counter for this (network, audience)
    Created     HLC          // 5, req: informative, not used for ordering
    NotAfter    HLC          // 6, req, > Created: a new import is refused after it (§6 step 6)
    Chain       [][]byte     // 7, req: AUMs from Genesis to the head, in order, one linear path
    ChainHead   Hash         // 8, req: 32 bytes, aum_hash of the last AUM of Chain
    Ops         [][]byte     // 9, opt: signed Op records of the recipient's slice, sorted by op_hash
    Snapshots    [][]byte         // 10, opt: EdgeSnapshot records; node audience only
    View         *ClientView      // 11, deprecated (ADR-0036): formerly plaintext ClientView; forbidden on
                                  //          the wire in favor of field 17 SealedView (field number not reused)
    DeviceCreds  []byte           // 12, opt: sealed DeviceCreds (§5.1); device audience only, required there
    Mirrors      []string         // 13, opt: URLs where newer bundles for this audience may appear
    NodeKeys     []NodeKeyBox     // 14, opt: sealed K_N[g] per secret generation (§5.2), sorted by generation;
                                  //          node audience only
    NodeSlots    *NodeSlots       // 15, opt: device slots this node serves and their windows (§4.1.1);
                                  //          node audience only
    NodeExtCreds []NodeExtCredBox // 16, opt (proposed, ADR-0032): sealed external outbound creds for a
                                  //          gateway node (§5.3), sorted by (ResourceID, SeatIdx); node audience only
    SealedView   []byte           // 17, opt (proposed, ADR-0036): sealed ClientView (§5.4);
                                  //          device audience only, required there
    AuthorityList []byte          // 18, opt (ADR-0042): signed AuthorityList op bytes; node audience
                                  //          only (devices get ClientView field 11)
    Signatures   [][2][]byte      // 23, req: [key_id, sig] pairs over L("bundle") ‖ bundle_hash
}

type NodeKeyBox struct {
    Generation uint64  // 1, req: secret generation g (0 <= g <= 2^63 - 1)
    Box        []byte  // 2, req: sealed box v2 (ADR-0020, purpose "k-node") encrypting 32-byte K_N[g]
}

// Proposed by ADR-0032 (v0-draft).
type NodeExtCredBox struct {
    ResourceID []byte // 1, req: 16-byte Resource entity id
    SeatIdx    uint16 // 2, req: 0..65534, leased seat index
    Box        []byte // 3, req: sealed box v2 (ADR-0020, purpose "node-ext-creds") encrypting NodeExtOutbound (spec/extsub §4.4)
}

type Audience struct {
    Kind uint8   // 1, req: 1 device | 2 node
    ID   []byte  // 2, req: 1..64 bytes; device_id (Device entity id) or node_id
}
```

Fields by audience (`bad_fields` otherwise):

| Audience | Required | Forbidden |
|---|---|---|
| 1 device | 12, 17 | 10, 11, 14, 15, 16, 18 (raw snapshots, plaintext view, node keys, node slots, and gateway external creds never go to devices, CLIENT §7.2 p. 5, §9, ADR-0030, ADR-0032, ADR-0036; the authority list goes to devices only sealed, ADR-0042) |
| 2 node | — | 11, 12, 17 |

Field 18 (and `ClientView` field 11) carries the original bytes of one signed `AuthorityList` op
(`spec/oplog/README.md` §5.5). Its contents are not part of bundle verification: the recipient applies
`spec/proto/authority/README.md` §4.8 after §6, and a rejected list does not reject the bundle. An
absent field means "keep the stored list". Field 18 is present only in a node bundle returned by
`GetBundle` over mTLS; `AuthorityList` ops never appear in `Ops`.

Because `SealedView` (field 17) and `DeviceCreds` (field 12) are sealed to the device key and signed over the ciphertext, device bundles reveal no entry addresses, SNIs, transport parameters, or credentials to mirrors or caches (ADR-0036). `Mirrors` carry no secret, but a mirror URL is as blockable as an entry address: issue per-bucket mirror lists, not one global list.

#### 4.1.1. `NodeSlots` (node audience, field 15)

The node's input for the acceptance window (CONTROL_PLANE §5.1a acceptance window, `installed_set`). It is
computed by the issuer from `User`, `Device`, `Plan` and `AwgLease` state and `pseudo_secret`; the node
never receives `User` / `Device` ops (they carry `user_id`, which would break the pseudonymity of
CONTROL_PLANE §5.3). Like `ClientView`, it is a derived record covered only by the bundle signature;
the node cannot check that the list is complete (accepted limitation, CONTROL_PLANE §8.4).

```go
type NodeSlots struct {
    SecretGen  uint64      // 1, req: current secret generation g (0 <= g <= 2^63 - 1)
    GRotatedAt uint64      // 2, opt: Unix seconds of the RotateSecret that made g current
    GGrace     uint64      // 3, opt: seconds; g-1 is accepted while now < GRotatedAt + GGrace
    Slots      []NodeSlot  // 4, req (may be []): sorted by (UID, Slot), strictly ascending
}

type NodeSlot struct {     // one device slot (uid_N, d) allowed on this node
    UID          []byte         // 1, req: 16 bytes, uid_N (CONTROL_PLANE §5.1a), never user_id
    Slot         uint64         // 2, req: d
    CredGen      uint64         // 3, req: c (User.cred_gen)
    CChangedAt   uint64         // 4, opt: Unix seconds, when c became current (CONTROL_PLANE §5.2)
    CGrace       uint64         // 5, opt: seconds, c_grace of that change (User.cred_grace)
    SlotGen      uint64         // 6, req: c_d (Device.slot_gen)
    CdChangedAt  uint64         // 7, opt: Unix seconds, when c_d became current
    CdGrace      uint64         // 8, opt: seconds, c_d_grace of that change (Device.slot_grace)
    Interval     uint64         // 9, opt: seconds, timer rotation interval (0 / omitted: no timer)
    SoftExpiry   uint64         // 10, opt: seconds (Plan.soft_expiry; needed only with Interval)
    AWG          []NodeAwgPeer  // 11, opt: AWG peers of this slot, sorted by SlotGen
}

type NodeAwgPeer struct {  // the resolved lease of peer (uid_N, d, SlotGen) on this node
    SlotGen uint64  // 1, req: c_d or c_d - 1 (the latter only during c_d_grace)
    IPv4    []byte  // 2, opt: 4 bytes, pinned lease address (CONTROL_PLANE §5.1a, spec/oplog §5.1)
    IPv6    []byte  // 3, opt: 16 bytes, computed address (omitted for a conflict loser)
}
```

- **Units.** Unlike the rest of this spec (§2: HLC and milliseconds), times here are **Unix seconds**
  and durations **seconds**, exactly the units of the window and of the `creds/window*` vectors. The
  issuer derives `*ChangedAt` from the winning op of the generation field: `floor(physical(Op.Time) /
  1000)` (`spec/oplog/README.md` §5, grace fields).
- An omitted `*Grace` means 0: the previous generation is not accepted at all.
- A slot without `AWG` gets no AWG peer (no lease, or no AWG inbound on this node). A peer without
  `IPv4` and `IPv6` is never listed (§6.4). For `awg` the node installs only `(g, c)`: G = {g},
  C = {c} (ADR-0030, `creds/window_set`), so `AWG` never needs peers of `g − 1` or `c − 1`.
- Node bundles carry **no** `AwgLease` ops in `Ops`: the lease history grows without bound and
  would eventually push the bundle past the `GetBundle` size cap, stopping every update, revocations
  included. `NodeSlots` is authoritative: the node installs and removes AWG peers from it alone.
- `SecretGen` must be the largest `NodeKeys.Generation` when field 14 is present (§6.4).
- **`K_N[g − 1]` lifetime.** The node deletes `K_N[g − 1]` (and every credential derived from it) at
  `GRotatedAt + GGrace` from the last accepted bundle, **without** waiting for a new bundle, so a
  node cut off from all authorities still drops the old generation on time; it also deletes every
  `K_N` not present in the newest accepted `NodeKeys`. Key material is held in memory buffers that
  are zeroized on deletion, is never logged, printed or put in an error, and types that carry it
  (`K_N`, credentials, `DesiredNode`) implement redacting `String` / `LogValue` (C8, `core/node`).

### 4.2. `ClientView`

```go
type ClientView struct {
    Version     uint8            // 1, req: always 1
    DeviceID    []byte           // 2, req: = Audience.ID of the bundle
    Bucket      []byte           // 3, req: 1..32 bytes, the device's entry bucket (ROUTING §11)
    Entries     []EntryPoint     // 4, req (may be []): public entry points of this bucket, sorted by ref
    Nodes       []LogicalNode    // 5, req (may be []): logical identities, sorted by ref
    Paths       []CandidatePath  // 6, opt: issued candidate paths, sorted by id
    Edges       []EdgeEstimate   // 7, opt: filtered edge estimates, sorted by (from, to)
    ExitClasses []ExitClass      // 8, opt: sorted by name
    Tactics     Tactics          // 9, req
    ProbeSink   *ProbeSink       // 10, opt: in-tunnel HTTP probe-sink convention (§4.2.1, ADR-0030)
    AuthorityList []byte         // 11, opt (ADR-0042): signed AuthorityList op bytes (§4.1)
}

// ProbeSink describes the built-in in-tunnel HTTP probe target served by exit nodes (ADR-0030).
type ProbeSink struct {
    Address []byte   // 1, opt: 4 or 16 bytes; when omitted, client probes the exit's LogicalNode.Overlay
    Port    uint16   // 2, req: 1..65535, plaintext HTTP port reachable only inside the tunnel
    Paths   []string // 3, opt: supported path templates, sorted strictly ascending, each starting with "/";
                     //         when omitted, defaults to ["/bytes/<n>", "/generate_204", "/hold", "/ping"]
}

// EntryPoint: a public inbound of an entry node, given only to its bucket.
type EntryPoint struct {
    Ref       []byte     // 1, req: endpoint ref (target of a NodeCred)
    Node      []byte     // 2, req: ref of the LogicalNode this endpoint belongs to
    Bucket    []byte     // 3, req: bucket the endpoint is issued to; must equal ClientView.Bucket
    Address   []byte     // 4, req: public IP, 4 or 16 bytes (an address, never a domain: CLIENT §11.2)
    Port      uint16     // 5, req: 1..65535
    Transport Transport  // 6, req
    NotAfter  HLC        // 7, opt: the endpoint is dropped from the effective view after it
}

// LogicalNode (L1): overlay identity only. There is deliberately no field for a public
// address or a public transport (CLIENT §7.2 p. 1, §7.4); see §9 for the projection rule.
type LogicalNode struct {
    Ref      []byte            // 1, req
    Overlay  []byte            // 2, req: overlay (private, unblockable) address, 4 or 16 bytes
    Inbounds []OverlayInbound  // 3, opt: overlay-only inbounds for the client's inner hop, sorted by ref
    Region   string            // 4, opt: coarse region hint, e.g. "EU"
    Caps     uint64            // 5, opt: bit 0 UDP, bit 1 IPv6, bit 2 exit; unknown bits ignored
    Tags     []string          // 6, opt: sorted
    Provider []byte            // 7, opt (proposed, ADR-0032): 1..32 bytes, opaque provider failure-domain id
                               //        (16-byte provider_domain_id, spec/extsub §3.3); omitted for native nodes
    Standing uint8             // 8, opt (proposed, ADR-0032 §7): 1 normal (= omitted), 2 reserve: the exit is a
                               //        seat whose beneficiary is this device's user; not offered while the
                               //        device's own paths are healthy (down-ranking), used on degradation
    ExitTrust uint8            // 9, opt (proposed, ADR-0032 §10): 0..100, how legitimate the exit IP looks;
                               //        input to class policies; omitted = unknown
}

// OverlayInbound: listens only on the overlay address; its TLS/Reality keys differ from any
// public inbound (CLIENT §6.2). Credentials for it are accepted only here, not on a public port.
type OverlayInbound struct {
    Ref       []byte     // 1, req: inbound ref (target of a NodeCred)
    Port      uint16     // 2, req: 1..65535
    Transport Transport  // 3, req: protocol of the client's inner hop to this node
}

type Transport struct {
    Protocol string             // 1, req: protocol name as in creds/protocols ("vless", "trojan",
                                //         "hysteria2", "naive", "awg", "ss2022_...", "vmess"), or
                                //         "socks" for the inner hop of a gateway exit (§4.2.3)
    Params   map[string]Scalar  // 2, opt: engine parameters (security, sni, reality public key,
                                //         short id, xhttp path/mode, fingerprint, ...);
                                //         values are text, bytes, uint or bool
}

// CandidatePath: one record carries either topology visibility variant (CLIENT §7).
type CandidatePath struct {
    ID       []byte    // 1, req
    Entry    []byte    // 2, req: ref of the entry LogicalNode (must have an EntryPoint)
    Exit     []byte    // 3, req: ref of the exit LogicalNode (target of the client's inner hop)
    Hops     [][]byte  // 4, opt: variant B — node refs after the entry, the last one = Exit
    Token    []byte    // 5, opt: opaque-path variant — label resolved by the entry, 1..64 bytes
    Estimate *Estimate // 6, opt: prior cost of the whole path
    NotAfter HLC       // 7, opt: the path is dropped from the effective view after it
}

type EdgeEstimate struct {      // filtered node -> node estimate (variant B); no transport field
    From     []byte    // 1, req: LogicalNode ref
    To       []byte    // 2, req: LogicalNode ref
    Estimate Estimate  // 3, req
}

type Estimate struct {
    RTTp50     uint32  // 1, req: ms
    RTTp95     uint32  // 2, opt: ms
    LossPPM    uint32  // 3, opt: 0..1_000_000
    GoodputKbps uint32 // 4, opt
    FreezePPM  uint32  // 5, opt: 0..1_000_000, share of windows with a freeze
    NotAfter   HLC     // 6, req: soft state, ignored after it
}

type ExitClass struct {         // "exit => destination class" capability (ROUTING §6.3)
    Name  string    // 1, req: traffic class, e.g. "generic", "banking"
    Exits [][]byte  // 2, req, non-empty: LogicalNode refs allowed as exits, sorted
}

type Tactics struct {           // CLIENT §4.7, §4.8, §5.4, §5.5 as data, not code
    SoftExpiryMs uint64         // 1, req: status warns when the bundle is older (CLIENT §10.4)
    Probe        ProbeBudget    // 2, req
    Switching    Switching      // 3, req
    Classes      []ClassPolicy  // 4, opt: sorted by name
    WarmStandby  bool           // 5, opt
    FirstHop     []string       // 6, opt: protocols allowed on the first hop here; empty = all; sorted
    Nesting      [][2]string    // 7, opt: allowed [outer, inner] protocol pairs (CLIENT §4.4 matrix)
}

type ProbeBudget struct {
    HandshakesPerHour  uint32   // 1, req
    BytesPerHour       uint64   // 2, req
    ParallelTLSPerSNI  uint32   // 3, req
    StaggerMs          uint32   // 4, req: delay between staggered candidates
    NewTLSIntervalMs   uint64   // 5, req: min interval of new TLS to one non-active entry
}

type Switching struct {
    UpgradeGainPPM  uint32      // 1, req: e.g. 150000 = 15 %
    UpgradeHoldMs   uint64      // 2, req: e.g. 300000
    MinPathLifeMs   uint64      // 3, req: e.g. 600000
    FreezeMs        uint64      // 4, req: T_freeze of an inner stream
    MaxHops         uint8       // 5, req: 1..4 (nodes per path, default 3)
}

type ClassPolicy struct {
    Name      string  // 1, req
    PinMs     uint64  // 2, req: T_pin (CLIENT §4.7), e.g. 1800000
    MaxRTTMs  uint32  // 3, opt
    NeedsUDP  bool    // 4, opt
    MaxHops   uint8   // 5, opt: overrides Switching.MaxHops for the class, 1..4
}
```

`Scalar` keys are text, ordered as canonical CBOR map keys; values of another CBOR type give `type`.

#### 4.2.1. Probe-sink convention (`ProbeSink`)

Exit nodes (`meshd`) run a lightweight plaintext HTTP probe-sink reachable **only** from inside a
tunnel (never bound to a public interface; CLIENT §5.2, ADR-0030). `ClientView.ProbeSink` tells the
client how to reach it:

- **Target address:** if `ProbeSink.Address` is present (4 or 16 bytes, e.g. loopback `127.0.0.1`
  as seen from the exit or a dedicated overlay IP), the client dials `(ProbeSink.Address, Port)`
  through the path under test. If `ProbeSink.Address` is omitted, the client dials
  `(exit.Overlay, Port)` where `exit` is the path's exit `LogicalNode`.
- **L3 tunnel entries (`awg`):** a loopback `ProbeSink.Address` is not reachable through an IP tunnel
  (the node's netstack drops loopback-destined packets that arrive on a tunnel interface). On a path
  whose entry transport is `awg`, the client ignores a loopback `ProbeSink.Address` and dials
  `(exit.Overlay, Port)`. An exit node that is part of the overlay therefore answers the probe sink
  on its overlay address as well as on the loopback `ProbeSink.Address`.
- **Standard path set** (assumed in full when `ProbeSink.Paths` is omitted; sorted bytewise):
  - `GET /bytes/<n>` — deep / throughput probe: returns `200 OK`, `Content-Type: application/octet-stream`,
    `Content-Length: <n>`, exactly `n` bytes (`0 <= n <= 268435456` / 256 MiB; invalid or oversized `n`
    returns `400 Bad Request`).
  - `GET /generate_204` — light probe: returns `204 No Content`, empty body, `Cache-Control: no-store`.
  - `GET /hold` — continuous stream / freeze-detection probe (`?seconds=S&rate=B`, defaults `S=30`,
    `B=1024` bytes/s): returns `200 OK`, `application/octet-stream`, `Cache-Control: no-store`,
    streaming chunks for `S` seconds.
  - `GET /ping` — liveness probe: returns `200 OK`, `text/plain`, body `ok\n`.
- When `ProbeSink.Paths` is present, it lists the exact subset (or superset) of supported path
  templates, strictly ascending bytewise, each non-empty and starting with `"/"`.

#### 4.2.2. `ClientView` transport parameters (`v0-draft`)

Normative parameter keys in `Transport.Params` (`map[string]Scalar`, CBOR value types `text`,
`bytes`, `uint`, `bool`) for `EntryPoint.Transport` (and `OverlayInbound.Transport`) in
`ClientView`. Unknown keys are preserved byte-for-byte on decode (§2) and ignored by logic.
Server-only keys in `oplog` `TransportProfile.params` (such as Reality `dest`) MUST NOT be
projected into `ClientView`.

> Note (`client/pathconf` compatibility): `client/pathconf` currently accepts legacy fallback aliases
> (`server_name` for `sni`, `transport` for `network`, `fingerprint` for `fp`, `public_key` for
> `pbk`, `short_id` for `sid`) when reading views; canonical `ClientView` emission uses only the
> keys below.

**VLESS + Reality/Vision** (`protocol = "vless"`, without `network = "xhttp"`):

| Key | Type | Presence | Encoding & semantics |
|---|---|---|---|
| `security` | `text` | req | `"reality"` |
| `sni` | `text` | req | TLS server name (DNS hostname, e.g. `"www.example.com"`) |
| `flow` | `text` | opt | VLESS flow control; defaults to `"xtls-rprx-vision"` when omitted (`client/pathconf` requires `"xtls-rprx-vision"`) |
| `fp` | `text` | opt | uTLS client fingerprint name (e.g. `"chrome"`); defaults to `"chrome"` when omitted |
| `pbk` | `bytes` | req | Raw 32-byte X25519 Reality public key (from `Node.reality.public_key`; clients encode as unpadded base64url) |
| `sid` | `bytes` | req | 1..8-byte Reality short ID (from `Node.reality.short_ids[0]`; clients encode as lowercase hex) |

**VLESS + XHTTP** (`protocol = "vless"`, `network = "xhttp"`):

| Key | Type | Presence | Encoding & semantics |
|---|---|---|---|
| `network` | `text` | req | `"xhttp"` |
| `security` | `text` | req | `"reality"` or `"tls"` (`core/compile` currently serves `"reality"` only) |
| `sni` | `text` | req (`reality`), opt (`tls`) | TLS server name (DNS hostname) |
| `path` | `text` | opt | HTTP request path starting with `"/"` (`core/compile` requires it; `client/pathconf` defaults to `"/"`) |
| `mode` | `text` | opt | XHTTP upload mode: `"stream-up"` or `"packet-up"` (`client/pathconf` defaults to `"packet-up"`) |
| `fp` | `text` | opt | uTLS fingerprint name; defaults to `"chrome"` when `security = "reality"` |
| `pbk` | `bytes` | req iff `security = "reality"` | Raw 32-byte X25519 Reality public key |
| `sid` | `bytes` | req iff `security = "reality"` | 1..8-byte Reality short ID |

`flow` MUST NOT be set on VLESS + XHTTP entries.

**Hysteria2** (`protocol = "hysteria2"`):

| Key | Type | Presence | Encoding & semantics |
|---|---|---|---|
| `sni` | `text` | opt | TLS server name (DNS hostname) |
| `pin` | `bytes` | req | Raw 32-byte SHA-256 of leaf TLS certificate DER (from `Node.hysteria2.cert_sha256`; clients format as lowercase hex `pinSHA256`) |
| `spki` | `bytes` | opt | DER `SubjectPublicKeyInfo` bytes, 1..256 bytes (from `Node.hysteria2.public_key`; clients hash with SHA-256 and standard-base64 encode for sing-box `tls.certificate_public_key_sha256`) |
| `obfs` | `text` | opt | Packet obfuscation kind: omitted / `""` (none) or `"salamander"` |
| `obfs_password` | `text` | opt (req when `obfs = "salamander"`) | Shared Salamander obfuscation password (UTF-8 string) |

- **Salamander obfuscation password placement (`v0-draft`):** `obfs_password` is carried as a
  per-entry parameter in `EntryPoint.Transport.Params` inside `ClientView`, **not** in `DeviceCreds`.
  Salamander is a shared per-inbound obfuscation secret (like Reality `pbk`/`sid` or AWG `obfs`), not
  a per-device credential derived from `K_N[g]`. Device bundles are issued only to authenticated
  devices (`bundle_token` + PoP on `GetBundle`, or local `ViewFixture`), and `ClientView` itself is
  sealed in `SealedView` (`purpose = "device-view"`, §5.4).
  *(Status note: `client/pathconf` already reads `obfs_password`, whereas `core/compile` currently
  keeps `hy2/obfs` node-local and omits/skips `salamander` entries in `Subscribe` until
  issuer-side delivery is wired; `client/pathconf` also does not yet consume `pin` / `spki`.)*

**AmneziaWG (`awg`)** (`protocol = "awg"`):

| Key | Type | Presence | Encoding & semantics |
|---|---|---|---|
| `pbk` | `bytes` | req | Raw 32-byte X25519 AWG server public key (from `Node.awg.public_key`; clients encode as standard base64) |
| `mtu` | `uint` | req (opt in profile) | Tunnel MTU, integer `1280..1500`; `core/compile` defaults omitted profile `mtu` to `1420` |
| `dns` | `text` | opt | Tunnel DNS resolver IP literal(s): comma-separated IPv4 and/or IPv6 literals without zone IDs (e.g. `"192.0.2.53"` or `"192.0.2.53, 2001:db8::53"`); omitted when no tunnel resolver is configured |
| `jc`, `jmin`, `jmax`, `s1`, `s2` | `uint` | opt | AWG v1.0 junk/padding parameters (`uint16` `0..65535`: `jc <= 128`; if `jc > 0`, `0 < jmax <= 1280` and `jmin <= jmax`; `s1 <= 1132`, `s2 <= 1188`, `s1 + 56 != s2`); omitted for plain WireGuard framing, all 9 v1.0 keys emitted in lowercase when `Node.awg.obfs` is non-zero |
| `h1`, `h2`, `h3`, `h4` | `uint` | opt | AWG v1.0 header magic integers (`uint32` `0..2^32-1`; either all zero or pairwise distinct and `>= 5`); emitted in lowercase together with `jc..s2` when `Node.awg.obfs` is non-zero |

AWG v1.5/v2.0 parameters (`s3`, `s4`, `i1..i5`) are ignored in `v0-draft`. Per-device AWG private
keys and tunnel IPv4/IPv6 addresses live in `DeviceCreds.Creds` (`NodeCred.Secret`, `Addr4`,
`Addr6`), not in `Transport.Params`.

**Trojan** (`protocol = "trojan"`):

| Key | Type | Presence | Encoding & semantics |
|---|---|---|---|
| `sni` | `text` | opt | TLS server name (DNS hostname) |
| `fp` | `text` | opt | uTLS fingerprint name (e.g. `"chrome"`) |
| `pin` | `bytes` | opt | Raw 32-byte SHA-256 of leaf TLS certificate DER (when cert-pinned) |
| `spki` | `bytes` | opt | DER `SubjectPublicKeyInfo` bytes, 1..256 bytes (when SPKI-pinned) |

*(Status note: `client/pathconf` consumes `trojan` with `sni`; `core/compile` currently skips
`trojan` because `meshbox` server does not serve a `trojan` inbound in v0.)*

#### 4.2.3. Gateway logical exits (`v0-draft`, ADR-0032 §6, §10)

A `gateway` seat (ADR-0032 §6) is held by one of our nodes `G` (`SeatLease` `holder_kind = 2`), which
dials the provider as an outbound. Clients never receive provider endpoints or credentials; they see
the seat as a **logical exit** reached through `G`. For a seat `(resource_id, seat_idx)` the issuer
derives, with `L`, `lp`, `u64` as in `docs/CONTROL_PLANE.md` §5.1a:

```text
ext_ref     = BLAKE2b-256(L("ext-exit")      ‖ lp(resource_id) ‖ u64(seat_idx))[0:16]
ext_inbound = BLAKE2b-256(L("ext-exit-in")   ‖ lp(resource_id) ‖ u64(seat_idx))[0:16]
ext_path    = BLAKE2b-256(L("ext-exit-path") ‖ lp(resource_id) ‖ u64(seat_idx))[0:16]
ext_addr    = 0xfd ‖ BLAKE2b-256(L("ext-exit-addr") ‖ lp(resource_id) ‖ u64(seat_idx))[0:15]   (IPv6, 16 bytes)
ext_port    = 1080
```

A seat is **delivered** when its current epoch is `Compiled` (`spec/oplog` §5.4), the resource's
`delivery` is `1 gateway`, the holder is a node `G` that exists, and the resource's latest snapshot
(`spec/extsub` §4.3) has `Health` `1 active` or `2 degraded` and at least one endpoint. For every
delivered seat:

1. `G`'s node-audience bundle carries a `NodeExtCreds` entry (§5.3) whose `NodeExtOutbound` has
   `OutboundTag = "ext-" ‖ hex(ext_ref)`, the snapshot's `Endpoints`, `Provider = provider_domain_id`
   (`spec/extsub` §3.3), `AllowedUsers` set to the sorted list of canonical engine user keys
   (`<uid_G hex>:<d decimal>`) derived by the authority from the seat beneficiary's active,
   non-revoked `Device` slots (or `[]` when `beneficiary` is omitted, the `User` is inactive, or
   the user has no active devices; never exposing `user_id` or names to `G`), and `NotAfter` = the
   bundle's `NotAfter`, or the seat's `not_after` (as HLC with logical 0) when that is earlier.
2. A device whose view has an `EntryPoint` of `G` gets, in `ClientView.Nodes`:
   `LogicalNode{Ref: ext_ref, Overlay: ext_addr, Inbounds: [{Ref: ext_inbound, Port: ext_port,
   Transport: {Protocol: "socks"}}], Caps: exit (bit 2) | UDP (bit 0), Provider: provider_domain_id,
   Standing: 2 if the seat's beneficiary is the device's user (else omitted), ExitTrust: Resource
   field 33 when set}`, and in `ClientView.Paths` the path
   `CandidatePath{ID: ext_path, Entry: G, Exit: ext_ref, Hops: [ext_ref]}`. A device whose view has no
   entry of `G` gets neither.
3. The client dials the path as two hops: the outer hop to one of `G`'s entry points with its usual
   `DeviceCreds`, and inside it an unauthenticated SOCKS5 hop (UDP over TCP, version 2) to
   `(ext_addr, ext_port)`. `DeviceCreds` has no entry for `ext_inbound`: the inner hop is authorized
   by the outer hop's authenticated device identity (`NodeExtOutbound.AllowedUsers`). `G` accepts
   connections to `(ext_addr, ext_port)` only from its own client inbounds and enforces
   `AllowedUsers` via routing rules **before** redirecting to the seat's inner SOCKS5 inbound:
   - **Authenticated proxy inbounds (`vless`, `hysteria2`, and any inbound populating `metadata.User`):**
     when `AllowedUsers` is non-empty, `G` installs a route rule matching `inbound` = those client
     inbounds, `auth_user` = `AllowedUsers`, and destination `(ext_addr, ext_port)` redirecting to
     the seat's inner SOCKS5 hop (which sends everything it carries through the seat's outbound).
   - **AmneziaWG (`awg`) inbounds:** because `awg` does not populate `metadata.User` at route time,
     `G` resolves each `<uid_G hex>:<d decimal>` in `AllowedUsers` against `G`'s active `awg` peer
     lease prefixes (`NodeSlots.Slots[].AWG`, covering `c_d` and any active `c_d - 1`
     grace peer). When the resolved prefix set is non-empty, `G` installs a route rule matching
     `inbound` = the `awg` inbound(s), `source_ip_cidr` = those resolved peer prefixes, and
     destination `(ext_addr, ext_port)` redirecting to the seat's inner SOCKS5 hop. An allowed slot
     with no active AWG lease address on `G` contributes no `source_ip_cidr`.
   - **Fail-closed catch-all:** immediately after the allow rule(s), `G` installs an explicit
     `reject` rule for destination `(ext_addr, ext_port)` across all client inbounds (and any
     overlay inbound). Empty `AllowedUsers` (`[]`), unauthenticated connections, non-allowed
     `metadata.User`, AWG peers outside the resolved prefix set, and inbounds without user or
     source-address attribution are rejected and never reach the seat outbound or fall through to
     direct egress.
4. Probes: the exit's probe target is `(ext_addr, ProbeSink.Port)` (§4.2.1, address omitted). `G`
   forwards such probes through the seat's outbound to a node-local upstream probe target, so a probe
   crosses the provider; a gateway without one fails the probes and the exit is never promoted.
5. Updates, expiry, and revocation: adding, revoking, or tombstoning a `Device`, changing
   `User.status`, updating `AwgLease`, or updating `SeatLease` alters the authority's `ops_digest`
   (`spec/proto/authority/README.md` §5.2), so `G`'s next `GetBundle` poll receives a reissued node
   bundle with updated `NodeSlots` and `NodeExtOutbound.AllowedUsers`; applying it updates `G`'s
   route rules and terminates live sessions on the seat for removed identities. Seats that are not
   delivered (revoked or released lease, shed seat, paused resource, missing or unhealthy snapshot)
   leave both bundles at the next compilation; `G` removes the outbound, inner hop, and allow rules
   and ends its connections when it applies the new bundle or when `NotAfter` passes.

`ext_addr` is a synthetic name for routing on `G`: it is never assigned to an interface and never
leaves `G`. Vectors: `bundle/gateway` (derivations and the projected `LogicalNode` / `CandidatePath`),
`bundle/encoding` and `bundle/verify` (`NodeExtCreds`, §5.3, §6.5).

### 4.3. `DeviceCreds` (plaintext of the sealed box)

```go
type DeviceCreds struct {
    Version     uint8       // 1, req: always 1
    DeviceID    []byte      // 2, req: = Audience.ID
    Creds       []NodeCred  // 3, req (may be []): sorted by target
    BundleToken []byte      // 4, opt: 24 bytes, raw bundle_token of the current secret generation
                            //         (spec/proto/authority/README.md §5.4); omitted only in bundles
                            //         from `meshctl bundle export` for networks without authorities
}

type NodeCred struct {
    Target   []byte  // 1, req: ref of an EntryPoint or an OverlayInbound of the same view
    Secret   []byte  // 2, req: protocol credential bytes (CONTROL_PLANE §5.1a: UUID bytes,
                     //         password bytes, X25519 private key, SS-2022 PSK)
    User     string  // 3, opt: engine user key where the protocol needs one (<uid_N hex>:<d decimal>, ADR-0030)
    Addr4    []byte  // 4, opt: 4 bytes, AWG tunnel IPv4 (ADR-0018, ADR-0030)
    Addr6    []byte  // 5, opt: 16 bytes, AWG tunnel IPv6
    NotAfter HLC     // 6, opt: dropped from the effective view after it
}
```

### 4.4. `EdgeSnapshot` (node-signed; node audience only)

```go
type EdgeSnapshot struct {
    Version    uint8           // 1, req: always 1
    NetworkID  Hash            // 2, req: 32 bytes
    Node       []byte          // 3, req: node_id of the measuring node (ADR-0019)
    Created    HLC             // 4, req
    Edges      []SnapshotEdge  // 5, req: sorted by to
    Signatures [][2][]byte     // 23, req: by the node's Ed25519 key (Node entity), over
                               //          L("edge-snapshot") ‖ snapshot_hash
}

type SnapshotEdge struct {
    To       []byte    // 1, req: node_id of the neighbour (measured over the overlay, CLIENT §9)
    Estimate Estimate  // 2, req: NotAfter = expiry of this soft state
    Link     string    // 3, opt: current link transport, diagnostics for nodes only
}
```

Verifying a snapshot signature needs the node's key from its Node entity (`spec/oplog/README.md`);
until full node-key verification is wired, `bundle/encoding` pins the encoding, hash, and signed message.

### 4.5. `ViewFixture` (local debug fixture, unsigned)

```go
type ViewFixture struct {
    Version uint8        // 1, req: always 1
    View    ClientView   // 2, req
    Creds   DeviceCreds  // 3, req
}
```

A debugging source for `meshvpn up --view <file>` (CLIENT §10.2, §12). It has no signature and must
never be accepted from a network channel. There is no chain, issuer or anti-rollback; checks run
strictly in this order:
1. §6 step 1 on the `ViewFixture` record tree (`ViewFixture`, `ClientView`, `DeviceCreds`);
2. `View.DeviceID ≠ device_id` → `wrong_audience`;
3. `View` structural checks (§6.1 steps 4–8);
4. `DeviceCreds` checks (§6.2 steps 3–4: `DeviceCreds.DeviceID ≠ device_id` → `wrong_audience`, then
   `bad_order`, then `unknown_ref`).

## 5. Sealed payloads (ADR-0020)

### 5.1. Sealed device credentials (`device-creds`)

`DeviceCreds` is encoded canonically and sealed with sealed box v2 (ADR-0020) for the device's X25519
key (Device entity `box_key`, field 2):

```
purpose      = "device-creds"
aad          = L("sealedbox/device-creds") ‖ lp(network_id) ‖ lp(device_id) ‖ u64(seq)
recipient_id = device_id   (= Audience.ID)
generation   = NetworkBundle.Seq
```

`generation` is the bundle counter, not a secret generation: one box carries credentials of several
nodes and secret generations (and `PinnedCredential`s), and binding it to `Seq` prevents moving a box
from an older bundle into a newer one. The box itself is covered by the bundle signature.

### 5.2. Sealed node keys (`k-node`, ADR-0030)

In a node-audience `NetworkBundle`, field 14 (`NodeKeys`) delivers one `NodeKeyBox` per active secret
generation `g` (e.g. `[g]` normally, or `[g-1, g]` during `g_grace`). Each `NodeKeyBox.Box` seals the
raw 32-byte `K_N[g]` (CONTROL_PLANE §5.1a) to the node's X25519 `box_key` (Node entity field 2) with
sealed box v2 (ADR-0020):

```
purpose      = "k-node"
aad          = L("sealedbox/k-node") ‖ lp(network_id) ‖ lp(node_id) ‖ u64(g)
recipient_id = node_id     (= Audience.ID)
generation   = NodeKeyBox.Generation   (0 <= g <= 2^63 - 1)
plaintext    = K_N[g]      (raw 32 bytes; boxed length is 32 + 48 = 80 bytes)
```

Binding `network_id`, `node_id` and `g` in the AAD prevents replaying a `K_N[g]` box into another
network, another node or another generation slot. The list is covered by the bundle signature.

### 5.3. Sealed gateway external credentials (`node-ext-creds`, proposed by ADR-0032)

In a node-audience `NetworkBundle`, optional field 16 (`NodeExtCreds`) delivers external outbound
credentials to a gateway node holding active `gateway` `SeatLease`s (`holder_kind = node`,
`spec/extsub/README.md` §4.4). Regular nodes that hold no gateway seats omit field 16; client devices never receive
it (`bad_fields`). Each `NodeExtCredBox.Box` seals a canonical CBOR `NodeExtOutbound` to the
gateway node's X25519 `box_key` (Node entity field 2) with sealed box v2 (ADR-0020):

```
purpose      = "node-ext-creds"
aad          = L("sealedbox/node-ext-creds") ‖ lp(network_id) ‖ lp(node_id) ‖ u64(seq)
recipient_id = node_id     (= Audience.ID)
generation   = NetworkBundle.Seq
```

Binding `seq` prevents replaying an older gateway lease box into a newer bundle after lease
revocation, gateway migration, or a beneficiary/device ACL update. Plaintext `NodeExtOutbound`
contains only allowlist-validated endpoints and pseudonymous `AllowedUsers`
(`<uid_G hex>:<d decimal>`) for the leased `(ResourceID, SeatIdx)`, and never carries `user_id`, user
names, or the upstream subscription URL.

### 5.4. Sealed device view (`device-view`, proposed by ADR-0036)

In a device-audience `NetworkBundle`, field 17 (`SealedView`) seals the canonical CBOR encoding of
`ClientView` (§4.2) to the device's X25519 key (`Device.box_key`, field 2) with sealed box v2
(ADR-0020):

```
purpose      = "device-view"
aad          = L("sealedbox/device-view") ‖ lp(network_id) ‖ lp(device_id) ‖ u64(seq)
recipient_id = device_id   (= Audience.ID)
generation   = NetworkBundle.Seq
```

Binding `network_id`, `device_id`, and `seq` prevents moving a sealed view across networks, devices,
or bundle sequences, and sealing the entire `ClientView` hides entry addresses, SNIs, transport
parameters (`pbk`, `sid`, `obfs_password`, AWG params), and topology from HTTPS MITM proxies and
public mirrors. The ciphertext box is covered by the bundle signature (`Signatures`, field 23), so
signature verification (§6 step 5) always runs before decryption (§6.1 step 1).

## 6. Verification order

The recipient knows: `pinned_network_id` (from the invite or a previous bundle), its own audience
(`kind`, `id`), its X25519 private key (`device_sk` for a device; `node_sk` for a node when
`NodeKeys` is present), its clock `now` (HLC), and optional **local state** for this
`(network_id, audience)`: `seq`, `bundle_hash`, and the chain path (`aum_hash`es from Genesis to the
head) of the bundle it currently uses. Checks run strictly in this order; the first failing one
gives the result.

1. **Decode and static checks**, on the whole record tree, in sub-steps:
   a. canonical CBOR and schema (§2): `core/cbor` validation runs first (`non_minimal`, `key_order`,
      `duplicate_key`, `indefinite_length`, `float`, `tag`, `simple_value`, `invalid_utf8`,
      `trailing_bytes`, `truncated`, `malformed`, `int_range`, `key_type`, `record_key`), then
      record decoding checks `type` / `record_key` and round-trip canonicality (missing required
      field, empty optional field, or `null` in a known field all give `non_canonical_record`);
   b. `Version = 1` in `NetworkBundle` (and in `ViewFixture`, `ClientView`, `DeviceCreds` when verifying
      a `ViewFixture`), else `bad_version`;
   c. lengths (all length checks run before any value check), else `bad_length`: `NetworkID`, `ChainHead` 32 bytes; `Audience.ID`
      1..64; `NodeSlot.UID` 16; `NodeAwgPeer.IPv4` 4, `IPv6` 16; `NodeExtCredBox.ResourceID` 16
      (when verifying `ViewFixture`, also the `ClientView` and `DeviceCreds` lengths of §6.1 step 2
      and §6.2 step 2);
   d. values (all value checks run before field-by-audience checks), else `bad_value`: `Seq ≥ 1`; `NotAfter > Created`; `Audience.Kind` in 1..2;
      `NodeKeyBox.Generation ≤ 2^63 - 1`; every
      integer of `NodeSlots`, `NodeSlot` and `NodeAwgPeer` `≤ 2^63 - 1`
      (when verifying `ViewFixture`, also the `ClientView` value checks of §6.1 step 2);
   e. fields by audience (§4.1), else `bad_fields`.
2. **Network:** `NetworkID ≠ pinned_network_id` → `wrong_network`.
3. **Audience:** `Audience ≠ (own kind, own id)` → `wrong_audience`. (For a device bundle,
   `ClientView.DeviceID` is inside `SealedView` and checked after decryption in §6.1 step 3.)
4. **Chain** (CONTROL_PLANE §3.5, implementation `core/chain`), → `bad_chain` with a detail code:
   `empty` (no AUM); `genesis_mismatch` (`aum_hash(Chain[0]) ≠ NetworkID`); `not_linear`
   (`Chain[i].Prev ≠ aum_hash(Chain[i-1])`); otherwise the §3.5 code of the first AUM that is not
   `ok` (e.g. `bad_signature`, `insufficient_weight`). Then `aum_hash(last) ≠ ChainHead` →
   `bad_chain_head`. The resulting state `S` is the chain state at `ChainHead`.
5. **Issuer:** a pair of field 23 is *authorized* if its `key_id` is active in `S` and the key has
   the scope `bundle:issue` (v0-draft scope, §10). The bundle is signed if at least one authorized
   pair verifies (ZIP-215) over `L("bundle") ‖ bundle_hash`. Otherwise: `bad_signature` if some
   authorized pair failed, else `unauthorized_issuer` (no authorized pair at all, including keys
   revoked in `S` and keys without the scope).
6. **Freshness:** `now > NotAfter` → `expired`. An already installed bundle is never dropped for its
   age: the client keeps working and `status` warns after `Tactics.SoftExpiryMs` (CLIENT §10.4);
   `NotAfter` only bounds how old a bundle a fresh or behind recipient will import.
7. **Content:**
   a. `Ops`: every element is decoded as a canonical record (§2) and hashed first (in slice order;
      the first malformed element gives `bad_op`), then the resulting `op_hash` list is checked to
      be strictly ascending (`ops_order`). Signatures, authors and application of ops are checked by
      `core/oplog`, not here;
   b. `Snapshots`: every element in slice order must decode as a canonical `EdgeSnapshot` with
      `Version = 1` and `NetworkID` equal to the bundle's, else `bad_snapshot`;
   c. for device audience: open and check `SealedView` (§6.1), then open and check `DeviceCreds` (§6.2); for node audience: `NodeKeys`
      (§6.3, when field 14 is present), `NodeSlots` (§6.4, when field 15 is present), then
      `NodeExtCreds` (§6.5, when field 16 is present; proposed by ADR-0032).
8. **Anti-rollback** (ADR-0027 p. 3), only if local state exists:
   - the local head is not on the bundle's chain path: if the bundle's `ChainHead` is on the local
     path → `stale_chain`, otherwise → `chain_diverged` (hand both branches to the chain store,
     CONTROL_PLANE §3.6, and re-evaluate the bundle after fork resolution). On re-evaluation the
     recipient's head is the **winner** of the fork resolution: if the bundle's branch won, the local
     head is now on the bundle's path and the check passes (the bundle is accepted if the `Seq` checks
     below pass); if the local branch won, the result is `stale_chain`. An authority never answers
     `stale` just because the caller's head is on a losing branch
     (`spec/proto/authority/README.md` §4.4);
   - `Seq < local.seq` → `rollback`;
   - `Seq = local.seq`: same `bundle_hash` → result `duplicate` (no change), otherwise `seq_conflict`
     (one issuer signed two bundles with one counter: an alarm, like author equivocation).

   Otherwise the result is `ok` and the bundle **replaces** the local one. Whatever the result of
   step 8, the AUMs and ops of a bundle that passed steps 1–7 are merged into the local chain and op
   stores as usual: a stale mirror can delay an update but cannot bring back a revoked node.

### 6.1. View checks (step 7c)

In this order:
1. open `SealedView` (§5.4); any failure of ADR-0020 `Open` → `view_open_failed`;
2. the plaintext must decode and pass step 1 as a canonical `ClientView` record (`Version = 1`,
   lengths: `ClientView.DeviceID` 1..64, `Bucket`, `LogicalNode.Provider` when present and every ref
   1..32, `Token` 1..64, `Address`, `Overlay` and `ProbeSink.Address` when present 4 or 16; values:
   ports `EntryPoint.Port`/`OverlayInbound.Port`/`ProbeSink.Port` 1..65535, `*PPM ≤ 1 000 000`,
   `MaxHops` 1..4, `ExitClass.Exits` non-empty, every `ProbeSink.Paths` element length `≥ 2` starting
   with `"/"`, `LogicalNode.Standing` when present in 1..2, `LogicalNode.ExitTrust` when present
   `≤ 100`), else `bad_view`;
3. `ClientView.DeviceID ≠ Audience.ID` → `wrong_audience`;
4. every sorted list (§4.2, including `ProbeSink.Paths` when present) is strictly ascending, else `bad_order`;
5. refs are unique across entries, nodes, overlay inbounds and paths, else `duplicate_ref`;
6. every `EntryPoint.Bucket = ClientView.Bucket`, else `entry_not_in_bucket`;
7. every ref used (`EntryPoint.Node`, `Path.Entry/Exit/Hops`, `Edge.From/To`, `ExitClass.Exits`)
   names a `LogicalNode`, else `unknown_ref`;
8. paths, else `bad_path`: `Hops` and `Token` are not both present; `Path.Entry` has at least one
   `EntryPoint`; with `Hops`: no repeated node, `Entry ∉ Hops`, last hop `= Exit`, and
   `1 + len(Hops) ≤ Switching.MaxHops`; with neither: `Exit = Entry` (single-hop path).

### 6.2. Credential checks (step 7c)

1. open the box (§5.1); any failure of ADR-0020 `Open` → `creds_open_failed`;
2. the plaintext must pass step 1 as a `DeviceCreds` record (canonical, `Version = 1`, lengths:
   `DeviceCreds.DeviceID` 1..64, `NodeCred.Target` 1..32, `NodeCred.Addr4` 4, `Addr6` 16,
   `DeviceCreds.BundleToken` 24), else `bad_creds`;
3. `DeviceCreds.DeviceID ≠ Audience.ID` → `wrong_audience`;
4. `Creds` sorted by target, else `bad_order`; every target is the ref of an `EntryPoint` or an
   `OverlayInbound`, else `unknown_ref`.

### 6.3. Node key checks (step 7c, node audience)

Checked only when `Audience.Kind == 2` (node) and field 14 (`NodeKeys`) is present, in this order:

1. `NodeKeys` is strictly ascending by `Generation`, else `bad_order`;
2. for each `NodeKeyBox` in ascending `Generation` order:
   a. open `Box` with the node's X25519 private key per §5.2 (`purpose = "k-node"`,
      `network_id = NetworkBundle.NetworkID`, `recipient_id = Audience.ID`,
      `generation = NodeKeyBox.Generation`); any failure of ADR-0020 `Open` → `node_key_open_failed`;
   b. the opened plaintext must be exactly 32 bytes (`K_N[g]`), else `bad_node_key`.

### 6.4. Node slot checks (step 7c, node audience)

Checked only when `Audience.Kind == 2` (node) and field 15 (`NodeSlots`) is present, in this order:

1. `Slots` strictly ascending by `(UID, Slot)`, and each slot's `AWG` strictly ascending by
   `SlotGen`, else `bad_order`;
2. every `NodeAwgPeer.SlotGen` is the slot's `SlotGen` or `SlotGen − 1` (the latter needs
   `SlotGen ≥ 1`), and every peer has `IPv4` or `IPv6`, else `bad_node_slots`;
3. when field 14 is present, `SecretGen` equals the largest `NodeKeys.Generation`, else
   `bad_node_slots`.

### 6.5. Node external credential checks (step 7c, node audience; proposed by ADR-0032)

Checked only when `Audience.Kind == 2` (node) and field 16 (`NodeExtCreds`) is present:

1. `NodeExtCreds` is strictly ascending by `(ResourceID, SeatIdx)`, else `bad_order`;
2. for each `NodeExtCredBox`, open `Box` with the node's X25519 private key per §5.3
   (`purpose = "node-ext-creds"`, `network_id = NetworkBundle.NetworkID`,
   `recipient_id = Audience.ID`, `generation = NetworkBundle.Seq`); any failure of ADR-0020 `Open`
   → `node_ext_creds_open_failed`;
3. the opened plaintext must decode and pass validation as a canonical `NodeExtOutbound`
   (`spec/extsub/README.md` §4.4, §6 — including required field 10 `AllowedUsers`, canonical
   `<uid_N hex>:<d decimal>` syntax, and strict ascending order) with `Version == 1`,
   `ResourceID == NodeExtCredBox.ResourceID`, and `SeatIdx == NodeExtCredBox.SeatIdx`, else
   `bad_node_ext_creds`.

## 7. Effective view (soft state)

Given `now`, the client uses the view with expired soft state removed (CLIENT §9, §10.4):
- an `EntryPoint` with `now > NotAfter` is dropped;
- a `CandidatePath` with `now > NotAfter` is dropped; a path whose `Entry` has no remaining
  `EntryPoint` is dropped; an expired path `Estimate` is dropped and the path is kept (it is then an
  untested path, CLIENT §4.3);
- an `EdgeEstimate` with `now > Estimate.NotAfter` is dropped;
- a `NodeCred` with `now > NotAfter` is dropped.

Effective view, not raw view, feeds `core/path`, the kill switch (only effective entry addresses
are allowed, CLIENT §11.1) and probes (CLIENT §5.5: "only nodes from `ClientView`").

## 8. Relation to the config log

- `Chain` is the AUM path that `core/chain` validates; it gives the issuer's rights and the keys
  that later verify `Ops`.
- `Ops` is the device or node slice of CONTROL_PLANE §8.4 as **original signed operations**. When
  applied via `core/oplog`, clients also verify the view against their `Device`, `Plan`, and
  `Tactics`, and anti-rollback compares the op version vector in addition to `Seq`.
- Node bundles carry no `ClientView`: a node computes its configuration from `Ops` (its own `Node`,
  `TransportProfile`s, `Network` — never `User` / `Device`, and no `AwgLease`), its sealed `K_N[g]`
  delivered in field 14 (`NodeKeys`, §5.2, §6.3, `purpose = "k-node"`, ADR-0020, ADR-0030), and the
  slot list with window parameters in field 15 (`NodeSlots`, §4.1.1, §6.4).

## 9. Projection rule (issuer side)

The issuer (owner's `meshctl` in the MVP, later an authority) computes a device's `ClientView` from
the network model (compiled from `spec/oplog` `Node` / `TransportProfile` entities). Normative
properties, pinned by the `bundle/project` vectors:

1. **Entries and `Endpoint.Bucket → ClientView.Bucket` propagation:** an `oplog` `Node.endpoints[i]`
   is projected into `ClientView.Entries` iff its `Endpoint.Bucket` (field 5) is present and equals
   `ClientView.Bucket`; the resulting `EntryPoint.Bucket` is set to that exact `Endpoint.Bucket`. An
   endpoint without a bucket is issued to nobody.
   - **MVP policy (no cohort logic, ADR-0030):** the `Bucket` field stays in the
     wire format, but MVP implements no cohort-splitting logic. All public entry endpoints carry one
     network-wide bucket (conventionally `b"default"`), and every device's `ClientView.Bucket` is
     set to that same bucket so every client receives all entries while still satisfying
     `EntryPoint.Bucket == ClientView.Bucket`. Cohort assignment is deferred until the entry pool is
     large enough.
2. **Entry nodes** `E` are the nodes owning those endpoints. Nodes whose endpoints all belong to other
   buckets ("other-bucket entries") are not entries for this device.
3. **Variant B (logical graph):** `Nodes` = every node the device may route through, as overlay
   identities; `Edges` = estimates whose source is in `E` or is not an entry of any bucket
   (no edges *from* other-bucket entries), and whose target is in `Nodes`; issued
   paths (hints) only if their `Entry ∈ E`.
4. **Opaque-path variant:** `Nodes` = `E` plus the exits of the issued paths; `Edges` empty; `Paths`
   = issued paths with `Entry ∈ E`, each with `Token` and an `Estimate`.
5. `ExitClasses` keep only exits present in `Nodes`; a class left with no exit is dropped.
6. **Probe-sink:** if the network model defines a `ProbeSink`, it is copied verbatim to
   `ClientView.ProbeSink` (field 10); its address, if set, must never leak a public address of a
   node outside this bucket.
7. **No public address or public transport of any node outside this bucket's endpoints appears
   anywhere in the encoded view** (not in an unknown field, not in `Params`, not in a `Tag`). The
   `LogicalNode` schema has no field for it; the vectors check the property on the bytes. The one
   exception is the admin-signed `AuthorityList` op in field 11, whose authority addresses every
   enrolled device receives (ADR-0042).

8. **Gateway logical exits** (§4.2.3): for every delivered gateway seat whose gateway `G` is an entry
   of this view (variant B) or the entry of an issued path (opaque variant), the seat's
   `LogicalNode` is added to `Nodes` and its `CandidatePath` to `Paths`; no address of a provider
   endpoint, no provider credential and no source URL appears anywhere in the encoded view.

Both variants use the same records; choosing between them changes what the
issuer puts in, not the format.

## 10. Open points (v0-draft)

- **Scope `bundle:issue`** is a chain scope (CONTROL_PLANE §3.3) held by each authority's issuer key
  and by the owner key (`spec/proto/authority/README.md` §2.4).
- **Several issuers** share one monotonic `Seq` per `(network, audience)`: every authority issues
  `Seq = max(own last, KnownSeq) + 1` (`spec/proto/authority/README.md` §4.4). Comparing the op
  version vector in addition to `Seq` remains a future enhancement.
- **`direct` seats (proposed, ADR-0032 §6).** Delivery of a `direct` seat's endpoint credentials to
  its holding device (inside `DeviceCreds`), its pacing allowance and its monitor parameters are not
  yet laid out; they will be specified together with the client side of `direct` delivery.

## 11. Vectors

| Suite | What it pins down |
|---|---|
| `bundle/encoding` | Canonical bytes, hashes and signed messages of every record type, including `NodeExtCreds` (field 16) and `LogicalNode` fields 7–9; sealed box AAD of `device-creds`, `device-view` *(vectors pending, ADR-0036)*, `k-node` and `node-ext-creds` *(vectors pending for `NodeExtOutbound.AllowedUsers`)*; decode errors (non-canonical input, lengths and values of the ADR-0032 fields) |
| `bundle/verify` | Full §6 verification from bytes: valid bundles, bad signature, unauthorized issuer, wrong network/audience, broken chains, expiry, rollback and its variants, unknown fields preserved, sealed view and creds errors (`view_open_failed`, `bad_view` *(vectors pending, ADR-0036)*), node keys, node slots and node external credentials (§6.3–§6.5, *vectors pending for `AllowedUsers`*) |
| `bundle/clientview` | §6.1 view checks and §7 effective view on standalone views (the `ViewFixture` path) |
| `bundle/project` | §9 projection from a network model for both visibility variants; no public address of a non-entry node in the bytes |
| `bundle/authority_list` | `NetworkBundle` field 18 and `ClientView` field 11: canonical bytes, audience rules, absent field, a bad list leaving the bundle valid |
| `bundle/gateway` | §4.2.3 gateway logical exits: `ext_ref`, `ext_inbound`, `ext_path`, `ext_addr` and the outbound tag of a seat; canonical `LogicalNode` and `CandidatePath` of a delivered seat |

`spec/vectors/bundle/gen_reference.py` generates the vectors; `spec/vectors/bundle/read_reference.py`
re-verifies every case from the bytes with separately written decoding and checks. Both run in
`tools/vectors-check.sh`:

```sh
python3 -I spec/vectors/bundle/gen_reference.py          # rewrite spec/vectors/bundle/*.json
python3 -I spec/vectors/bundle/gen_reference.py --check  # exit 1 if any file differs
python3 -I spec/vectors/bundle/read_reference.py         # exit 1 if any case does not re-verify
```

Fixture keys and secrets in the vectors come from public seeds and are fake. The `Op` records in
the vectors are **placeholders** (`{1: 1, 2: network_id, 4: n, 9: {...}}`), not the full `spec/oplog` format.
The ADR-0032 fields (`NetworkBundle` field `16 NodeExtCreds`, `LogicalNode` fields `7 Provider`,
`8 Standing`, `9 ExitTrust`) and the gateway exit derivations are pinned by `bundle/encoding`,
`bundle/verify` and `bundle/gateway`; the opened `NodeExtOutbound` follows `spec/extsub` §4.4.
