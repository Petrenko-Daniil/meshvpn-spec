# External Subscriptions and Resource State (`spec/extsub`, v0-draft)

> **Status: v0-draft (proposed)** (2026-12-16). Draft wire contracts for importing third-party VPN
> subscriptions as `Resource`s of kind `ext_sub`, and for the volatile state of the resource layer.
> Defined by [ADR-0032](../../docs/adr/0032-external-subscriptions.md) and
> [ADR-0033](../../docs/adr/0033-policy-groups-quotas.md) (status `proposed`).
>
> **Vectors:** `spec/vectors/extsub/` pins §3 (KDF, item AEAD, `provider_domain_id`), the default
> HWID (§4.2) and the §4 record encodings (§6). Parser fixtures, the `spec/vectors/oplog` /
> `spec/vectors/bundle` extensions, and the `NodeExtOutbound.AllowedUsers` (§4.4) vector update
> are pending.

## 1. Scope and storage split

Periodic refreshes and counters never enter the Config Log (`docs/CONTROL_PLANE.md` §10):

| Store | Record / Key | Author | Contents |
|---|---|---|---|
| Config Log (`spec/oplog`) | `7 Resource` | admin (`res:write`, `res:write@own`) | kind, delivery, capacity, lifetime, quota, coherence, sealed source, monitor and pacing parameters |
| Config Log (`spec/oplog`) | `8 SeatLease` | admin, hosted admin service key, or `allocator_node` (`res:lease`) | sticky binding `(resource, seat_idx, lease_epoch)` to one holder (device slot or gateway node), beneficiary, state, cooldown, sealed synthetic profile |
| Config Log (`spec/oplog`) | `9 Group`, `10 ResourcePolicy`, `11 QuotaPool` | admin (`users:write`, `res:policy`) | groups, access and lending policy, quota pools (ADR-0033) |
| State Gossip (`CONTROL_PLANE` §6) | `res/<id>/snap` | fetcher authority or admin | encrypted `ExternalSubSnapshot` (§4.3) |
| State Gossip | `pace/<id>`, `usage/res/<id>/<period>/<seat>`, `usage/res/<id>/<period>/attr`, `mon/<id>/<seat>`, `seat/<id>/<seat>`, `tele/<id>/<cohort>` | authorities, gateways, holders | pacing state, trusted/attributed usage, monitoring state, drain confirmations, telemetry aggregates (§4.5, `spec/proto/authority/README.md` §10.6) |
| `NetworkBundle` (`spec/bundle`) | `16 NodeExtCreds` (node) / `12 DeviceCreds` (device) | authority issuer key / owner (`bundle:issue`) | per-seat credentials sealed solely to the holder |

`<id>` is the lowercase hex of the 16-byte `resource_id`; `<seat>` is the decimal `seat_idx`;
`<period>` is the decimal Unix second of the period start.

## 2. Encoding rules

All records use canonical CBOR per ADR-0016 and `spec/bundle/README.md` §2: maps with unsigned
integer keys, `"req"` fields always present, `"opt"` fields omitted when empty and never encoded as
empty or `null`, no floats, unknown keys preserved and ignored by logic, sorted lists strictly
ascending bytewise. Integers used in `u64(...)` derivations satisfy `0 <= n <= 2^63 - 1`
(`bad_integer` otherwise).

## 3. Secrets hierarchy and item encryption

Extends `docs/CONTROL_PLANE.md` §4.8 and §5.1a additively. Primitives `L`, `lp`, `u64` are defined
in `docs/CONTROL_PLANE.md` §5.1a.

### 3.1. `extsub_secret[g]`

```text
extsub_secret[g] = HKDF-SHA256(ikm  = master_secret,
                               salt = 0x00^32,
                               info = L("extsub-secret") ‖ lp(network_id) ‖ u64(g),
                               len  = 32)
```

Sealed to authorities with sealed box v2 (ADR-0020, `purpose = "authority-secrets"`), alongside
`cred_secret[g]`, `pseudo_secret` and `sub_secret[g]`. **Never** distributed to regular nodes,
gateway nodes or client devices.

### 3.2. Item AEAD encryption (`source`, `profile`, `snapshot`)

Each confidential item of resource `resource_id` (16 bytes) at generation `g` is encrypted with
XChaCha20-Poly1305 and a random 24-byte nonce, so the log holds one compact ciphertext regardless of
the number of authorities:

```text
item_key = HKDF-SHA256(ikm  = extsub_secret[g],
                       salt = 0x00^32,
                       info = L("extsub-item/" ‖ kind) ‖ lp(network_id) ‖ lp(resource_id) ‖ u64(g),
                       len  = 32)
aad      = L("extsub-aad/" ‖ kind) ‖ lp(network_id) ‖ lp(resource_id) ‖ u64(g)
wire     = nonce (24 B) ‖ XChaCha20-Poly1305.Seal(item_key, nonce, plaintext, aad)
```

| `kind` | Location | Plaintext (canonical CBOR) |
|---|---|---|
| `"source"` | `Resource.source_sealed` (field 5) | `ExternalSourcePayload` (§4.1) |
| `"profile"` | `SeatLease.profile_sealed` (field 9) | `DeviceProfile` (§4.2) |
| `"snapshot"` | `StateRecord` value of `res/<id>/snap` | `ExternalSubSnapshot` (§4.3) |

Ciphertexts shorter than `24 + 16 = 40` bytes fail with `bad_length`; authentication or AAD mismatch
fails with `auth_failed`.

### 3.3. Provider failure-domain identifier

```text
provider_key       = utf8(Resource.provider)  if field 2 is present and non-empty
                   = resource_id              otherwise
provider_domain_id = BLAKE2b-256(L("ext-provider") ‖ lp(provider_key))[0:16]
```

Carried in `LogicalNode.Provider` (`spec/bundle/README.md` §4.2, field 7) and fed into `core/path`
`Domain.Provider`. Resources sharing a `provider` label share one failure domain without exposing
provider names or resource ids to clients.

## 4. Auxiliary record schemas

### 4.1. `ExternalSourcePayload` (plaintext of `source_sealed`)

```go
type ExternalSourcePayload struct {
    Version     uint8             // 1, req: always 1
    URL         string            // 2, opt: subscription URL (https://, or http:// with a warning, §5.1);
                                  //         req iff Resource.source_kind == 1 (http_url)
    InlineData  []byte            // 3, opt: uploaded or pasted payload in any §5.2 format; req iff source_kind == 2
    UserAgent   string            // 4, opt: User-Agent preset or override for refresh (default neutral)
    ExtraHeader map[string]string // 5, opt: non-identifying static fetch headers (allowlisted keys only)
    FileName    string            // 6, opt: original file name of InlineData (display and format hint only)
}
```

Replacing the source writes a new `source_sealed` and increments `Resource.source_gen`
(ADR-0032 §2).

### 4.2. `DeviceProfile` (plaintext of `profile_sealed`)

Synthetic, stable device identity sent on refresh so that legitimate updates do not register phantom
devices. Never contains real hardware identifiers (MAC addresses, serial numbers, hostnames).

```go
type DeviceProfile struct {
    Version     uint8   // 1, req: always 1
    HWID        string  // 2, req: 16..64 ASCII hex/UUID chars
    UserAgent   string  // 3, opt
    DeviceOS    string  // 4, opt: neutral x-device-os value (e.g. "Linux")
    OSVersion   string  // 5, opt: neutral x-ver-os value
    DeviceModel string  // 6, opt: neutral x-device-model value (e.g. "server-gw")
}
```

Default `HWID` (32 lowercase hex characters), re-derived when the source is replaced:

```text
hwid_bytes = HMAC-SHA256(key = extsub_secret[g],
                         msg = L("ext-hwid") ‖ lp(resource_id) ‖ u64(source_gen)
                               ‖ u64(seat_idx) ‖ u64(lease_epoch))[0:16]
```

### 4.3. `ExternalSubSnapshot` (`StateRecord` `res/<id>/snap`)

```go
type ExternalSubSnapshotEnvelope struct {
    Version    uint8   // 1, req: always 1
    SecretGen  uint64  // 2, req: generation g of extsub_secret[g]
    Ciphertext []byte  // 3, req: §3.2 AEAD ciphertext of ExternalSubSnapshot (kind = "snapshot")
}

type ExternalSubSnapshot struct {
    Version          uint8              // 1, req: always 1
    ResourceID       []byte             // 2, req: 16 bytes
    FetchedAt        uint64             // 3, req: Unix seconds
    Health           uint8              // 4, req: 1 active | 2 degraded | 3 quota_exhausted | 4 expired
                                        //         | 5 banned_suspected | 6 dead_suspected
    ETag             string             // 5, opt
    UpdateIntervalS  uint32             // 6, opt: provider profile-update-interval clamped to [900, 86400]
    QuotaUpload      uint64             // 7, opt: subscription-userinfo upload=
    QuotaDownload    uint64             // 8, opt: subscription-userinfo download=
    QuotaTotal       uint64             // 9, opt: subscription-userinfo total= (omitted = unlimited)
    ExpireAt         uint64             // 10, opt: subscription-userinfo expire= (Unix seconds)
    Endpoints        []ExternalEndpoint // 11, req (may be []): deduplicated, validated, sorted by Ref
    SkippedInvalid   uint32             // 12, opt: raw entries dropped by the allowlist or limits
    SourceGen        uint64             // 13, opt: Resource.source_gen this snapshot was fetched from
    ObservedCapacity uint16             // 14, opt: capacity inferred from device-limit signals (ADR-0032 §3)
    Warnings         uint64             // 15, opt: bit 0 plain_http_source, bit 1 insecure_tls_allowed,
                                        //          bit 2 truncated_endpoints, bit 3 unsupported_by_engine present
    Unsupported      uint32             // 16, opt: parsed entries whose protocol meshbox does not run
}

type ExternalEndpoint struct {
    Ref          []byte             // 1, req: 16 bytes, dedup_key[0:16]
    Label        string             // 2, opt: sanitized printable UTF-8, <= 64 runes
    Protocol     string             // 3, req: "vless", "vmess", "trojan", "shadowsocks", "hysteria2",
                                    //         "tuic", "wireguard", "awg"
    Host         string             // 4, req: canonical domain name or IP literal (never private/overlay)
    ResolvedIPs  [][]byte           // 5, opt: 4- or 16-byte public IPs resolved by the fetcher over DoH (direct delivery)
    Port         uint16             // 6, req: 1..65535
    Transport    map[string]Scalar  // 7, opt: allowlisted transport scalars (text, bytes, uint, bool)
    Creds        map[string]Scalar  // 8, req: allowlisted credential scalars (uuid, password, method,
                                    //         private_key, public_key, psk, ...)
    RegionHint   string             // 9, opt: coarse region hint if parsed
}
```

Deduplication within one resource:

```text
dedup_key = BLAKE2b-256(L("ext-endpoint") ‖ lp(protocol) ‖ lp(canonical_host) ‖ u64(port)
                        ‖ lp(transport_type) ‖ lp(sni) ‖ lp(path_or_sid) ‖ lp(cred_hash))
Ref       = dedup_key[0:16]
```

An `ExternalEndpoint` is built from one normalized parser endpoint
(`spec/vectors/extsub/parse/README.md` §1.3):

- `Label = name`, `Protocol = protocol`, `Host = server`, `Port = port`; `ResolvedIPs` and
  `RegionHint` are not set by the parser.
- `Creds` holds the secrets, as text, each only when non-empty: `uuid`, `password`, `method`,
  `private_key` (`wireguard.private_key`), `public_key` (`wireguard.public_key`), `psk`
  (`wireguard.preshared_key`), `obfs_password` (`hysteria2.obfs_password`).
- `Transport` holds every other field except `name` and `extra` (`extra` is never forwarded).
  The key is the dotted path in the normalized JSON: `flow`, `transport.type`, `transport.path`,
  `tls.sni`, `tls.public_key`, `hysteria2.ports`, `tuic.udp_relay_mode`, `wireguard.mtu`,
  `wireguard.h1`, …. Strings are text, integers are uint, `tls.insecure` is bool `true`, lists
  (`tls.alpn`, `tls.pin_sha256`, `wireguard.addresses`, `wireguard.reserved` in decimal) are
  text joined with `,` in parser order. Absent, empty, zero and `false` values are omitted.

The `dedup_key` inputs are taken from that record:

- `protocol = Protocol`, `canonical_host = Host`, `port = Port`;
- `transport_type = Transport["transport.type"]`, `sni = Transport["tls.sni"]`, empty if absent;
- `path_or_sid` = the first non-empty of `Transport["transport.path"]`,
  `Transport["transport.service_name"]`, `Transport["tls.short_id"]`, else empty;
- `cred_hash = BLAKE2b-256(L("ext-cred") ‖ lp(k₁) ‖ lp(v₁) ‖ … ‖ lp(kₙ) ‖ lp(vₙ))` over all
  `Creds` entries in ascending byte order of the key.

`L`, `lp` and `u64` are the primitives of `docs/CONTROL_PLANE.md` §5.1a. Fields outside the key
(label, fingerprint, ALPN, …) do not separate endpoints: the fetcher sorts the parser output by
`Ref` (stable) and keeps the first endpoint of every `Ref`. `SkippedInvalid` counts the parser's
per-entry errors, `Unsupported` its `unsupported` list. Vectors: `extsub/parse/dedup`.

Deduplication applies only within one resource. Two resources pointing at the same `host:port`
with different credentials stay distinct (they share `Endpoint` in `core/path`, never credentials).

### 4.4. `NodeExtOutbound` (plaintext of `NetworkBundle` field `16 NodeExtCreds`)

Sealed (`purpose = "node-ext-creds"`, `spec/bundle/README.md` §5.3) to the holding gateway node only:

```go
type NodeExtOutbound struct {
    Version      uint8              // 1, req: always 1
    ResourceID   []byte             // 2, req: 16 bytes
    SeatIdx      uint16             // 3, req: 0..65534
    LeaseEpoch   uint64             // 4, req: 0..2^63-1
    Provider     []byte             // 5, req: 16-byte provider_domain_id (§3.3)
    OutboundTag  string             // 6, req: deterministic engine outbound tag, [A-Za-z0-9._-]{1,64}
    Endpoints    []ExternalEndpoint // 7, req: endpoints for this seat, sorted by Ref
    NotAfter     uint64             // 8, req: HLC expiry of this projection
    Profile      *DeviceProfile     // 9, opt: synthetic profile to present, when the protocol carries one
    AllowedUsers []string           // 10, req (may be []): engine user keys "<uid_N hex>:<d decimal>"
                                    //     allowed to use this seat, sorted strictly ascending bytewise
}
```

For a gateway seat the issuer sets `OutboundTag = "ext-" ‖ hex(ext_ref)`, `Endpoints` to the
`Endpoints` of the resource's latest snapshot, `NotAfter` as in `spec/bundle/README.md` §4.2.3,
and `AllowedUsers` to the sorted list of canonical engine user keys `<uid_G hex>:<d decimal>`
(`docs/CONTROL_PLANE.md` §5.1a, `spec/bundle/README.md` §4.3: 32 lowercase hex digits of the
gateway-scoped pseudonym `uid_G`, `":"`, and canonical unsigned decimal slot `0 <= d <= 2^63 - 1`
without leading zeros or sign).

- **Derivation and node blindness:** Because node bundles strip `User` and `Device` ops
  (`docs/CONTROL_PLANE.md` §8.4) and gateway nodes do not hold `pseudo_secret`, the authority
  derives `AllowedUsers` from the seat's `SeatLease.beneficiary`. When `beneficiary` is the
  16-byte `user_id` of an active `User` (`status = 1`), the authority computes
  `uid_G = HMAC-SHA256(pseudo_secret, L("uid") ‖ lp(G) ‖ lp(user_id))[0:16]` and includes
  `<uid_G hex>:<d decimal>` for every active, non-revoked `Device` slot `d` belonging to
  `user_id`. When `beneficiary` is omitted (unassigned pool seat), the `User` is absent or
  inactive, or the user has no active devices, `AllowedUsers` is `[]` (empty). No `user_id`, user
  name, or cross-node identity is ever exposed to `G`. If the authority lacks `pseudo_secret` (or a
  beneficiary `user_id` is not 16 bytes) while compiling a seat with a `beneficiary`, compilation
  fails rather than emitting an unrestricted outbound.
- **Gateway enforcement and fail-closed behaviour:** `G` enforces `AllowedUsers` in routing rules
  before redirecting client connections to the seat's inner SOCKS5 hop (`spec/bundle/README.md`
  §4.2.3): `auth_user` matching `AllowedUsers` on inbounds that set `metadata.User` (`vless`,
  `hysteria2`), and `source_ip_cidr` resolved from `NodeSlots` / `AwgLease` active peer addresses
  for `AllowedUsers` on `awg` inbounds, immediately followed by an explicit `reject` rule for the
  seat's inner exit destination `(ext_addr, ext_port)`. Missing field 10 fails bundle verification
  (`non_canonical_record` → `bad_node_ext_creds`), an empty `AllowedUsers` (`[]`) admits nobody, and
  unmatched users, unattributed inbounds, or slots without an active AWG lease on `G` are rejected
  and never fall through to direct egress.
- **Update propagation:** Adding, revoking, or tombstoning a `Device`, changing `User.status`,
  updating `AwgLease`, or updating `SeatLease` changes the authority's `ops_digest`
  (`spec/proto/authority/README.md` §5.2). On `G`'s next `GetBundle` poll, the authority issues a
  new node bundle with updated `NodeSlots` and `NodeExtOutbound.AllowedUsers`; applying it updates
  `G`'s route rules and terminates live seat sessions for removed identities.

The gateway runs one outbound per seat, from the first endpoint (in `Ref` order) whose protocol and
transport its engine supports, bound to one fixed local address; an endpoint it cannot run is skipped
and reported, never silently replaced by another seat's endpoint.

### 4.5. Resource state records (`StateRecord`, ADR-0032 §16, ADR-0033 §4)

Plain (not encrypted); they carry no credentials and no user identifiers other than `uid_N`.

```go
// pace/<id> — written by authorities every PacingParams.IntervalS.
type PaceState struct {
    Version    uint8        // 1, req: always 1
    ResourceID []byte       // 2, req: 16 bytes
    ComputedAt uint64       // 3, req: Unix seconds
    Mode       uint8        // 4, req: 1 free | 2 share | 3 paced | 4 reserve
    UsedBytes  uint64       // 5, req: U
    Forecast   uint64       // 6, opt: P
    SharePPM   uint32       // 7, opt: current cost bonus for needy consumers in share
    Allowances []Allowance  // 8, opt: per consumer, sorted by Consumer; omitted in free and share
    PeriodEnd  uint64       // 9, req: Unix seconds
}

type Allowance struct {
    Consumer []byte  // 1, req: 1..32 bytes: uid_N (16) of a user behind a gateway, node_id (32),
                     //         or device_id of a direct holder
    RateBps  uint64  // 2, req: token-bucket rate, bytes per second
    BurstB   uint64  // 3, req: bucket size, bytes
}

// usage/res/<id>/<period>/<seat> — written by the holding gateway (trusted) every 15 min.
type SeatUsage struct {
    Version    uint8          // 1, req: always 1
    Up         uint64         // 2, req: bytes to the provider this period
    Down       uint64         // 3, req: bytes from the provider this period
    Probe      uint64         // 4, opt: of which monitoring probes
    Consumers  []ConsumerUse  // 5, opt: per consumer, sorted by Consumer
    LastActive uint64         // 6, opt: Unix seconds of the beneficiary's last session
}

type ConsumerUse struct {
    Consumer []byte  // 1, req: as in Allowance
    Bytes    uint64  // 2, req: up + down this period
    Demand   uint64  // 3, opt: EWMA of offered rate (bytes/s) before shaping
}

// mon/<id>/<seat> — written by the holder.
type MonState struct {
    Version  uint8   // 1, req: always 1
    Tier     uint8   // 2, req: 1 T0 | 2 T1 | 3 T2
    Profile  uint8   // 3, req: 1 standard | 2 frugal
    RTTp50Ms uint32  // 4, opt
    RTTp95Ms uint32  // 5, opt
    Success  uint32  // 6, opt: success rate over the last 15 min, ppm
    Goodput  uint64  // 7, opt: bytes/s of the last page or heavy probe
    ProbeBPH uint64  // 8, opt: probe bytes in the last hour
}

// seat/<id>/<seat> — written by an authority when a holder confirms a drain (ADR-0032 §7).
type SeatDrain struct {
    Version    uint8   // 1, req: always 1
    LeaseEpoch uint64  // 2, req: epoch in state draining
    Holder     []byte  // 3, req: device_id that confirmed
    DrainedAt  uint64  // 4, req: Unix seconds; reported (seat_drained) after the device removed the
                       //         outbound from meshbox and closed its connections
}
```

`tele/<id>/<cohort>` (`TeleCohort`, published when `DeviceCount >= 5`, ADR-0032 §14) and
`usage/res/<id>/<period>/attr` (`DirectUsageAttribution`) are produced by authorities from
`POST /v1/telemetry` reports and provider deltas; `<cohort>` is `CC/AS<n>` or
`CC/AS<n>/<network_type>`. Their canonical CBOR schemas, aggregation, privacy, and retention rules
are defined in `spec/proto/authority/README.md` §10 (`v0-draft`, proposed ADR-0032; vectors
pending).

## 5. Parser contract

Raw payloads are **never** forwarded to `meshbox`. A pure, I/O-free parser (`core/extsub/parse`)
turns input into `[]ExternalEndpoint` under hard limits and an explicit allowlist. Input arrives by
URL (any host, port and path, e.g. `https://sub.example.net:8443/sub/<token>`), by file upload or as
pasted text; all three go through the same parser.

### 5.1. Hard limits

| Limit | Maximum | Behaviour on excess |
|---|---|---|
| Fetch scheme | `https://`; `http://` allowed with warning bit 0 (ADR-0032 Q6) | other schemes rejected |
| HTTP redirects | `3` | reject (every target checked by the SSRF-safe dialer; no `https` → `http` downgrade) |
| HTTP timeouts (connect / total) | `5 s` / `15 s` | `err_fetch_timeout` |
| Raw body or uploaded file | `2 MiB` | `err_response_too_large` |
| Decoded payload (after gzip / base64) | `4 MiB` | `err_decoded_too_large` |
| Base64 decoding rounds | `1` | further nesting is treated as plain text |
| Container nesting depth (JSON, later YAML) | `16` | `err_nesting_depth` |
| Single URI line | `4096` bytes | skip entry, count in `SkippedInvalid` |
| Raw candidate entries | `2048` | `err_too_many_entries` |
| Endpoints after deduplication | `256` | truncate tail, warning bit 2 |
| Endpoint label | `64` runes, printable UTF-8, no control or ANSI characters | strip / truncate |

### 5.2. Formats (MVP)

Detection order: JSON (first non-space byte `{` or `[`), INI (`[Interface]`), URI list, base64 of a
URI list.

- **URI lists**, plain or base64 (std, url-safe, with or without padding, line-wrapped); blank lines
  and lines starting with `#` ignored; the URI fragment is the label:
  - `vless://` — `security` in `{reality, tls}`; `type` in `{tcp (incl. flow xtls-rprx-vision), ws,
    grpc, httpupgrade, xhttp}`;
  - `vmess://` — base64 JSON (v2rayN form), AEAD only (`aid = 0`);
  - `trojan://` — `tls`; `tcp`, `ws`, `grpc`;
  - `ss://` — SIP002 and the legacy base64 `method:password@host:port` form; AEAD and `2022-blake3-*`
    ciphers only;
  - `hysteria2://`, `hy2://` — optional `obfs=salamander`, `pinSHA256`, `sni`;
  - `tuic://` — v5;
  - `wireguard://`, `wg://` — private key, peer public key, address, MTU, `reserved`;
  - `awg://` — AmneziaWG links as exported by Throne-compatible clients: the WireGuard fields plus
    `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`, `I1`–`I5`; the exact grammar is pinned by parser
    vectors.
- **sing-box JSON:** a config with `outbounds[]`, a single outbound object or an array of outbounds;
  only types `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard`. Sections
  `inbounds`, `route`, `dns`, `experimental`, `endpoints` and outbounds `selector`, `urltest`,
  `direct`, `block`, `dns` are ignored.
- **Xray JSON:** a config with `outbounds[]`, or a top-level array of such configs (as some panels
  return); only `protocol` in `{vless, vmess, trojan, shadowsocks, wireguard}`, with
  `streamSettings` mapped for `network` in `{tcp, ws, grpc, httpupgrade, xhttp}` and `security` in
  `{tls, reality}`. Outbounds `freedom`, `blackhole`, `dns`, `loopback` are ignored.
- **WireGuard / AmneziaWG `.conf`:** only `[Interface]` (`PrivateKey`, `Address`, `MTU`, AWG scalars
  `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`, `I1`–`I5`) and `[Peer]` (`PublicKey`, `PresharedKey`,
  `Endpoint`, `PersistentKeepalive`; `AllowedIPs` ignored). `DNS`, `PreUp`, `PostUp`, `PreDown`,
  `PostDown`, `Table`, `SaveConfig` are stripped.

Entries of a recognised format whose protocol `meshbox` does not run are kept out of `Endpoints`,
counted in `Unsupported`, and shown by the admin tools as `unsupported_by_engine` (warning bit 3).

**Next step (not MVP):** Clash / Mihomo YAML (`proxies[]` only; `proxy-providers`, `rule-providers`
rejected; the YAML dependency stays outside `core` or is justified separately), `socks://`,
`http(s)://` proxy URIs, `anytls://`, Amnezia `vpn://`. **Not planned:** SSR, OpenVPN, IPsec,
proprietary encrypted client formats, `detour` chains.

### 5.3. Mandatory rejections

- **No remote includes:** remote URL references, `proxy-providers`, `rule-providers`, nested
  subscription fetches.
- **No filesystem paths:** any `*_path` option (`certificate_path`, `key_path`, `ca_path`, …).
- **No chaining:** sing-box `detour`, Xray `proxySettings` and `sockopt.dialerProxy`.
- **No insecure TLS by default:** `allowInsecure=1`, `insecure: true`, `allowInsecure: true` rejected
  unless `Resource.allow_insecure_tls == true` (then warning bit 1).
- **No weak or legacy protocols:** VLESS without `security` in `{reality, tls}`, VMess with
  `alterId > 0`, Shadowsocks with non-AEAD ciphers (`none`, `rc4-md5`, `*-cfb`, `*-ctr`) or SIP003
  plugins.
- **No private, loopback, link-local or overlay addresses:** `127.0.0.0/8`, `::1`, RFC 1918,
  `169.254.0.0/16`, `fe80::/10`, `100.64.0.0/10`, `fc00::/7`, multicast, `0.0.0.0/8`, `::` and the
  network's `overlay_prefix`, both at parse time (literal IPs, info-stub entries such as
  `127.0.0.1:1`) and at dial time (`net.Dialer.Control` after DNS resolution) for the HTTP fetch and
  for data-plane connections. The SSRF filter applies equally to `http://` and `https://` sources.

## 6. Vectors

`spec/vectors/extsub/` (generator `gen_reference.py`, independent reader `read_reference.py`):

| Suite | Contents |
|---|---|
| `extsub/secrets` | `extsub_secret[g]` (§3.1) |
| `extsub/item` | item key, AAD and wire for kinds `source`, `profile`, `snapshot` with fixed nonces; the `res/<id>/snap` envelope; open failures |
| `extsub/provider` | `provider_domain_id` with and without a `provider` label (§3.3) |
| `extsub/hwid` | default `DeviceProfile.HWID` with `source_gen` (§4.2) |
| `extsub/encoding` | canonical CBOR of the §4.1–§4.5 records and decode errors |

Error codes: `bad_length` (wrong fixed size, ciphertext shorter than 40 bytes, IP not 4/16 bytes,
consumer/holder not 1..32 bytes), `bad_integer` (derivation input above `2^63 - 1`), `auth_failed`
(AEAD), `bad_value` (out-of-range enum, unknown `kind`, `seat_idx > 65534`, URL scheme other than
`http(s)://`, HWID not `[0-9A-Fa-f-]{16,64}`, label over 64 runes, port 0, protocol outside the §4.3
list, `update_interval_s` outside `900..86400`, more than 256 endpoints, outbound tag syntax,
`AllowedUsers` entry not matching canonical `<uid_N hex>:<d decimal>` with `0 <= d <= 2^63 - 1`),
`bad_order` (endpoints, allowances, consumers, or `AllowedUsers` not strictly ascending by `Ref` /
`Consumer` / element),
`bad_version` (`Version != 1`), plus the `core/cbor` and schema codes (`type`,
`non_canonical_record`, `record_key`). Decoding checks CBOR first, then the schema of the whole
tree, then `Version` of every record, then the value rules record by record in pre-order; the first
failure is reported.

Parser fixtures, limits, source-URL checks and `dedup_key`: `spec/vectors/extsub/parse/`
(generator `gen_fixtures.py`). Pending: the extensions of `spec/vectors/oplog/` and `spec/vectors/bundle/`.
