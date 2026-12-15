# External VPN Subscriptions (`spec/extsub`, v0-draft)

> **Status: v0-draft (proposed)** (2026-12-15). Draft wire contracts for importing third-party VPN
> subscriptions into MeshVPN. Defined by [ADR-0032](../../docs/adr/0032-external-subscriptions.md)
> (status `proposed`).
>
> **No test vectors yet:** reference vectors (`spec/vectors/extsub/` and extensions to
> `spec/vectors/oplog/` and `spec/vectors/bundle/`) are intentionally omitted from this commit and
> will be added in a separate commit after ADR-0032 is accepted (`spec/CHANGELOG.md`).
>
> Related: `spec/oplog/README.md` (§5, §5.2 — entities `7 ExternalSubscription` and `8 ExternalLease`),
> `spec/bundle/README.md` (§4.1, §4.2, §5.3 — `NetworkBundle` field `16 NodeExtCreds`,
> `LogicalNode` field `7 Provider`), `docs/CONTROL_PLANE.md` (§4.6, §4.8, §5.1a, §6),
> ADR-0016 (canonical CBOR), ADR-0020 (sealed box v2), ADR-0022 (path engine failure domains),
> ADR-0030 (device slots).

## 1. Scope and storage split

External subscription state is split across three stores so periodic upstream refreshes do not
bloat the Config Log (`docs/CONTROL_PLANE.md` §10):

| Store | Record / Key | Author | Contents |
|---|---|---|---|
| Config Log (`spec/oplog`) | `7 ExternalSubscription` | Admin (`extsub:write`) | Mode, device limit, provider label, allowed groups/classes, cooldown policy, sealed source URL or inline config |
| Config Log (`spec/oplog`) | `8 ExternalLease` | Admin or `allocator_node` (`extsub:lease`) | Sticky binding `(sub_id, seat_idx, lease_epoch)` to a `Device`, `User`, or gateway `Node`; state, cooldown, sealed synthetic device profile |
| State Gossip (`CONTROL_PLANE` §6) | `extsub/<sub_id_hex>` | Designated fetcher authority or admin | Encrypted `ExternalSubSnapshot`: validated outbound endpoints, quota/expiry metadata, health status, `ETag` |
| `NetworkBundle` (`spec/bundle`) | `16 NodeExtCreds` (node) / `12 DeviceCreds` (device) | Authority issuer key / owner (`bundle:issue`) | Per-lease credentials sealed solely to the assigned gateway node (`purpose = "node-ext-creds"`) or leased device (`purpose = "device-creds"`) |

## 2. Encoding rules

All records in this specification use canonical CBOR per ADR-0016 and `spec/bundle/README.md` §2:
maps with unsigned integer keys, `"req"` fields always present, `"opt"` fields omitted when empty
and never encoded as empty or `null`, no floats, unknown keys preserved and ignored by logic, and
strict bytewise ascending order for sorted lists. Integers used in `u64(...)` cryptographic
derivations must satisfy `0 <= n <= 2^63 - 1` (`bad_integer` otherwise).

## 3. Secrets hierarchy and item encryption

Extends `docs/CONTROL_PLANE.md` §4.8 and §5.1a additively without modifying existing derivations or
vectors. Primitives `L`, `lp`, and `u64` are defined in `docs/CONTROL_PLANE.md` §5.1a.

### 3.1. `extsub_secret[g]`

```text
extsub_secret[g] = HKDF-SHA256(ikm = master_secret,
                               salt = 0x00^32,
                               info = L("extsub-secret") ‖ lp(network_id) ‖ u64(g),
                               len  = 32)
```

`extsub_secret[g]` is sealed to authorities with sealed box v2 (ADR-0020,
`purpose = "authority-secrets"`), alongside `cred_secret[g]`, `pseudo_secret`, and `sub_secret[g]`.
It is **never** distributed to regular nodes, gateway nodes, or client devices.

### 3.2. Item AEAD encryption (`source`, `profile`, `snapshot`)

To store a single compact ciphertext in `oplog` and `StateRecord` regardless of authority count
`N`, each confidential item of subscription `sub_id` (16 bytes) at generation `g` is encrypted with
XChaCha20-Poly1305 using a random 24-byte nonce:

```text
item_key = HKDF-SHA256(ikm  = extsub_secret[g],
                       salt = 0x00^32,
                       info = L("extsub-item/" ‖ kind) ‖ lp(network_id) ‖ lp(sub_id) ‖ u64(g),
                       len  = 32)
aad      = L("extsub-aad/" ‖ kind) ‖ lp(network_id) ‖ lp(sub_id) ‖ u64(g)
wire     = nonce (24 B) ‖ XChaCha20-Poly1305.Seal(item_key, nonce, plaintext, aad)
```

Defined `kind` values:

| `kind` | Location | Plaintext (canonical CBOR) |
|---|---|---|
| `"source"` | `ExternalSubscription.source_sealed` (field 4) | `ExternalSourcePayload` (§4.1) |
| `"profile"` | `ExternalLease.profile_sealed` (field 9) | `DeviceProfile` (§4.2) |
| `"snapshot"` | `StateRecord` value for `extsub/<sub_id_hex>` | `ExternalSubSnapshot` (§4.3) |

Ciphertexts shorter than `24 + 16 = 40` bytes fail with `bad_length`; authentication or AAD
mismatch fails with `auth_failed`.

### 3.3. Provider failure-domain identifier

The opaque routing failure-domain identifier carried in `LogicalNode.Provider`
(`spec/bundle/README.md` §4.2, field 7) and fed into `core/path` `Domain.Provider` is:

```text
provider_key       = utf8(ExternalSubscription.provider)  if field 2 is present and non-empty
                   = sub_id                               otherwise
provider_domain_id = BLAKE2b-256(L("ext-provider") ‖ lp(provider_key))[0:16]
```

Multiple subscriptions sharing the same `ExternalSubscription.provider` label share one 16-byte
`provider_domain_id`, allowing `core/path` to treat them as one correlated failure domain without
exposing provider names or subscription IDs to clients.

## 4. Auxiliary record schemas

### 4.1. `ExternalSourcePayload` (plaintext of `source_sealed`)

```go
type ExternalSourcePayload struct {
    Version     uint8             // 1, req: always 1
    URL         string            // 2, opt: HTTPS subscription URL; req iff source_kind == 1 (http_url)
    InlineData  []byte            // 3, opt: raw URI list, sing-box JSON, or WG/AWG .conf; req iff source_kind == 2
    UserAgent   string            // 4, opt: explicit User-Agent override for http_url refresh
    ExtraHeader map[string]string // 5, opt: non-identifying static fetch headers (allowlisted keys only)
}
```

### 4.2. `DeviceProfile` (plaintext of `profile_sealed`)

Synthetic, stable device identity sent on `http_url` refresh requests so legitimate updates do not
register phantom devices on upstream panels. Must **never** contain real hardware identifiers (MAC
addresses, serial numbers, hostnames).

```go
type DeviceProfile struct {
    Version     uint8   // 1, req: always 1
    HWID        string  // 2, req: 16..64 ASCII hex/UUID chars, derived deterministically per (sub_id, seat_idx, lease_epoch)
    UserAgent   string  // 3, opt: HTTP User-Agent string (default neutral fetcher UA)
    DeviceOS    string  // 4, opt: neutral x-device-os value (e.g. "Linux")
    OSVersion   string  // 5, opt: neutral x-ver-os value (e.g. "6.x")
    DeviceModel string  // 6, opt: neutral x-device-model value (e.g. "server-gw")
}
```

Deterministic default `HWID` derivation (32 lowercase hex characters):

```text
hwid_bytes = HMAC-SHA256(key = extsub_secret[g],
                         msg = L("ext-hwid") ‖ lp(sub_id) ‖ u64(seat_idx) ‖ u64(lease_epoch))[0:16]
```

### 4.3. `ExternalSubSnapshotEnvelope` and `ExternalSubSnapshot` (`StateRecord` `extsub/<sub_id_hex>`)

The `StateRecord.Value` for key `"extsub/" + lowercase_hex(sub_id)` carries a small unencrypted
envelope naming `secret_gen`, followed by the `"snapshot"` AEAD ciphertext (§3.2):

```go
type ExternalSubSnapshotEnvelope struct {
    Version    uint8   // 1, req: always 1
    SecretGen  uint64  // 2, req: 0..2^63-1, generation g of extsub_secret[g]
    Ciphertext []byte  // 3, req: §3.2 AEAD ciphertext of ExternalSubSnapshot (kind = "snapshot")
}

type ExternalSubSnapshot struct {
    Version          uint8              // 1, req: always 1
    SubID            []byte             // 2, req: 16 bytes
    FetchedAt        uint64             // 3, req: Unix seconds
    Health           uint8              // 4, req: 1 active | 2 degraded | 3 quota_exhausted | 4 expired | 5 banned_suspected
    ETag             string             // 5, opt: HTTP ETag from last successful refresh
    UpdateIntervalS  uint32             // 6, opt: provider profile-update-interval clamped to [900, 86400]
    QuotaUpload      uint64             // 7, opt: bytes from subscription-userinfo upload=
    QuotaDownload    uint64             // 8, opt: bytes from subscription-userinfo download=
    QuotaTotal       uint64             // 9, opt: bytes from subscription-userinfo total= (0/omitted = unlimited)
    ExpireAt         uint64             // 10, opt: Unix seconds from subscription-userinfo expire=
    Endpoints        []ExternalEndpoint // 11, req (may be []): deduplicated, allowlist-validated endpoints sorted by Ref
    SkippedInvalid   uint32             // 12, opt: count of raw entries dropped by allowlist/limits
}

type ExternalEndpoint struct {
    Ref          []byte             // 1, req: 16 bytes, BLAKE2b-256(canonical dedup tuple)[0:16]
    Label        string             // 2, opt: sanitized printable UTF-8, <= 64 runes
    Protocol     string             // 3, req: allowlisted protocol ("vless", "trojan", "hysteria2", "shadowsocks", "vmess", "tuic", "wireguard", "awg")
    Host         string             // 4, req: canonical domain name or IP literal (never private/loopback/overlay)
    ResolvedIPs  [][]byte           // 5, opt: 4- or 16-byte public IPs resolved by fetcher (for direct_sticky kill-switch compatibility)
    Port         uint16             // 6, req: 1..65535
    Transport    map[string]Scalar  // 7, opt: allowlisted protocol/transport scalars (text, bytes, uint, bool)
    Creds        map[string]Scalar  // 8, req: allowlisted credential scalars (uuid, password, method, private_key, psk, ...)
    RegionHint   string             // 9, opt: coarse region hint if parsed
}
```

Deduplication within one subscription uses:

```text
dedup_key = BLAKE2b-256(L("ext-endpoint") ‖ lp(protocol) ‖ lp(canonical_host) ‖ u64(port)
                        ‖ lp(transport_type) ‖ lp(sni) ‖ lp(path_or_sid) ‖ lp(cred_hash))
Ref       = dedup_key[0:16]
```

Deduplication applies **only within a single `sub_id`**. Two distinct subscriptions referencing the
same upstream `host:port` with different credentials remain distinct endpoints with independent
leases (they share `Endpoint` in `core/path`, never credentials).

### 4.4. `NodeExtOutbound` (plaintext of `NetworkBundle` field `16 NodeExtCreds`)

Delivered inside a sealed box v2 (`purpose = "node-ext-creds"`, `spec/bundle/README.md` §5.3) to
the assigned gateway node only:

```go
type NodeExtOutbound struct {
    Version     uint8              // 1, req: always 1
    SubID       []byte             // 2, req: 16 bytes
    SeatIdx     uint16             // 3, req: 0..65534
    LeaseEpoch  uint64             // 4, req: 0..2^63-1
    Provider    []byte             // 5, req: 16-byte provider_domain_id (§3.3)
    OutboundTag string             // 6, req: deterministic engine outbound tag, [A-Za-z0-9._-]{1,64}
    Endpoints   []ExternalEndpoint // 7, req: allowlist-validated endpoints for this gateway lease, sorted by Ref
    NotAfter    uint64             // 8, req: HLC expiry of this gateway credential projection
}
```

## 5. Strict allowlist parser contract

Raw subscription payloads are **never** forwarded to `meshbox`. A pure, I/O-free parser translates
supported input into `[]ExternalEndpoint` under hard limits and an explicit allowlist.

### 5.1. Hard resource limits

| Limit | Maximum | Behavior on excess |
|---|---|---|
| HTTP fetch scheme | `https://` only | Reject (`http://` only under explicit local test flag) |
| HTTP redirects | `3` | Reject (every redirect target checked by SSRF-safe dialer) |
| HTTP timeouts (connect / total) | `5 s` / `15 s` | `err_fetch_timeout` |
| Raw HTTP response body | `2 MiB` | `err_response_too_large` |
| Decoded payload (after gzip / base64) | `4 MiB` | `err_decoded_too_large` |
| Container nesting depth (JSON / future YAML) | `16` | `err_nesting_depth` |
| Single URI line length | `4096` bytes | Skip entry, increment `SkippedInvalid` |
| Raw candidate entries per subscription | `2048` | Reject (`err_too_many_entries`) |
| Retained endpoints after dedup | `256` | Truncate tail with warning |
| Sanitized endpoint label | `64` runes (printable UTF-8, no control/ANSI chars) | Strip/truncate |

### 5.2. Accepted formats and schemes (MVP)

- **URI lists** (plain text or base64 std/raw/url): `vless://`, `trojan://`, `hy2://`,
  `hysteria2://`, `ss://` (SIP002), `vmess://` (base64 JSON), `tuic://` (v5), `wireguard://`.
- **sing-box JSON subset**: only top-level `outbounds[]` entries of types `vless`, `trojan`,
  `hysteria2`, `shadowsocks`, `vmess`, `tuic`, `wireguard`. All other top-level sections
  (`inbounds`, `route`, `dns`, `experimental`, `endpoints`) and non-proxy outbounds (`selector`,
  `urltest`, `direct`, `block`, `dns`) are ignored/dropped.
- **WireGuard / AmneziaWG `.conf` INI subset**: only `[Interface]` (`PrivateKey`, `Address`, `MTU`,
  and AWG scalars `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`, `I1`–`I5`) and `[Peer]` (`PublicKey`,
  `PresharedKey`, `Endpoint`, `PersistentKeepalive`). `DNS`, `PreUp`, `PostUp`, `PreDown`,
  `PostDown`, `Table`, and `SaveConfig` are stripped/rejected.

### 5.3. Mandatory rejections

- **No remote includes:** remote URL references, `proxy-providers`, `rule-providers`, and nested
  subscription fetches are forbidden.
- **No filesystem paths:** any `*_path` option (`certificate_path`, `key_path`, `ca_path`, etc.) is
  rejected.
- **No `detour` chaining:** imported outbounds with `detour` set are rejected.
- **No insecure TLS downgrade by default:** `allowInsecure=1` / `insecure: true` is rejected unless
  `ExternalSubscription.allow_insecure_tls == true`.
- **No weak/legacy protocols or plugins:** VLESS without `security` in `{reality, tls}`, VMess with
  `alterId > 0`, Shadowsocks with non-AEAD/legacy ciphers (`none`, `rc4-md5`, `*-cfb`, `*-ctr`) or
  SIP003 external plugins are rejected.
- **No private, loopback, link-local, or overlay addresses:** `127.0.0.0/8`, `::1`, RFC 1918
  (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`),
  CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, unspecified (`0.0.0.0/8`, `::`), and the
  network's `overlay_prefix` are rejected both at parse time (literal IPs and info-stub entries) and
  at dial time (in `DialContext` / `net.Dialer.Control` after DNS resolution) for both HTTP fetch
  and data-plane connections.

## 6. Vectors (pending)

No reference vectors exist yet for `spec/extsub`. Once ADR-0032 is accepted, a separate commit will
add `spec/vectors/extsub/` (KDF, item AEAD, `provider_domain_id`, `ExternalSubSnapshot` encoding,
allowlist parser and SSRF rejection fixtures) and extend `spec/vectors/oplog/` and
`spec/vectors/bundle/`.
