# Parser fixtures (`extsub/parse`, v0-draft)

Fixtures for the pure subscription parser `core/extsub/parse` defined in
`spec/extsub/README.md` §5 (ADR-0032 §13). Expectations are written by hand from the contract
below; `gen_fixtures.py` only lays them out (`--check` verifies the files are current). All hosts
are `example.net` names or documentation ranges, all keys and UUIDs are fake.

| Suite | File | Subject |
|---|---|---|
| `extsub/parse/payloads` | `payloads.json` + `inputs/*` | payload → normalized endpoints |
| `extsub/parse/headers` | `headers.json` | `subscription-userinfo`, `profile-update-interval` |
| `extsub/parse/source_url` | `source_url.json` | syntactic source-URL check (no DNS) |
| `extsub/parse/dedup` | `dedup.json` | normalized endpoint → `ExternalEndpoint`, `dedup_key` (`dedup`), `Ref` (`spec/extsub` §4.3) |

This file pins details that `spec/extsub/README.md` §5 leaves open. Items marked **(gap)** are
choices made here that the spec text should confirm.

## 1. Payload cases

`input.file` is relative to this directory. `input.options` (all optional):
`allow_insecure_tls` (bool, `Resource.allow_insecure_tls`), `forbidden_prefixes` (CIDR strings,
the network `overlay_prefix`), `engine_protocols` (protocols `meshbox` runs; absent = all),
`limits` (`max_body_bytes`, `max_decoded_bytes`, `max_line_bytes`, `max_entries`,
`max_endpoints`, `max_depth`, `max_label_runes`; absent = §5.1 defaults 2 MiB, 4 MiB, 4096, 2048,
256, 16, 64).

`expect` is either `{"error": "<document code>"}` or a result:

```json
{"format": "uri_list", "endpoints": [ ... ], "unsupported": [ ... ],
 "errors": [{"kind": "line", "index": 3, "code": "bad_port", "name": "label"}],
 "truncated": 0, "warnings": 0}
```

Empty fields are omitted (`endpoints` is always present). Comparison is on JSON values; object
key order is irrelevant, array order is significant.

### 1.1. Detection and document-level codes

1. Body longer than `max_body_bytes` → `err_response_too_large`.
2. A body starting with the gzip magic `1f 8b` is inflated (at most `max_decoded_bytes`, else
   `err_decoded_too_large`); the format is that of the inflated text. **(gap: §5.1 names gzip but
   not who inflates.)**
3. A UTF-8 BOM is dropped. Empty or whitespace-only → `format: "empty"`, no endpoints.
4. First non-empty line `[Interface]` or `[Peer]` (case-insensitive) → `wg_conf`. This check runs
   **before** JSON detection because `[Interface]` starts with `[` **(gap: §5.2 lists JSON
   first)**.
5. First non-space byte `{` or `[` → JSON. Invalid JSON → `err_invalid_json`; more than
   `max_depth` nested containers → `err_nesting_depth`; top-level keys `providers`,
   `outbound_providers`, `proxy-providers`, `rule-providers` → `err_remote_include`; no outbound
   found → `err_unknown_format`. Accepted shapes: object with `outbounds[]`; a single outbound
   object; an array of outbounds; an array of configs with `outbounds[]`. Outbounds with `type`
   are sing-box, with `protocol` Xray; `format` is `singbox_json` or `xray_json` after the first
   outbound.
6. Any line whose trimmed form starts with `<scheme>://` → `uri_list`.
7. Otherwise all ASCII whitespace is removed and the rest is decoded as base64 (std or url-safe,
   padded or not). Failure, non-UTF-8 or NUL bytes, or no `<scheme>://` line in the result →
   `err_unknown_format`; decoded size over `max_decoded_bytes` → `err_decoded_too_large`. Success
   → `base64_uri_list`; one decoding round only.
8. More than `max_entries` candidate entries (non-blank, non-`#` lines; JSON outbounds; `[Peer]`
   sections) → `err_too_many_entries`.

Clash YAML and HTML fall through to `err_unknown_format`.

### 1.2. Entries and per-entry errors

One bad entry never fails the document. `errors[]` is in input order; `kind`/`index` are
`line` (1-based line number of the possibly decoded text), `outbound` (0-based position in the
flattened outbound sequence of the document, ignored outbounds included) or `peer` (0-based
`[Peer]` section). `name` is the sanitized label when it could be extracted. Fixtures contain one
defect per entry; with several defects the reported code is implementation-defined.

| Code | Meaning |
|---|---|
| `line_too_long` | line over `max_line_bytes` (URI lists, `.conf`) |
| `invalid_utf8` | line is not UTF-8 |
| `not_uri` | line has no `<scheme>://` |
| `unsupported_protocol` | scheme / outbound type outside the MVP set (`ssr`, `socks`, `http(s)`, `hysteria`, …) |
| `malformed_uri` | URI or embedded JSON/base64 cannot be split or decoded |
| `bad_host` | host empty, not a valid DNS name or IP literal, IPv6 zone, last DNS label starting with a digit (`2130706433`, `0x7f.0.0.1`) |
| `bad_port` | port missing (except `hysteria2`, default 443), not decimal, outside 1–65535 |
| `forbidden_address` | literal IP in a §5.3 forbidden range or `forbidden_prefixes`; `localhost`, `*.localhost` |
| `bad_credentials` | UUID not canonical 8-4-4-4-12, empty password, `2022-blake3-*` key of the wrong length |
| `bad_key` | WireGuard key or Reality public key not 32 bytes of base64 |
| `bad_param` | invalid value of a known parameter (flow, obfs, ALPN, short id, MTU, reserved, AWG scalar, VLESS `encryption` other than `none`, missing WireGuard address) |
| `no_tls` | VLESS / Trojan without TLS or Reality |
| `unsupported_security` | security outside the protocol's allowlist (e.g. Trojan + Reality) |
| `unsupported_transport` | transport outside `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp` (Trojan: `tcp`, `ws`, `grpc`) |
| `insecure_tls` | certificate verification disabled while `allow_insecure_tls` is false |
| `weak_cipher` | Shadowsocks non-AEAD cipher, VMess legacy cipher |
| `sip003_plugin` | Shadowsocks `plugin` |
| `vmess_alterid` | VMess `alterId > 0` |
| `chaining` | `detour`, `proxySettings`, `dialerProxy` anywhere in an outbound |
| `file_path` | any key ending in `_path`, `certificateFile`, `keyFile` |
| `nesting_depth` | VMess link JSON deeper than `max_depth` |

Outbounds `selector`, `urltest`, `direct`, `block`, `dns` (sing-box) and `freedom`, `blackhole`,
`dns`, `loopback` (Xray) are skipped silently.

### 1.3. Normalized endpoint

```json
{"protocol": "vless", "server": "example.net", "port": 443, "name": "label",
 "uuid": "…", "password": "…", "method": "…", "flow": "xtls-rprx-vision",
 "transport": {"type": "ws", "host": "…", "path": "…", "service_name": "…", "mode": "…", "header_type": "http"},
 "tls": {"security": "reality", "sni": "…", "alpn": ["h2"], "fingerprint": "chrome",
         "public_key": "…", "short_id": "…", "spider_x": "/", "pin_sha256": ["…"], "insecure": true},
 "hysteria2": {"obfs": "salamander", "obfs_password": "…", "ports": "443,20000-30000"},
 "tuic": {"congestion_control": "bbr", "udp_relay_mode": "native"},
 "wireguard": {"private_key": "…", "public_key": "…", "preshared_key": "…",
               "addresses": ["10.0.0.2/32"], "mtu": 1420, "reserved": [1, 2, 3], "keepalive": 25,
               "jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 32,
               "h1": "…", "h2": "…", "h3": "…", "h4": "…", "i1": "…", "i2": "…", "i3": "…", "i4": "…", "i5": "…"},
 "extra": {"param": "raw value"}}
```

- `protocol` ∈ `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard`, `awg`.
- `server`: lowercase DNS name (trailing dot removed, ASCII only — IDNs must be punycode
  **(gap)**) or IP literal without brackets in `netip` canonical form.
- `transport` is present exactly for `vless`, `vmess`, `trojan` (default `tcp`; Xray `raw` →
  `tcp`, `splithttp` → `xhttp`). `header_type` `none`, grpc `mode` `gun` and xhttp `mode` `auto`
  are defaults and omitted. `host`, `path`, `service_name`, `mode` are kept whenever given.
- `tls` is present when TLS or Reality is used (always for `hysteria2`, `tuic`); ALPN keeps
  order; SNI and fingerprint lowercase; Reality `public_key` re-encoded as unpadded url-safe
  base64; `short_id` lowercase hex, at most 16 digits, even length; `pin_sha256` lowercase hex
  without colons.
- `method`: Shadowsocks cipher (alias `chacha20-poly1305` → `chacha20-ietf-poly1305`); VMess
  security (empty → `auto`; allowed `auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`
  **(gap)**).
- VLESS `encryption=none` is dropped; VLESS / VMess / TUIC ids must be canonical UUIDs (Xray
  string-to-UUID mapping is not supported **(gap)**).
- WireGuard keys are re-encoded as padded std base64. The protocol is `awg` for `awg://` and
  whenever an AWG key is present.
- `extra` keeps parameters the parser does not interpret, as strings: URI query keys verbatim;
  JSON keys as dotted paths (`transport.max_early_data`, `interface.ListenPort`), strings
  unquoted, other values as compact JSON. `extra` is informational and is never forwarded to
  `meshbox` **(gap: §5 says "explicit allowlist"; unknown parameters are kept here instead of
  rejecting the entry)**.
- Query strings are split on `&` and `=` and percent-decoded with `+` kept literally (WireGuard
  keys in real links are often not escaped); the first occurrence of a key wins.
- Label: URI fragment (VMess: `ps`; JSON: `tag`), percent-decoded, ANSI escape sequences, C0/C1
  controls and bidi controls removed, trimmed, truncated to `max_label_runes`; empty → omitted.

### 1.4. Result

`endpoints` keeps input order. Duplicates — endpoints equal in everything except `name` — keep
the first occurrence. Endpoints whose protocol is not in `engine_protocols` move to
`unsupported`. More than `max_endpoints` endpoints: the tail is cut, `truncated` counts it.
`warnings` bits: 1 = an accepted endpoint has `insecure: true`, 2 = truncated, 3 =
`unsupported` not empty (bit 0, plain `http://` source, belongs to the source URL).

## 2. URI grammars pinned here

- `vless://<uuid>@<host>:<port>?<query>#<label>` — `security` (`tls`|`reality`), `type`, `flow`
  (`xtls-rprx-vision`, `xtls-rprx-vision-udp443`), `sni`, `alpn`, `fp`, `pbk`, `sid`, `spx`,
  `host`, `path`, `serviceName`, `mode`, `headerType`, `encryption`, `allowInsecure`/`insecure`.
- `trojan://<password>@<host>:<port>?<query>#<label>` — as VLESS; `security` defaults to `tls`.
- `vmess://<base64 JSON>` — v2rayN keys `ps add port id aid scy net type host path tls sni alpn
  fp` (`port`, `aid` string or number); `type` is grpc mode for `net=grpc`, else header type.
- `ss://<base64(method:password)>@<host>:<port>[/][?plugin=…]#<label>` (SIP002, userinfo also
  as percent-encoded `method:password`) and legacy `ss://<base64(method:password@host:port)>#<label>`.
- `hysteria2://` / `hy2://<auth>@<host>[:<port>[,<ports>]]/?sni&obfs&obfs-password&pinSHA256&insecure&alpn&mport#<label>`
  — the whole userinfo is the password; a port list in the authority sets `port` to its first
  number and `hysteria2.ports` to the list (`mport` likewise).
- `tuic://<uuid>:<password>@<host>:<port>?congestion_control&udp_relay_mode&alpn&sni&allow_insecure#<label>`.
- `wireguard://`, `wg://`, `awg://<private key>@<host>:<port>?<query>#<label>` **(gap: §5.2
  defers the `awg://` grammar to these vectors; this is the narrowest form compatible with
  Throne/v2rayN `wireguard://` links)**. Query keys (case-insensitive): `publickey` (required),
  `presharedkey`, `address` (required, comma-separated CIDRs or bare IPs → /32, /128), `mtu`
  (576–65535), `reserved` (`a,b,c`, each 0–255), `keepalive` (0–65535), and AWG `jc`, `jmin`,
  `jmax`, `s1`, `s2` (decimal 0–65535), `h1`–`h4` (decimal uint32 or `lo-hi` range, kept as text),
  `i1`–`i5` (kept as text). Other keys go to `extra` (AWG 2.0 `s3`, `s4` included **(gap)**).

## 3. Headers suite

`input.subscription_userinfo` → `expect.userinfo`: `;`-separated `key=value`, keys
case-insensitive, `upload`, `download`, `total`, `expire`, each a decimal integer 0…2^63−1;
invalid values drop that field only; the first valid occurrence wins; other keys are ignored.

`input.profile_update_interval` → `expect.refresh_sec`: a positive decimal number of hours,
converted to seconds and clamped to 900…86400 (ADR-0032 §13); anything else →
`err_bad_header`.

## 4. Source URL suite

`input.url` (+ optional `forbidden_prefixes`) → `{"warnings": n}` or `{"error": code}`; checks
in this order: unparsable, control characters or spaces → `err_bad_url`; scheme not `https` /
`http` → `err_bad_scheme`; any userinfo (even empty) → `err_userinfo`; empty host, port outside
1–65535, last DNS label starting with a digit → `err_bad_url`; IP literal in a forbidden range,
IPv6 zone, `localhost`, `*.localhost` → `err_forbidden_address`. `http` sets warning bit 0
(value 1). Resolved addresses are checked again by the dialer (not part of this suite).
