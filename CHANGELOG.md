# spec changelog

Wire formats and reference vectors in this module are **v0-draft** until volunteer migration. Until then a format may change without a new ADR, provided that:

1. the vectors in `vectors/` are regenerated in a **separate commit** (never together with the implementation that must satisfy them);
2. the change is recorded here, newest first, with affected suites and whether previously valid encodings become invalid;
3. the spec text or the ADR that defines the format gets a short clarification.

After the v1 freeze, every format change requires a new ADR.

Entry format:

```
## YYYY-MM-DD — <summary>
- Suites: <paths under vectors/>
- Compatibility: <breaking | additive | vectors-only>
- Defined by: <ADR / spec section>
```

## Unreleased (v0-draft)

### `users:create` scope and creator-derived `User`/`Device` ids
- Suites: `oplog/resources` (vectors-only change; new cases).
- Compatibility: additive. New optional fields `User.creator_key`/`User.id_nonce` (7/8) and
  `Device.creator_key`/`Device.id_nonce` (9/10); new scope `users:create` as an alternative to
  `users:write` for `(User, Put)` and `(Device, Put)` only; new validation code `not_creator`
  (§6 step 8c). Ops and ids that did not carry these fields are unaffected.
- Defined by: `spec/oplog/README.md` §5, §5.2, §5.3, §6 steps 3, 7e, 8c; ADR-0041 addendum
  (meshvpn#34).
  A key holding `users:create` can create a new `User` and enroll its first `Device` (linked by
  `Deps`) but cannot edit or tombstone a `User`/`Device` it did not create, cannot revoke any
  `Device`, and cannot touch `Group` at all — narrower than `users:write`, which this scope
  supplements, not replaces.

### AwgLease lower-bound and peer tie-break coverage (#12)
- Suites: `creds/awg_pinned` (new slot and slot-generation peer tie-break cases, generated in a
  separate commit).
- Compatibility: additive (clarifies that anchoring is derived under `spec/oplog` §5.1 and
  cross-references the existing authority sync re-forwarding contract; no wire format change).
- Clarifies that the `anchored` value consumed by AWG lease resolution is derived from the `Deps`
  and HLC rule, and points sync signature-set re-forwarding to `spec/proto/authority` §7.1 and
  fork resolution to `CONTROL_PLANE.md` §3.6.

### Authority API under secret base paths (#28)
- Suites: `authority/url` (new), `authority/invite` (new cases with URL paths; existing cases
  unchanged), added in a following separate commit.
- Compatibility: **breaking** for server behaviour, **no wire encoding change**. Endpoint paths are
  relative to the authority URL; requests outside the configured paths are answered as an ordinary
  website instead of with API errors. The invite stays version `1` and invites without a URL path
  stay valid. Existing clients already keep a URL path. Migration: ADR-0043 §2.6.
- Defined by: `docs/adr/0043-authority-api-secret-base-path.md`, `spec/proto/authority/README.md` §2.6.

### Signed authority list in the bundle (#23)
- Suites: `oplog/authority_list`, `bundle/authority_list` (new), `oplog/validate` (the `unsupported-entity`
  case moves from type 12 to type 99, because 12 is now `AuthorityList`; other existing cases
  unchanged), added in a following separate commit.
- Compatibility: **additive**. New entity `12 AuthorityList`, `ClientView` field `11`,
  `NetworkBundle` field `18` (forbidden for the device audience). Older recipients ignore the new
  fields and report the op `unsupported_body`; previously valid encodings stay valid.
- Defined by: `docs/adr/0042-authority-list-in-bundle.md`, `spec/oplog/README.md` §5.5,
  `spec/bundle/README.md` §4, `spec/proto/authority/README.md` §4.8.

### Clarify re-forwarding of merged AUM signature sets during sync (#12)
- Suites: none (spec text only; no vector or encoding change).
- Compatibility: **additive** (documents existing `core/chain` and `core/sync` behaviour).
  - `spec/proto/authority` §4.1 and §7.1: specifies pull-only re-forwarding of merged, normalised
    AUM signature sets via `SyncOps(AUMIDs)` and `sigs_hash`, persistence and cache invalidation on
    `chain.Merged`, `NegChain` invalidation when `chain_tree_digest` changes, and the exact-duplicate
    `Op` case where attached AUMs commit without triggering an immediate sync pass.
- Defined by: `spec/proto/authority/README.md` §4.1, §7.1 (`CONTROL_PLANE §3.5` steps 5 and 7,
  `§3.6`, `ADR-0017`).

### Local agent IPC: stricter redaction audit and request checks (#26)
- Suites: `localapi/requests`, `localapi/secrets` (new negative cases in the following separate
  commit).
- Compatibility: **breaking** for `events` with `"types": []`, now `invalid_request` (ADR-0039 §7.5
  requires one or more types). `AuditAgentMessage` now rejects URLs, addresses, privileged paths and
  stack traces in every string value and field name, and input over the 64 KiB agent frame cap.
  `WriteFrame` returns `io.ErrShortWrite` on a silent short write. The wire encoding is unchanged.
- Defined by: `docs/adr/0039-local-agent-api.md` §7.5 and §10, `spec/localapi/README.md`.

### Local agent IPC API contract (`spec/localapi`, v0-draft, #26)
- Suites: `localapi/framing`, `localapi/requests`, `localapi/responses`, `localapi/events`,
  `localapi/secrets` (added in the following separate commit).
- Compatibility: **additive** (new local IPC contract; no existing wire format or vector changed).
  Defines the length-prefixed UTF-8 JSON framing (`128 KiB` default request cap, `12 MiB`
  bundle-import request cap, `64 KiB` agent frame cap), protocol version `"v": 1`, envelopes,
  the five v1 commands (`status`, `connect`, `disconnect`, `events`, `import`), the 14 error codes,
  strict request decoding (rejecting unknown fields, duplicate keys, non-exact key casing, bad
  UTF-8, non-integer numbers), forward-compatible client decoding (ignoring unknown optional fields
  in responses and events), and `AuditAgentMessage` enforcing ADR-0039 §10 redaction rules.
- Defined by: `docs/adr/0039-local-agent-api.md` (accepted, issue #26), `spec/localapi/README.md`.

### Node bundles no longer carry `AwgLease` ops
- Suites: none (no vector or encoding change).
- Compatibility: **issuer behaviour**; previously valid bundles stay valid. A node must not rely on
  lease ops in `Ops`: it takes AWG peers from `NodeSlots`, which is authoritative.
- Defined by: `spec/bundle/README.md` §4.1.1 and §8 (decision issue meshvpn#27).
- Size check: a node bundle with 20,000 AWG slots is about 1.1 MB (the lease ops alone were about
  7.4 MB), under the 4 MiB warning level of the reference authority and the 8 MiB response cap.

### Additive negative and boundary conformance vectors (v0-draft, #8)
- Suites: `authority/telemetry` (67 cases), `chain/encoding_errors` (48 cases),
  `oplog/seat_limits` (10 cases), `extsub/parse/dedup_rules` (9 cases),
  `bundle/project_errors` (6 cases), `telemetry/classification_edges` (5 cases); no existing
  suite or vector file changed.
- Compatibility: **additive** (no wire format or existing vector change; covers rejection and
  boundary rules already stated in spec prose).
  - `spec/proto/authority` §10: negative schema, canonicality, ordering, `TeleCohort`,
    `DirectUsageAttribution`, auth, size-cap, interval, clock-skew, and replay checks for
    `SubmitTelemetry`.
  - `docs/CONTROL_PLANE.md` §3.4–§3.5, ADR-0016/0017/0021: negative AUM canonical CBOR,
    schema canonicality, pair arity, and static-check error codes.
  - `spec/oplog` §5.4: `loan-of-loan`, `loan_of_epoch` mismatch, `manual_only` with
    `res:write@own`, revoked holders retaining `rebind_policy`/`cooldown_sec`, loan+return
    consuming source budget, `capacity_mode` boundaries, and `draining`/`cooldown`/`released`
    compilation states.
  - `spec/extsub` §4.3: `path_or_sid` precedence, `dedup_key` distinctness for creds/SNI/transport,
    zero/false/empty/`extra` omission, and `Ref`-sorted collision collapse.
  - `spec/bundle` §4.2.3, §9: `ProbeSink` foreign/unbucketed address leaks, empty bucket,
    unknown variant, and gateway logical exit isolation by `Via` entry membership.
  - `spec/telemetry` §2, §5: intra-session `silence` gap, unclosed `host.sleep` (inter-session
    and trailing), unclosed `offline`, and malformed envelope lines counted in `torn_lines`.
- Defined by: `spec/proto/authority/README.md` §10, `docs/CONTROL_PLANE.md` §3.4–§3.5,
  `spec/oplog/README.md` §5.4, `spec/extsub/README.md` §4.3, `spec/bundle/README.md` §4.2.3 & §9,
  `spec/telemetry/README.md` §2 & §5.

### Sync cursor and bucket-prefix rejection rules (v0-draft, #8)
- Suites: `authority/sync_limits` (new negative conformance suite, 28 cases); no existing suite changed.
- Compatibility: **additive** (no wire format or existing vector change; documents server and peer-client rejection rules matching `core` commit `f3a982d`).
  - `spec/proto/authority` §4.2: rejects repeating or empty-page `NextCursor` values (`bad_value`) and requires `SyncDigest(mode=buckets)` replies to extend the queried `Prefix` by 1 byte when `len(query_prefix) < 4` or match it exactly when `len(query_prefix) == 4` (`bad_value`).
  - `spec/proto/authority` §4.3: states that `SyncOps` list caps (`256` `AUMIDs`, `1024` `OpIDs`, `256` `Ranges`) return `413 payload_too_large` on both requests and decoded cursors, requires decoded cursor `RangeSkipHash` length `0` or `32` (`400 bad_length`), and rejects repeating or non-progressing `NextCursor` pages (`bad_value`).
- Defined by: `spec/proto/authority/README.md` §4.2, §4.3.

### Gateway per-seat user ACL (`NodeExtOutbound.AllowedUsers`, v0-draft, #8)
- Suites: `extsub/encoding`, `bundle/encoding`, `bundle/verify` (regenerated in
  a separate commit).
- Compatibility: **breaking** (`v0-draft`):
  - `spec/extsub`: adds required field `10 AllowedUsers` (`[]string`, may be `[]`) to
    `NodeExtOutbound` (§4.4), holding canonical `<uid_N hex>:<d decimal>` engine user keys sorted
    strictly ascending bytewise (`bad_value` on invalid key syntax, `bad_order` on unsorted or
    duplicate entries, `non_canonical_record` when omitted). Derived by the authority from the seat
    beneficiary's active `Device` slots using `pseudo_secret` (without exposing `user_id` or names
    to the node).
  - `spec/bundle`: updates §4.2.3, §5.3, and §6.5 so the gateway node enforces `AllowedUsers`
    before the seat's inner SOCKS5 hop (`auth_user` rule on `vless`/`hysteria2` inbounds;
    `source_ip_cidr` resolved from `NodeSlots.AWG` / `AwgLease` peer addresses on `awg` inbounds)
    with a fail-closed catch-all `reject` rule on `(ext_addr, ext_port)`. Updates to `User`,
    `Device`, `AwgLease`, or `SeatLease` change `ops_digest` so the node's next `GetBundle` poll
    receives a reissued node bundle.
- Defined by: `spec/extsub/README.md` §4.4, §6; `spec/bundle/README.md` §4.2.3, §5.3, §6.5.

### Sealed device view (`device-view`) and `GetBundle` Proof of Possession (proposed, v0-draft, #8)
- Suites: `devicepop/view`, `devicepop/pop` (new: sealed device view and PoP derivation/verification
  vectors, ADR-0036), `bundle/encoding`, `bundle/verify` (regenerated: device bundles carry field 17
  instead of 11), `authority/encoding` (updated: `GetBundleChallengeRequest`,
  `GetBundleChallengeResponse`, `GetBundleRequest.Pop`/`BundlePop`, `u63` bounds on
  `KnownSeq`/`KnownOpCount`, and `bad_fields` for `Pop` on node audience).
- Compatibility: **breaking** (`v0-draft`):
  - `spec/bundle`: retires plaintext `NetworkBundle` field `11 View` (`bad_fields` on the wire; field
    number `11` is not reused) and replaces it with field `17 SealedView` (device audience only,
    required), sealing canonical `ClientView` with sealed box v2 (`purpose = "device-view"`,
    `aad = L("sealedbox/device-view") ‖ lp(network_id) ‖ lp(device_id) ‖ u64(seq)`,
    `generation = NetworkBundle.Seq`). Updates §6 verification order so chain, issuer signature,
    and freshness run before `SealedView` decryption (`view_open_failed`, `bad_view`) and
    `ClientView.DeviceID` check (§6.1 steps 1–3). `ViewFixture` (§4.5) keeps plaintext `ClientView`.
  - `spec/proto/authority`: adds `GetBundleChallenge` (`POST /v1/bundle/challenge`) and
    `GetBundleRequest` field `9 Pop` (`BundlePop{ChallengeID, Proof}`), requiring device callers to
    prove possession of `Device.box_key` via a single-use sealed-box nonce challenge
    (`purpose = "pop-challenge"`, `generation = ExpiresAt`) and HMAC-SHA256 proof bound to
    `request_hash` (`bundle-pop-req` / `bundle-pop`) alongside `bundle_token`. Adds error codes
    `pop_required`, `pop_expired`, `pop_invalid` (`401`). `node` and `admin` mTLS callers omit `Pop`.
- Defined by: `docs/adr/0036-sealed-device-view-and-pop.md` (proposed), `spec/bundle/README.md` §1,
  §2, §4.1, §4.2.2, §4.5, §5.4, §6, §6.1–§6.2, §11; `spec/proto/authority/README.md` §2.2–§2.3,
  §4.4, §4.4a, §5.4, §5.4.1, §6.1–§6.3, §8–§9.

### Probe sink over L3 tunnel entries (issue #22)
- Suites: none (spec text only).
- Compatibility: **additive** (no wire or vector change; client and node behaviour clarified).
- Defined by: `spec/bundle/README.md` §4.2.1. On an `awg` path the client dials
  `(exit.Overlay, Port)` instead of a loopback `ProbeSink.Address`, which an IP tunnel cannot reach;
  overlay exit nodes answer the sink on their overlay address too.
### Gateway logical exits (ADR-0032 §6, #8)
- Suites: `bundle/encoding`, `bundle/verify` (cases for `NetworkBundle` field `16 NodeExtCreds`,
  the `node-ext-creds` sealed box and §6.5, `LogicalNode` fields `7 Provider` / `8 Standing` /
  `9 ExitTrust`), `bundle/gateway` (new: seat derivations and the projected `LogicalNode` /
  `CandidatePath`); existing cases unchanged.
- Compatibility: **additive** (new optional fields and a new projection convention; existing
  encodings stay valid).
- Defined by: `spec/bundle/README.md` §4.2.3 (new), §9 rule 8, `Transport.Protocol` `"socks"` for the
  inner hop; `spec/extsub/README.md` §4.4 (`OutboundTag`, `Endpoints`, `NotAfter`, one outbound per
  seat). Derives `ext_ref`, `ext_inbound`, `ext_path`, `ext_addr` from `(resource_id, seat_idx)`.
### External subscriptions: endpoint mapping, `dedup_key` and `cred_hash` (#8)
- Suites: `extsub/parse/dedup` (new, separate commit).
- Compatibility: **additive**; defines what the draft left open (no existing suite changes).
- Defined by: `spec/extsub/README.md` §4.3. Maps a normalized parser endpoint to
  `ExternalEndpoint` (`Creds` keys `uuid`, `password`, `method`, `private_key`, `public_key`,
  `psk`, `obfs_password`; `Transport` keys are dotted normalized-JSON paths, `extra` dropped),
  pins the `dedup_key` inputs (`path_or_sid` = path, else gRPC service name, else Reality short
  id) and `cred_hash = BLAKE2b-256(L("ext-cred") ‖ sorted lp(key) ‖ lp(value))`.

### External subscription parser fixtures
- Suites: `extsub/parse/payloads`, `extsub/parse/headers`, `extsub/parse/source_url` (new, with
  input files under `vectors/extsub/parse/inputs/`).
- Compatibility: **additive** (new suites; no existing encoding changes).
- Defined by: `spec/extsub/README.md` §5 (ADR-0032 §13, proposed); details the spec leaves open
  (normalized endpoint JSON, per-entry error codes, `awg://` grammar, detection order, header and
  source-URL rules) are pinned in `vectors/extsub/parse/README.md` and marked as gaps there.

### External subscriptions: crypto and record vectors (ADR-0032 accepted)
- Suites: `vectors/extsub/secrets.json`, `item.json`, `provider.json`, `hwid.json`, `encoding.json`
  (new; generator `vectors/extsub/gen_reference.py`, independent reader `read_reference.py`).
- Compatibility: **additive** (first vectors for `spec/extsub`; no existing suite changed).
- Defined by: `spec/extsub/README.md` §3.1–§3.3, §4.1–§4.5, §6; ADR-0032 §2, §15.
  Pins `extsub_secret[g]`, the item AEAD (key, AAD, `nonce ‖ ciphertext` wire) for kinds `source`,
  `profile`, `snapshot`, the `res/<id>/snap` envelope, `provider_domain_id`, the default HWID with
  `source_gen`, and canonical CBOR of the §4 records. Clarifies the decode order (CBOR codes, schema,
  `bad_version`, then value rules in pre-order) and the value rules used as error codes (`bad_length`,
  `bad_value`, `bad_order`, `auth_failed`, `bad_integer`). Parser fixtures, `dedup_key`, and the
  `spec/vectors/oplog` / `spec/vectors/bundle` extensions remain pending.
### Resource layer: check order, seat projection and source budget (#8)
- Suites: `oplog/resources`, `oplog/seats` (new, separate commit); `oplog/validate` case
  `unsupported-entity` now uses entity type 12 (type 9 is `Group`); other existing cases unchanged.
- Compatibility: **additive** to released suites; tightens the unreleased resource-layer draft:
  - `spec/oplog` §6: step 3 accepts the `@own` variant of a `res:*` scope; step 7 split into ordered
    sub-steps 7a–7e with exact field combinations (`SeatLease` fields 4/5 only together and only with
    1, 2, 3, 7; `profile_sealed`/`secret_gen` together; `loan_of_epoch < lease_epoch`; `Resource`
    `capacity` not with `unlimited`, `refresh_sec` not with `inline`); step 8 split into 8a
    ownership (`not_owner`, identity and creation op may come from a `Deps` op of the same entity)
    and 8b allocator (new code `not_allocator`).
  - `spec/oplog` §5.2: the single-allocator rule identifies an authority issuer key by `Role =
    service` and `Label = "authority " ‖ hex(node_id)`; the allocator is shown by a `Resource` op
    in `Deps` carrying `allocator_node`.
  - `spec/oplog` §5.4 (new): seat projection — epochs, holder op, links through release ops,
    anchoring, conflict order `(anchored, HLC, op_hash, holder)` parallel to `AwgLease`, successor
    checks (rebind policy, cooldown, `min_dwell_sec`, loans) evaluated on op HLCs, per-seat source
    budget (`seat_source_budget`), capacity shedding; output record `SeatProjection` and
    `projection_digest`.
  - `spec/oplog` §5: `Resource` fields `34 max_sources_per_period` (default 2) and
    `35 source_period_sec` (default 2592000); defaults of `rebind_policy` (3), `cooldown_sec` (0);
    `home_cohort` grammar; record checks of §5.3.
  - `spec/proto/authority` §2.4, §8: issuer keys additionally hold `res:lease` while the authority is
    a resource's `allocator_node`; the issuer key label is normative.
- Defined by: `docs/adr/0032-external-subscriptions.md` §5, §7 and third round,
  `docs/adr/0033-policy-groups-quotas.md` §5, `spec/oplog/README.md` §5, §5.2–§5.4, §6,
  `spec/proto/authority/README.md` §2.4, §8.

### Resource layer: client and holder telemetry endpoint (proposed, draft)
- Suites: none yet (reference vectors for `authority/telemetry` are deferred to a separate commit
  after ADR-0032 is accepted).
- Compatibility: **additive** to released suites (new draft endpoint and state records; no existing
  suite or encoding changed).
- Defined by: `spec/proto/authority/README.md` §2.3, §6.1–§6.3, §10; `spec/extsub/README.md` §1,
  §4.5; `docs/adr/0032-external-subscriptions.md` §11, §14; `docs/adr/0033-policy-groups-quotas.md`
  §4.2.
  Adds canonical CBOR `SubmitTelemetry` (`POST /v1/telemetry`, `Version = 1`) with `device`
  (`bundle_token`) and `node` (mTLS `Node.sign_key`) authentication; per-path/resource quality
  samples (RTT p50/p95, loss ppm / success class / failure classes, momentary throughput buckets,
  monitoring tier/profile), per-seat/resource traffic volume (`UpBytes`, `DownBytes`, `ProbeBytes`,
  `DemandBps`), and `OwnDegraded`; strict privacy (no destinations, in-memory IP→cohort
  `(country, ASN)` lookup, 60 s timestamp coarsening, k-anonymity `>= 5` devices); replay
  protection (`Seq` + aligned `IntervalStart`/`IntervalEnd`), size caps (32 KiB req / 4 KiB resp),
  rate limits; untrusted client aggregation into `tele/<id>/<cohort>` (`TeleCohort`, MAD-filtered
  median, device weight `<= 1/5`) and `usage/res/<id>/<period>/...` (`SeatUsage`,
  `DirectUsageAttribution` with 0.8 threshold over 3 windows); and retention (14 d raw / 180 d
  aggregates).

### Resource layer: owner decisions of 2026-12-16 (proposed, draft)
- Suites: none yet (same deferral as the entry below).
- Compatibility: **additive** to released suites; changes the unreleased draft below:
  - `spec/oplog`: `Node 12 exit_trust`, `Resource 32 loan` (`LoanParams`) and `33 exit_trust`,
    `SeatLease` state `4 draining` and field `14 loan_of_epoch` with the loan projection rule;
    `PacingParams` fields 5/6 renamed `Share` / `ShareBonusMaxPPM` (default 50000); shrink key
    `6 usage_asc`.
  - `spec/bundle`: `LogicalNode` field `9 ExitTrust` (0..100).
  - `spec/extsub`: `PaceState.Mode 2` is `share` (was `boost`), field 7 `SharePPM`; new state record
    `seat/<id>/<seat>` (`SeatDrain`).
- Defined by: `docs/adr/0032-external-subscriptions.md` §7, §10, `docs/adr/0033-policy-groups-quotas.md`
  §4.2, `spec/oplog/README.md` §5, §5.2, §5.3, `spec/bundle/README.md` §4.2, §6,
  `spec/extsub/README.md` §1, §4.5.

### Resource layer: resources, seats, groups, policies, quota pools (proposed, draft)
- Suites: none yet (reference vectors for `extsub/*`, `oplog/*` and `bundle/*` are deferred to a
  separate commit after ADR-0032 and ADR-0033 are accepted).
- Compatibility: **additive** to released suites (draft spec only; no existing suite or encoding
  changed). Replaces the unreleased 2026-12-15 draft of entities `7 ExternalSubscription` /
  `8 ExternalLease`, which had no vectors or implementation:
  - `spec/oplog`: entity types `7 Resource` (fields `1..31`; `kind`, replaceable source with
    `source_gen`, `delivery` gateway/direct, `capacity_mode` fixed/unknown/unlimited, `lifetime`,
    `period`, `coherence`, creator-derived id with label `resource-id`), `8 SeatLease` (fields
    `1..13`; `holder_kind` device/node, `beneficiary`, label `seat-lease`), `9 Group` (`kind`
    user/node), `10 ResourcePolicy` (label `policy-id`), `11 QuotaPool` (label `pool-id`); records
    `Selector`, `ResourceSelector`, `Period`, `LendParams`, `TierParams`, `MonitorParams`,
    `PacingParams`; new fields `User 5 groups`, `User 6 tags`, `Node 11 groups`; scopes `res:write`,
    `res:lease`, `res:policy` with qualifier `@own`; new status `not_owner` (§6 step 8). Entity
    numbers continue `1..6` without collisions.
  - `spec/bundle`: optional `NetworkBundle` field `16 NodeExtCreds` keyed by `(ResourceID, SeatIdx)`
    (node audience only; sealed box v2 `purpose = "node-ext-creds"`), optional `LogicalNode` fields
    `7 Provider` and `8 Standing` (`2 reserve` = down-ranked owner seat).
  - `spec/extsub`: `extsub_secret[g]` KDF, item AEAD (`source`, `profile`, `snapshot`) keyed by
    `resource_id`, `provider_domain_id`, HWID derivation including `source_gen`, `ExternalSubSnapshot`
    (`StateRecord` `res/<id>/snap`, health `dead_suspected`, warnings), `NodeExtOutbound`, state
    records `pace/`, `usage/res/`, `mon/`; parser formats (URI lists/base64, sing-box JSON, Xray JSON,
    WireGuard/AmneziaWG `.conf`, `awg://`) and limits; `http://` sources allowed with a warning.
- Defined by: `docs/adr/0032-external-subscriptions.md`, `docs/adr/0033-policy-groups-quotas.md`
  (status `proposed`), `spec/extsub/README.md`, `spec/oplog/README.md` §5/§5.2/§5.3/§6,
  `spec/bundle/README.md` §4.1/§4.2/§5.3/§6/§6.5/§10, `docs/CONTROL_PLANE.md` §3.3, §4.6a.

### ClientView transport params, device invite v1, AwgLease lower-bound vectors, and check-order clarifications
- Suites: `authority/invite` (new); `creds/awg_pinned`, `creds/window`, `creds/window_set`.
- Compatibility: **additive** (new `authority/invite` suite and new `anchored` field / lower-bound,
  peer tie-break, and negative-window-time test cases; existing encodings unchanged):
  - normative `ClientView` `Transport.Params` table (`v0-draft`) for Reality/Vision, XHTTP,
    Hysteria2 (with `obfs_password` placed per-entry in the device-audience view), AWG (including
    `dns` tunnel resolver), and Trojan;
  - v1 device enrollment invite format (`invite.json` and `meshvpn-invite:<base64url>` URI) and
    deterministic validation order;
  - `AwgLease` HLC lower-bound (`anchored`) and `(uid_N, d, c_d)` peer tie-break vectors in
    `creds/awg_pinned`;
  - `WindowState` non-negativity (`0 <= v <= 2^63-1`, `bad_integer`) and exact check orders across
    `spec/creds`, `spec/bundle`, `spec/oplog`, and `spec/proto/authority`.
- Defined by: `spec/bundle/README.md` §4.2.2, §4.5, §6; `spec/proto/authority/README.md` §3, §5.6;
  `spec/oplog/README.md` §2, §5.1, §6; `spec/creds/README.md`.

### Authority sync and bundle refinements (AWG window, NodeSlots, copies in ops_digest, storage rule, issuer keys)
- Suites: `creds/window_set`; `authority/encoding`, `authority/digest`; `bundle/encoding`,
  `bundle/verify`; `oplog/encoding`, `oplog/validate`.
- Compatibility: **breaking**:
  - `installed_set` for `awg` ignores `g_grace` and `c_grace` (G = {g}, C = {c}); new `awg` cases
    during `g_grace` / `c_grace`;
  - `ops_digest` and `bucket_hash` hash `(op_hash || copies_hash)` per op (new label
    `sync/op-copies`), so every previous digest value changes; `SyncDigestResponse.Hashes` (field 10)
    is now `[]OpDigestEntry{1 op_hash, 2 copies_hash}` instead of `[][]byte`;
  - `HealthResponse` fields 3–9 are optional, all-or-none (anonymous callers get `{1, 2}`);
  - `bundle_token` / `sub_token` require `user_id` of exactly 16 bytes;
  - `AuthorFrontier` / `AuthorRange` integers `>= 2^63` are `bad_value`.
  Additive: `SubmitOpResponse.Status = 4` (`stored`, with `Reason`); `NetworkBundle` field
  `15 NodeSlots` (node audience only; `bad_fields` for devices; new check code `bad_node_slots`);
  `DeviceCreds` field `4 BundleToken` (24 bytes); oplog `User` field `4 cred_grace` and `Device`
  field `8 slot_grace` (`bad_body` without their generation field).
- Defined by: `spec/proto/authority/README.md` §2.4, §2.5, §4.1, §4.3, §4.4, §4.6, §5.2, §5.4,
  §7.1, §8; `spec/bundle/README.md` §4.1.1, §4.3, §6.4; `spec/oplog/README.md` §5, §5.1;
  `docs/CONTROL_PLANE.md` §4.4, §4.6, §4.8, §5.1a, §5.2, §5.3, §8, §9;
  `docs/adr/0030-device-slots.md` and `docs/adr/0031-authority-sync-v1.md`.

### Device slots in creds/AWG, oplog slot & node transport fields, bundle k-node & probe-sink
- Suites: `creds/cred`, `creds/protocols`, `creds/chain`, `creds/node`, `creds/awg_address`,
  `creds/awg_pinned`, `creds/window`, `creds/window_set`; `oplog/encoding`, `oplog/validate`,
  `oplog/merge`; `bundle/encoding`, `bundle/verify`, `bundle/clientview`, `bundle/project`.
- Compatibility: **breaking** for `creds/*` (`cred_N` now includes `u64(d)` and `u64(c_d)`,
  engine user key is `<uid_N hex>:<d decimal>`, AWG `h4`/`h6` and peer identity use `(uid_N, d, c_d)`,
  window tuples gain `c_d` / `slot_gen`); **additive** for `oplog/*` (Device fields `5 slot`,
  `6 slot_gen`, `7 manual`; Node public transport fields `8 reality`, `9 hysteria2`, `10 awg`;
  new entity `6 AwgLease` with scope `awg:lease`; `oplog` fixture chain adds `awg:lease` to owner
  scopes) and `bundle/*` (`NetworkBundle` field `14 NodeKeys` for sealed `k-node` delivery per
  generation; `ClientView` field `10 ProbeSink` for `/bytes/<n>`, `/generate_204`, `/hold`, `/ping`;
  explicit `Endpoint.Bucket -> ClientView.Bucket` propagation).
- Defined by: `docs/adr/0030-device-slots.md`, `docs/CONTROL_PLANE.md` §3.3/§4.4/§4.6/§5.1-5.2,
  `spec/oplog/README.md`, `spec/bundle/README.md`.

### Authority and sync v1 wire contract
- Suites: `authority/encoding`, `authority/digest` (new), with generator
  `vectors/authority/gen_reference.py` and independent reader `vectors/authority/read_reference.py`.
- Compatibility: additive (new protocol wire format; no existing suite changed).
- Defined by: `spec/proto/authority/README.md`, `docs/adr/0031-authority-sync-v1.md`.
  Defines HTTPS (TLS 1.3) transport with Ed25519 mTLS and `sub_secret[g]` capability tokens,
  canonical CBOR schemas for `SubmitOp`, `SyncDigest`, `SyncOps`, `GetBundle`, `Health`, and
  `ErrorResponse`, `GetSubscription` formats (`links`, `xray`, `singbox`, `clash`, `awg`),
  sync digest formulas (`chain_tree_digest`, `ops_digest`, `bucket_hash`, `frontier_hash`),
  and token derivations (`bundle-token`, `sub-token`).

### Local client flight-recorder telemetry format and gap classification
- Suites: `telemetry/classification` (new, with `.jsonl` trace fixtures and generator
  `vectors/telemetry/gen_reference.py`).
- Compatibility: additive (new local-only format; nothing is sent over the network).
- Defined by: `spec/telemetry/README.md`.
  Defines the JSONL record envelope (`ts`, `seq`, `session_id`, `proc_id`, `kind`, `path_id`),
  session/host/network/path/snapshot/dropped event kinds, crash-safe ring layout, forward-compatible
  unknown-kind handling, and normative gap classification (`crash`, `user_off`, `signal`, `sleep`,
  `offline`, `silence`).

### `Op` record, entities and single-author merge
- Suites: `oplog/encoding`, `oplog/validate`, `oplog/merge` (new), with an independent reader
  `vectors/oplog/read_reference.py`.
- Compatibility: additive (new format). `Op` records inside `NetworkBundle.Ops` are now
  byte-defined; the placeholder ops of the `bundle/*` vectors are unchanged and stay opaque there.
- Defined by: `spec/oplog/README.md`, `docs/CONTROL_PLANE.md` §4.3-4.7, `docs/adr/0027-control-plane-order-and-bundle.md`.
  New domain label `op` (`sig_msg = L("op") ‖ op_hash`); entity field ids for Network, Node,
  TransportProfile, User, Device; `state_digest` over a canonical `State` record.

### `NetworkBundle` / `ClientView` schema and vectors
- Suites: `bundle/encoding`, `bundle/verify`, `bundle/clientview`, `bundle/project` (new), with an
  independent reader `vectors/bundle/read_reference.py`.
- Compatibility: additive (new format, no existing suite changed).
- Defined by: `spec/bundle/README.md` (contract C11), `docs/adr/0027-control-plane-order-and-bundle.md`;
  uses ADR-0016, ADR-0020 (sealed box purpose `device-creds`), ADR-0021 (signature layout). New domain
  labels `bundle`, `edge-snapshot`; new scope `bundle:issue` (v0-draft).

### v0-draft baseline recorded
- Suites at baseline: `cbor/` (ADR-0016), `crypto/` (ADR-0017), `creds/` (ADR-0004, ADR-0018,
  ADR-0019), `sealedbox/` (ADR-0020), `chain/` (ADR-0021).
- Compatibility: no format change.
