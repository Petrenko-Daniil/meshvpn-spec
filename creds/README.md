# Credential derivation, acceptance windows, and AWG leases (spec v0-draft)

> **Status: v0-draft** (2026-12-16). Supplements `docs/CONTROL_PLANE.md` §5.1a,
> [ADR-0004](../../docs/adr/0004-secrets-and-credentials.md),
> [ADR-0018](../../docs/adr/0018-awg-address-pinning.md),
> [ADR-0019](../../docs/adr/0019-node-id-and-server-psk.md), and
> [ADR-0030](../../docs/adr/0030-device-slots.md).
> Vectors: `spec/vectors/creds/`. Implementation: `core/creds`.

## 1. Byte layout and range rules

Exact HKDF/HMAC byte layouts and fixed field lengths are defined in `docs/CONTROL_PLANE.md` §5.1a
and pinned by `spec/vectors/creds/{secrets,uid,cred,protocols,chain,node,awg_address}.json`.

Every integer entering a `u64` derivation or a window calculation MUST satisfy `0 ≤ n ≤ 2^63 − 1`;
any negative or oversized value fails with `bad_integer`.

## 2. Acceptance window time bounds (`window`, `window_set`)

Every field of `WindowState` (`now`, `interval`, `soft_expiry`, `g_rotated_at`, `g_grace`,
`c_changed_at`, `c_grace`, `c_d_changed_at`, `c_d_grace`, plus generation counters `g`, `c`,
`c_d`) MUST be non-negative and at most `2^63 − 1` (`0 ≤ v ≤ 2^63 − 1`), else `bad_integer`:

- **Why `now ≥ 0` and times `≥ 0`:** negative Unix timestamps and negative durations cannot arise
  from `NodeSlots` (`uint64` ≤ `2^63 − 1`, `spec/bundle/README.md` §4.1.1), and floor division
  `now / interval` and `satAdd` require non-negative values; callers passing signed `int64` times
  MUST reject any negative field with `bad_integer`.
- Grace bounds are exclusive (`now < changed_at + grace`, evaluated without signed overflow as
  `now < changed_at || now - changed_at < grace`).
- Timer slot bounds are inclusive (`max(0, now_slot - W) <= s <= now_slot + 1`, where
  `now_slot = floor(now / interval)` and `W = max(2, ceil(soft_expiry / interval))`).
- For `protocol = "awg"`, `InstalledSet` uses `G = {g}`, `C = {c}`, and `S = {0}`; only
  `c_d_grace` adds a second tuple `(g, c, c_d - 1, 0)` (ADR-0030).

## 3. AWG pinned lease resolution (`awg_pinned`)

Each `Lease` represents an `AwgLease` log operation for peer `peer = (uid_N, d, c_d)` on a node's
AWG `/16` IPv4 + `/64` IPv6 pool:

- Fields: `op_hash` (32 bytes), `hlc` (`0..2^63−1`), `author` (32 bytes), `uid` (16 bytes), `d`
  (`0..2^63−1`), `c_d` (`0..2^63−1`), `ipv4` (ignored when `tombstone = true`), `tombstone` (bool),
  `anchored` (derived, not an `AwgLease` wire field; `spec/oplog/README.md` §5.1 defines the
  dependency and HLC rule).
- **Per-peer merge (LWW):** among all leases for one `(uid, d, c_d)`, the lease with the **largest**
  `(hlc, author, op_hash)` wins (`hlc` numeric, `author` bytewise, `op_hash` bytewise). `anchored`
  does NOT participate in per-peer LWW. If the peer's winning lease has `tombstone = true`, the peer
  holds no IPv4 address.
- **Per-address conflict resolution and HLC lower bound:** among surviving non-tombstone peers that
  pin the same `ipv4`, holders are ordered ascending by:
  1. `unanchored` (`anchored = true` precedes `anchored = false` — an anchored lease beats any
     unanchored lease regardless of `hlc`, `spec/oplog/README.md` §5.1);
  2. `hlc` (numeric ascending);
  3. `op_hash` (32-byte bytewise lexicographical ascending);
  4. `peer = (uid, d, c_d)` (`uid` 16-byte bytewise ascending, then `d` numeric ascending, then
     `c_d` numeric ascending).

  The first holder in this total order is installed (with computed IPv6 `h6(k)`); every subsequent
  holder enters `conflicts` with `lost_to = winner.peer`. Both `installed` and `conflicts` output
  lists are sorted ascending by `peer`.

## 4. Order of checks when several violations apply

Each operation checks inputs strictly in the order below; the first failing check produces the
error code (`core/creds`):

| Function | Check order (first failure wins) |
|---|---|
| `CredSecret`, `SubSecret`, `PseudoSecret` | `master_secret` len 32 (`bad_length`) → `network_id` len 32 (`bad_length`) → `g ≤ 2^63−1` (`bad_integer`) |
| `NodeKey` | `cred_secret` len 32 (`bad_length`) → `node_id` len 32 (`bad_length`) |
| `UID` | `pseudo_secret` len 32 (`bad_length`) → `node_id` len 32 (`bad_length`) → `user_id` len 16 (`bad_length`) |
| `Cred` | `node_key` len 32 (`bad_length`) → `uid` len 16 (`bad_length`) → `d, c, c_d, s ≤ 2^63−1` (`bad_integer`) |
| `EngineUserKey` | `uid` len 16 (`bad_length`) → `d ≤ 2^63−1` (`bad_integer`) |
| `ProtoKey`, `Derive` | `cred` len 32 (`bad_length`) → known `protocol` (`unknown_protocol`) → valid/empty `method` (`unknown_method`) |
| `SS2022ServerPSK` | `node_key` len 32 (`bad_length`) → known `ss2022` `method` (`unknown_method`) → `tag` `[A-Za-z0-9._-]{1,64}` (`bad_tag`) |
| `AWGPresharedKey` | `cred` len 32 (`bad_length`) |
| `NewPool`, `ParsePool` | parse prefixes → IPv4 masked `/16` → IPv6 masked `/64` (`bad_prefix`) |
| `Pool.Allocate` | `uid` len 16 (`bad_length`) → `d, c_d ≤ 2^63−1` (`bad_integer`) → each `taken` IPv4 in pool & unreserved (`bad_addr`) → `len(used) < 65533` (`pool_exhausted`) |
| `Pool.Resolve` | for each `Lease` in input slice order: `uid` len 16 (`bad_length`) → `d, c_d, hlc ≤ 2^63−1` (`bad_integer`) → `op_hash, author` len 32 (`bad_length`) → if not tombstone, `ipv4` in pool & unreserved (`bad_addr`) |
| `Accept` | `WindowState` fields in `0..2^63−1` (`bad_integer`: non-negative `now`, `interval`, `soft_expiry`, `*_at`, `*_grace`, then `g, c, c_d ≤ 2^63−1`) → tuple checks `secret_gen` → `cred_gen` → `slot_gen` → `slot` |
| `InstalledSet` | known `protocol` (`unknown_protocol`) → `WindowState` fields in `0..2^63−1` (`bad_integer`) |
