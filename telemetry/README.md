# Client Flight Recorder Telemetry (spec v0-draft)

> **Status: v0-draft** (2026-12-15). Local-only client flight recorder format and gap
> classification rules. Until the volunteer migration this format may change without a new ADR:
> vectors regenerated in a separate commit, an entry in `spec/CHANGELOG.md`, and a clarification
> in this file. When text and vectors disagree, the vectors win and the text is fixed.
>
> **Local only.** Nothing described here is transmitted over the network; remote telemetry upload
> requires a dedicated ADR.
>
> Vectors: `spec/vectors/telemetry/`. Implementation: `client/telemetry`, `client/agent`,
> `client/cmd/meshvpn`.

## 1. Purpose and privacy invariants

The flight recorder is always on locally. Its purpose is to explain after the fact **how** a
connection degraded and to separate **channel degradation** (path stalls, freezes, dial failures,
switches) from **non-channel interruptions** (user turned VPN off, signal stop, process crash/kill,
device sleep/resume, host lost its default network route).

Hard privacy rules:

- Record **path and session states only** — never per-connection records, destination hosts or IPs,
  DNS queries, or application traffic metadata.
- Entry servers appear **only** as opaque `path_id` labels from configuration (never public IPs,
  ports, SNIs, or credentials).
- Network change events may carry the OS interface name (`iface`, e.g. `wlan0`, `eth0`) and a
  boolean `has_default_route`, never gateway IPs, local IPs, MAC addresses, or SSIDs.

## 2. File layout and crash safety

- **Encoding**: UTF-8 JSON Lines (NDJSON) — one compact JSON object per line, terminated by `\n`
  (0x0A). No pretty-printing, no BOM.
- **Ring storage**: numbered segment files `events-000001.jsonl`, `events-000002.jsonl`, … in the
  telemetry directory (monotonically increasing 6-digit decimal index).
- **Default directory**:
  1. `$STATE_DIRECTORY/telemetry` when `STATE_DIRECTORY` is set (systemd `StateDirectory=meshvpn`);
  2. `/var/lib/meshvpn/telemetry` when running as root (`euid == 0`);
  3. `$XDG_STATE_HOME/meshvpn/telemetry` (falling back to `$HOME/.local/state/meshvpn/telemetry`).
- **Size bound**: default `max_files = 8`, `max_file_bytes = 4 MiB` (32 MiB total cap),
  configurable. When appending a line would exceed `max_file_bytes` on a non-empty active segment,
  the recorder fsyncs and closes the current segment, opens the next index, and removes the oldest
  segments beyond `max_files`.
- **Durability**: the recorder calls `fsync` immediately after writing `session.down`.
- **Crash safety (torn lines)**: a power loss or `SIGKILL` may leave a truncated or malformed line
  at the end of a segment. Readers MUST skip any unparseable line (recording it in `torn_lines`)
  instead of failing, and continue reading subsequent lines/segments in chronological order.

## 3. Common record envelope

Every JSONL line carries these common fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `ts` | string | req | UTC timestamp in RFC3339 with millisecond precision (`2006-01-02T15:04:05.000Z`). |
| `seq` | uint64 | req | Monotonic sequence number within `session_id`, starting at `1`. Missing numbers indicate dropped/lost lines. |
| `session_id` | string | req | Random 128-bit lowercase hex string (32 chars) generated freshly per `meshvpn up` / `meshvpn run`. |
| `proc_id` | int | req | OS process ID (`pid`) of the process that wrote the record. |
| `kind` | string | req | Dotted event kind (§4). |
| `path_id` | string | opt | Opaque `PathID` label from config; omitted on non-path events. |

**Forward compatibility:** consumers MUST accept unknown `kind` values and unknown JSON fields
without error. When draining `core/path.Engine.DrainTrace()`, unknown kernel `TraceKind` values
`k` are emitted with `kind = "path." + k`, preserving `path_id`, `reason`, `detail`, and `num`.

## 4. Event kinds

Optional fields are omitted when empty (`omitempty`). Numeric trace metrics from
`core/path.TraceRecord.Num` are stored under `num` (`map[string]float64`, snake_case keys with unit
suffixes such as `rtt_ms`, `cost_ms`, `gap_ms`, `bytes`).

### 4.1. Session lifecycle

- **`session.up`** (`seq = 1`, emitted on startup):
  - `v` (int, opt): schema version (`1` for v0-draft).
  - `mode` (string, opt): `"tun"` (`meshvpn up`) or `"proxy"` (`meshvpn run`).
  - `paths` (`[]string`, opt): configured `path_id` labels.
- **`session.down`** (fsynced on write):
  - `reason` (string, req): `"user"` (`meshvpn down`), `"signal"` (`SIGTERM`/`SIGINT`), or
    `"crash-recovered"` (written on the next startup when the preceding session in the ring lacked
    `session.down`, carrying the preceding session's `session_id` and `seq = prev_last_seq + 1`).
  - `detail` (string, opt): short non-sensitive detail (e.g. `"SIGTERM"`, `"SIGINT"`).

### 4.2. Host and network events

- **`host.sleep`**: emitted when sleep is detected (wall-clock jump relative to monotonic clock
  exceeding `3 × tick_interval`). Timestamped at sleep onset (`max(prev_tick_wall, last_event_ts)`).
  - `gap_ms` (int64, opt): detected wall-minus-monotonic jump in milliseconds.
- **`host.resume`**: emitted immediately after `host.sleep` at wake time.
  - `slept_ms` (int64, opt): wall-clock elapsed duration across sleep in milliseconds.
  - `mono_ms` (int64, opt): monotonic elapsed duration across the tick in milliseconds.
- **`net.change`**: emitted on initial route observation and whenever the host's default-route
  state changes (on Linux, polled every 2 s from `/proc/net/route`, ignoring the client's own TUN
  interface).
  - `iface` (string, opt): default-route interface name (omitted when `has_default_route` is false).
  - `has_default_route` (bool, req): `true` when an active physical default route exists, `false`
    when offline.

### 4.3. Path kernel events

- **`path.transition`**: path state change (`core/path.TraceTransition`).
  - `path_id` (req), `from` (string, opt), `to` (string, req: `healthy`|`suspect`|`failed`|`recovering`),
    `reason` (string, opt), `detail` (string, opt), `num` (opt).
- **`path.switch`**: primary path change for a class bucket (`core/path.TraceSwitch`).
  - `path_id` (req, equals `to`), `key` (string, opt: `tcp`|`udp`), `from` (string, opt),
    `to` (string, req), `reason` (string, opt), `detail` (string, opt), `num` (opt).
- **`path.probe`**: probe scheduled or applied (`core/path.TraceProbeRequested` / `TraceProbeResult`).
  - `path_id` (req), `phase` (string, opt: `"requested"`|`"result"`), `reason` (string, opt),
    `detail` (string, opt), `num` (opt).
- **`path.freeze_check`**: freeze suspicion evaluated (`core/path.TraceFreezeCheck`).
  - `path_id` (req), `reason` (string, opt), `detail` (string, opt), `num` (opt).
- **`path.cost`**: cost inputs recorded at a decision (`core/path.TraceCost`).
  - `path_id` (req), `reason` (string, opt), `detail` (string, opt), `num` (opt).
- **`path.snapshot`**: periodic snapshot emitted every **60 s** (and once on start so short
  sessions carry state).
  - `paths` (array, req): one object per candidate path:
    - `id` (string, req): `PathID`
    - `state` (string, req): `healthy`|`suspect`|`failed`|`recovering`
    - `rtt_ms` (int64, opt): fast EWMA end-to-end RTT in milliseconds (omitted if 0)
    - `cost_ms` (int64, opt): path cost in milliseconds (omitted if 0)
    - `conns` (int, opt): live connections on this path (omitted if 0)
    - `flaps` (int, opt): recent flap count (omitted if 0)
    - `verified` (bool, opt): end-to-end verified (omitted if false)

### 4.4. Recorder diagnostics

- **`recorder.dropped`**: emitted when `core/path.DrainTrace()` reports `dropped > 0` (or the
  recorder itself dropped events).
  - `n` (uint64, req): number of dropped records.
  - `source` (string, opt): `"kernel_trace"` (default) or `"recorder"`.

## 5. Gap classification rules (normative)

A reader groups valid events into sessions by `session_id` in chronological order of first
appearance. Let `silence_threshold` default to **150 s** (`2.5 × 60 s` snapshot interval).

For each session `S`:

- `S.start` is the timestamp of its first event.
- `S.last_live_ts` is the timestamp of its last event excluding `session.down{reason:"crash-recovered"}`.
- `S.end` is the timestamp of its final event (or `S.last_live_ts` if ended by `crash-recovered`).

The reader emits gaps in chronological order using these exact rules:

1. **`sleep`** (intra-session):
   - Opens at `host.sleep.ts`, closes at the matching `host.resume.ts`.
   - If the session ends (or another session begins) while still in sleep with no `host.resume`, the
     gap closes at the next session's start (or `at` for a trailing session, or `S.end` if neither
     applies) and stays classified as `sleep`.
2. **`offline`** (intra-session):
   - Opens at `net.change` with `has_default_route == false` (when not already offline).
   - Closes at the next `net.change` with `has_default_route == true` (or at `S.last_live_ts` if the
     session ends while still offline).
3. **`silence`** (intra-session, unexplained):
   - Between consecutive events `e[i]` and `e[i+1]` of the same session (excluding
     `session.down{reason:"crash-recovered"}`), if `e[i+1].ts - e[i].ts > silence_threshold` and
     the host is neither in `sleep` nor `offline`, emit a `silence` gap `[e[i].ts, e[i+1].ts]`.
4. **Inter-session gap** (between session `S` and the immediately following session `S_next`):
   - `S` ended with `session.down{reason:"user"}` → **`user_off`** `[S.end, S_next.start]`.
   - `S` ended with `session.down{reason:"signal"}` → **`signal`** `[S.end, S_next.start]`.
   - `S` ended with `session.down{reason:"crash-recovered"}` → **`crash`** `[S.last_live_ts, S_next.start]`.
   - `S` has **no** `session.down`:
     - If `S` was in an unclosed `host.sleep` → already covered as **`sleep`** `[sleep_ts, S_next.start]`.
     - Otherwise → **`crash`** `[S.last_live_ts, S_next.start]`.
5. **Trailing gap** (after the last session `S_last`, only when a non-zero reference time `at > S_last.last_live_ts` is supplied):
   - `S_last` ended with `session.down{reason:"user"}` → **`user_off`** `[S_last.end, at]`.
   - `S_last` ended with `session.down{reason:"signal"}` → **`signal`** `[S_last.end, at]`.
   - `S_last` ended with `session.down{reason:"crash-recovered"}` → **`crash`** `[S_last.last_live_ts, at]`.
   - `S_last` has **no** `session.down`:
     - If `at - S_last.last_live_ts > silence_threshold`:
       - unclosed `host.sleep` → **`sleep`** `[sleep_ts, at]`;
       - otherwise → **`crash`** `[S_last.last_live_ts, at]`.
     - Otherwise (`<= silence_threshold`): `S_last` is still **active** (no trailing gap).

**Channel degradation vs gaps:** when the VPN stays running with a default route and no sleep,
path failures (`healthy → suspect → failed`), freeze checks, and primary switches produce **zero**
recorder gaps — they appear in the timeline's switches, freeze checks, and per-path state
summaries.

### 5.1. Per-path state duration accounting

For each session, a path's initial state is taken from its first `path.snapshot` entry (or the
`from` state of its first `path.transition`, or `healthy` if listed in `session.up.paths`). State
durations are accumulated across `[first_seen, S.last_live_ts]` **excluding `sleep` intervals** so
host suspend time is not attributed to path health.

## 6. Storage budget (bytes/day)

Target: **≤ ~25 KB/day** compressed raw telemetry per user (for future upload; local ring cap is
`8 × 4 MiB = 32 MiB`).

Synthetic measurements (`client/telemetry.TestBytesPerDayMeasurement`, 60 s `path.snapshot`
cadence with realistic per-minute RTT jitter, 128-bit `session_id`, `entryN-reality` path IDs):

| Scenario | Raw JSONL / day | Gzip-compressed / day | Retention in 32 MiB ring |
|---|---:|---:|---:|
| Idle 6 h active (3 paths, 360 snapshots) | 140,473 B (137.2 KiB) | 3,458 B (3.4 KiB) | ~238 days |
| Idle 6 h active (6 paths, 360 snapshots) | 230,164 B (224.8 KiB) | 4,481 B (4.4 KiB) | ~145 days |
| Idle 24 h continuous (3 paths, 1,440 snapshots) | 561,037 B (547.9 KiB) | 12,236 B (11.9 KiB) | ~59 days |
| Idle 24 h continuous (6 paths, 1,440 snapshots) | 919,648 B (898.1 KiB) | 16,052 B (15.7 KiB) | ~36 days |
| Degrading 24 h (4 paths, 24 freeze/failover/recovery episodes = 216 extra events) | 741,697 B (724.3 KiB) | 18,591 B (18.2 KiB) | ~45 days |

Compressed daily volume stays well below the 25 KiB/day target across 3–6 paths even for 24 h
continuous sessions and heavy degradation (24 episodes/day); raw JSONL fits 36–238 days inside the
default 32 MiB local ring.
