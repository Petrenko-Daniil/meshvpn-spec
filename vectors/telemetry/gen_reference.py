#!/usr/bin/env python3
"""Reference generator for client flight-recorder telemetry vectors (spec/telemetry/README.md, v0-draft).

Writes (next to this script):
- *.jsonl              sample JSONL flight-recorder traces
- classification.json  test suite (spec/vectors format) with expected sessions,
                       gaps, switches, freeze checks, torn lines, drops and per-path summaries

Independent of the Go implementation (AGENTS.md section 4): Python standard library only.
Deterministic: fixed timestamps, fixed fake 128-bit session IDs, no randomness, no clock.

Usage: python3 -I gen_reference.py           # rewrite .jsonl files and classification.json
       python3 -I gen_reference.py --check   # exit 1 if any file differs
"""

from datetime import datetime, timezone
import json
import os
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
GEN = "spec/vectors/telemetry/gen_reference.py"
SPEC = "spec/telemetry/README.md"

SILENCE_THRESHOLD_MS = 150_000  # 2.5 * 60s snapshot interval

S1 = "10000000000000000000000000000001"
S2 = "10000000000000000000000000000002"


def parse_ts_ms(s):
    dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))


def fmt_ts_ms(ms):
    dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def rec(ts, seq, sid, pid, kind, **extra):
    obj = {
        "ts": ts,
        "seq": seq,
        "session_id": sid,
        "proc_id": pid,
        "kind": kind,
    }
    for k, v in extra.items():
        if v is not None:
            obj[k] = v
    return json.dumps(obj, separators=(",", ":"))


def subtract_intervals(start, end, exclusions):
    """Return total duration in [start, end] not covered by any [a, b] in exclusions."""
    if end <= start:
        return 0
    segs = [(start, end)]
    for a, b in exclusions:
        if b <= start or a >= end:
            continue
        nxt = []
        for s, e in segs:
            if b <= s or a >= e:
                nxt.append((s, e))
            else:
                if s < a:
                    nxt.append((s, a))
                if b < e:
                    nxt.append((b, e))
        segs = nxt
    return sum(e - s for s, e in segs)


def classify_jsonl(raw_text, at_str=None):
    """Independent reference classifier matching spec/telemetry/README.md §5."""
    events = []
    torn = 0
    for line in raw_text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            torn += 1
            continue
        if not isinstance(obj, dict) or "ts" not in obj or "session_id" not in obj or "kind" not in obj:
            torn += 1
            continue
        try:
            ts_ms = parse_ts_ms(obj["ts"])
        except (ValueError, TypeError):
            torn += 1
            continue
        obj["_ts_ms"] = ts_ms
        events.append(obj)

    # Group into sessions in order of first appearance.
    sessions = []
    by_sid = {}
    for ev in events:
        sid = ev["session_id"]
        sess = by_sid.get(sid)
        if sess is None:
            sess = {"id": sid, "events": []}
            by_sid[sid] = sess
            sessions.append(sess)
        sess["events"].append(ev)

    gaps = []
    switches = []
    freeze_checks = 0
    dropped = 0
    path_totals = {}  # path_id -> {state_ms: {...}, switches_to, switches_from}
    session_summaries = []

    def ensure_path(pid):
        if pid not in path_totals:
            path_totals[pid] = {
                "healthy_ms": 0,
                "suspect_ms": 0,
                "failed_ms": 0,
                "recovering_ms": 0,
                "switches_to": 0,
                "switches_from": 0,
            }
        return path_totals[pid]

    at_ms = parse_ts_ms(at_str) if at_str else None

    for idx, sess in enumerate(sessions):
        evs = sess["events"]
        sid = sess["id"]
        next_start = sessions[idx + 1]["events"][0]["_ts_ms"] if idx + 1 < len(sessions) else None

        start_ms = evs[0]["_ts_ms"]
        down_ev = None
        last_live_ms = start_ms
        for ev in evs:
            if ev["kind"] == "session.down":
                down_ev = ev
                if ev.get("reason") != "crash-recovered":
                    last_live_ms = ev["_ts_ms"]
            else:
                last_live_ms = ev["_ts_ms"]

        end_ms = down_ev["_ts_ms"] if (down_ev and down_ev.get("reason") != "crash-recovered") else last_live_ms

        in_sleep = False
        sleep_start = None
        in_offline = False
        offline_start = None
        sleep_intervals = []
        prev_live_ms = None

        # Per-session path state tracking
        p_state = {}   # path_id -> state
        p_since = {}   # path_id -> ts_ms

        def credit(pid, st, t0, t1):
            key = f"{st}_ms"
            p = ensure_path(pid)
            if key in p:
                p[key] += subtract_intervals(t0, t1, sleep_intervals)

        # First pass inside session: collect sleep intervals, offline gaps, silence gaps,
        # switches, freeze checks, drops.
        for ev in evs:
            kind = ev["kind"]
            ts = ev["_ts_ms"]
            is_crash_rec = (kind == "session.down" and ev.get("reason") == "crash-recovered")

            if prev_live_ms is not None and not is_crash_rec:
                if not in_sleep and not in_offline and kind != "host.resume" and (ts - prev_live_ms) > SILENCE_THRESHOLD_MS:
                    gaps.append({
                        "kind": "silence",
                        "start": fmt_ts_ms(prev_live_ms),
                        "end": fmt_ts_ms(ts),
                        "session_id": sid,
                    })

            if kind == "host.sleep":
                if not in_sleep:
                    in_sleep = True
                    sleep_start = ts
            elif kind == "host.resume":
                if in_sleep:
                    sleep_intervals.append((sleep_start, ts))
                    gaps.append({
                        "kind": "sleep",
                        "start": fmt_ts_ms(sleep_start),
                        "end": fmt_ts_ms(ts),
                        "session_id": sid,
                    })
                    in_sleep = False
                    sleep_start = None
            elif kind == "net.change":
                has_def = bool(ev.get("has_default_route", False))
                if not has_def and not in_offline:
                    in_offline = True
                    offline_start = ts
                elif has_def and in_offline:
                    gaps.append({
                        "kind": "offline",
                        "start": fmt_ts_ms(offline_start),
                        "end": fmt_ts_ms(ts),
                        "session_id": sid,
                    })
                    in_offline = False
                    offline_start = None
            elif kind == "path.switch":
                sw_to = ev.get("to") or ev.get("path_id", "")
                sw_from = ev.get("from", "")
                switches.append({
                    "ts": ev["ts"],
                    "key": ev.get("key", ""),
                    "from": sw_from,
                    "to": sw_to,
                    "reason": ev.get("reason", ""),
                })
                if sw_to:
                    ensure_path(sw_to)["switches_to"] += 1
                if sw_from:
                    ensure_path(sw_from)["switches_from"] += 1
            elif kind == "path.freeze_check":
                freeze_checks += 1
            elif kind == "recorder.dropped":
                dropped += int(ev.get("n", 0))

            if not is_crash_rec:
                prev_live_ms = ts

        # Close open offline interval at session end.
        if in_offline and offline_start is not None:
            gaps.append({
                "kind": "offline",
                "start": fmt_ts_ms(offline_start),
                "end": fmt_ts_ms(last_live_ms),
                "session_id": sid,
            })

        # Determine boundary end for unclosed sleep / inter-session / trailing gap.
        unclosed_sleep_handled = False
        if next_start is not None:
            if down_ev is not None:
                reason = down_ev.get("reason", "")
                if reason == "user":
                    gaps.append({"kind": "user_off", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(next_start), "session_id": sid})
                elif reason == "signal":
                    gaps.append({"kind": "signal", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(next_start), "session_id": sid})
                elif reason == "crash-recovered":
                    gaps.append({"kind": "crash", "start": fmt_ts_ms(last_live_ms), "end": fmt_ts_ms(next_start), "session_id": sid})
                else:
                    gaps.append({"kind": "crash", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(next_start), "session_id": sid})
            else:
                if in_sleep and sleep_start is not None:
                    sleep_intervals.append((sleep_start, next_start))
                    gaps.append({"kind": "sleep", "start": fmt_ts_ms(sleep_start), "end": fmt_ts_ms(next_start), "session_id": sid})
                    unclosed_sleep_handled = True
                else:
                    gaps.append({"kind": "crash", "start": fmt_ts_ms(last_live_ms), "end": fmt_ts_ms(next_start), "session_id": sid})
        elif at_ms is not None and at_ms > last_live_ms:
            if down_ev is not None:
                reason = down_ev.get("reason", "")
                if reason == "user":
                    gaps.append({"kind": "user_off", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(at_ms), "session_id": sid})
                elif reason == "signal":
                    gaps.append({"kind": "signal", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(at_ms), "session_id": sid})
                elif reason == "crash-recovered":
                    gaps.append({"kind": "crash", "start": fmt_ts_ms(last_live_ms), "end": fmt_ts_ms(at_ms), "session_id": sid})
                else:
                    gaps.append({"kind": "crash", "start": fmt_ts_ms(end_ms), "end": fmt_ts_ms(at_ms), "session_id": sid})
            else:
                if (at_ms - last_live_ms) > SILENCE_THRESHOLD_MS:
                    if in_sleep and sleep_start is not None:
                        sleep_intervals.append((sleep_start, at_ms))
                        gaps.append({"kind": "sleep", "start": fmt_ts_ms(sleep_start), "end": fmt_ts_ms(at_ms), "session_id": sid})
                        unclosed_sleep_handled = True
                    else:
                        gaps.append({"kind": "crash", "start": fmt_ts_ms(last_live_ms), "end": fmt_ts_ms(at_ms), "session_id": sid})

        if in_sleep and sleep_start is not None and not unclosed_sleep_handled:
            sleep_intervals.append((sleep_start, last_live_ms))
            gaps.append({"kind": "sleep", "start": fmt_ts_ms(sleep_start), "end": fmt_ts_ms(last_live_ms), "session_id": sid})

        # Second pass inside session: accumulate per-path state durations (excluding sleep_intervals).
        for ev in evs:
            kind = ev["kind"]
            ts = ev["_ts_ms"]
            if kind == "session.up":
                for pid in ev.get("paths") or []:
                    if pid not in p_state:
                        p_state[pid] = "healthy"
                        p_since[pid] = ts
                        ensure_path(pid)
            elif kind == "path.snapshot":
                for p in ev.get("paths") or []:
                    pid = p["id"]
                    st = p["state"]
                    if pid not in p_state:
                        p_state[pid] = st
                        p_since[pid] = ts
                        ensure_path(pid)
                    elif p_state[pid] != st:
                        credit(pid, p_state[pid], p_since[pid], ts)
                        p_state[pid] = st
                        p_since[pid] = ts
            elif kind == "path.transition":
                pid = ev.get("path_id", "")
                if not pid:
                    continue
                to_st = ev.get("to", "")
                from_st = ev.get("from", "")
                if pid not in p_state:
                    if from_st:
                        p_state[pid] = from_st
                        p_since[pid] = start_ms
                    else:
                        p_state[pid] = to_st
                        p_since[pid] = ts
                    ensure_path(pid)
                if to_st and p_state[pid] != to_st:
                    credit(pid, p_state[pid], p_since[pid], ts)
                    p_state[pid] = to_st
                    p_since[pid] = ts

        for pid, st in p_state.items():
            credit(pid, st, p_since[pid], last_live_ms)

        end_reason = "active"
        if down_ev is not None:
            end_reason = down_ev.get("reason", "unknown")
        elif next_start is not None or (at_ms is not None and (at_ms - last_live_ms) > SILENCE_THRESHOLD_MS):
            end_reason = "sleep" if in_sleep else "crash"

        session_summaries.append({
            "session_id": sid,
            "start": fmt_ts_ms(start_ms),
            "end": fmt_ts_ms(end_ms),
            "end_reason": end_reason,
            "events": len(evs),
        })

    gaps.sort(key=lambda g: (parse_ts_ms(g["start"]), parse_ts_ms(g["end"]), g["kind"]))

    return {
        "sessions": session_summaries,
        "gaps": gaps,
        "switches": switches,
        "freeze_checks": freeze_checks,
        "torn_lines": torn,
        "dropped": dropped,
        "paths": dict(sorted(path_totals.items())),
    }


def build_fixtures():
    """Return list of (case_name, comment, filename, at_str, lines)."""
    fixtures = []

    # 1. Crash / SIGKILL (no session.down before next session.up)
    fixtures.append((
        "crash_kill",
        "Session 1 stops abruptly without session.down; session 2 starts 4m later -> crash gap.",
        "crash_kill.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 1001, "session.up", v=1, mode="tun", paths=["p1", "p2"]),
            rec("2026-12-15T10:00:00.000Z", 2, S1, 1001, "net.change", iface="wlan0", has_default_route=True),
            rec("2026-12-15T10:01:00.000Z", 3, S1, 1001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 42, "cost_ms": 42, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 68, "cost_ms": 68, "verified": True},
            ]),
            rec("2026-12-15T10:05:00.000Z", 1, S2, 1042, "session.up", v=1, mode="tun", paths=["p1", "p2"]),
            rec("2026-12-15T10:06:00.000Z", 2, S2, 1042, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 44, "cost_ms": 44, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 70, "cost_ms": 70, "verified": True},
            ]),
            rec("2026-12-15T10:07:00.000Z", 3, S2, 1042, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 2. Crash recovered marker written by next startup
    fixtures.append((
        "crash_recovered",
        "Restart annotates unclosed prior session with session.down reason=crash-recovered -> crash gap from last live event.",
        "crash_recovered.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 1001, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 1001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 40, "cost_ms": 40, "verified": True},
            ]),
            rec("2026-12-15T10:05:00.000Z", 3, S1, 1042, "session.down", reason="crash-recovered"),
            rec("2026-12-15T10:05:00.000Z", 1, S2, 1042, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:06:00.000Z", 2, S2, 1042, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 3. User turned VPN off (`meshvpn down` -> reason=user)
    fixtures.append((
        "user_off",
        "Session 1 ends with session.down reason=user -> user_off gap until session 2.",
        "user_off.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 2001, "session.up", v=1, mode="tun", paths=["p1", "p2"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 2001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 38, "cost_ms": 38, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 62, "cost_ms": 62, "verified": True},
            ]),
            rec("2026-12-15T10:02:00.000Z", 3, S1, 2010, "session.down", reason="user"),
            rec("2026-12-15T10:30:00.000Z", 1, S2, 2050, "session.up", v=1, mode="tun", paths=["p1", "p2"]),
            rec("2026-12-15T10:31:00.000Z", 2, S2, 2050, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 40, "cost_ms": 40, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 64, "cost_ms": 64, "verified": True},
            ]),
            rec("2026-12-15T10:32:00.000Z", 3, S2, 2050, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 3b. Clean signal stop (`SIGTERM` -> reason=signal)
    fixtures.append((
        "signal_stop",
        "Session 1 ends with session.down reason=signal -> signal gap until session 2.",
        "signal_stop.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 2101, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 2101, "session.down", reason="signal", detail="SIGTERM"),
            rec("2026-12-15T10:11:00.000Z", 1, S2, 2102, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:12:00.000Z", 2, S2, 2102, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 4. Laptop sleep and resume
    fixtures.append((
        "sleep_resume",
        "Host sleeps 30m within one session -> sleep gap, no false silence gap, sleep excluded from path state time.",
        "sleep_resume.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 3001, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 3001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 45, "cost_ms": 45, "verified": True},
            ]),
            rec("2026-12-15T10:01:30.000Z", 3, S1, 3001, "host.sleep", gap_ms=1800000),
            rec("2026-12-15T10:31:30.000Z", 4, S1, 3001, "host.resume", slept_ms=1800000, mono_ms=150),
            rec("2026-12-15T10:32:00.000Z", 5, S1, 3001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 48, "cost_ms": 48, "verified": True},
            ]),
            rec("2026-12-15T10:33:00.000Z", 6, S1, 3001, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 5. Network lost (no default route) -> offline gap
    fixtures.append((
        "offline_net",
        "Default route disappears for 4m then returns on eth0 -> offline gap, no false silence gap.",
        "offline_net.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 4001, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:00:00.000Z", 2, S1, 4001, "net.change", iface="wlan0", has_default_route=True),
            rec("2026-12-15T10:01:00.000Z", 3, S1, 4001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 42, "cost_ms": 42, "verified": True},
            ]),
            rec("2026-12-15T10:02:00.000Z", 4, S1, 4001, "net.change", has_default_route=False),
            rec("2026-12-15T10:06:00.000Z", 5, S1, 4001, "net.change", iface="eth0", has_default_route=True),
            rec("2026-12-15T10:07:00.000Z", 6, S1, 4001, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 6. Channel degradation (no gap! freeze check + transitions + switch + unknown kind + dropped)
    fixtures.append((
        "degrading_channel",
        "Channel freezes on p1 while host stays awake and online -> 0 gaps, freeze check, switch p1->p2, unknown kind accepted.",
        "degrading_channel.jsonl",
        None,
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 5001, "session.up", v=1, mode="tun", paths=["p1", "p2"]),
            rec("2026-12-15T10:00:00.000Z", 2, S1, 5001, "net.change", iface="wlan0", has_default_route=True),
            rec("2026-12-15T10:00:00.000Z", 3, S1, 5001, "path.switch", path_id="p1", key="tcp", to="p1", reason="primary"),
            rec("2026-12-15T10:01:00.000Z", 4, S1, 5001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 42, "cost_ms": 42, "conns": 3, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 65, "cost_ms": 65, "verified": True},
            ]),
            rec("2026-12-15T10:01:30.000Z", 5, S1, 5001, "path.freeze_check", path_id="p1", reason="rx-gap", detail="confirm deep probe started", num={"gap_ms": 3200}),
            rec("2026-12-15T10:01:31.000Z", 6, S1, 5001, "path.probe", path_id="p1", phase="requested", reason="rx-gap", detail="deep"),
            rec("2026-12-15T10:01:33.000Z", 7, S1, 5001, "path.probe", path_id="p1", phase="result", reason="probe-failed", detail="timeout", num={"rtt_ms": 2000}),
            rec("2026-12-15T10:01:33.000Z", 8, S1, 5001, "path.transition", path_id="p1", from_="healthy", to="suspect", reason="stall", detail="deep probe failed"),
            rec("2026-12-15T10:01:35.000Z", 9, S1, 5001, "path.transition", path_id="p1", from_="suspect", to="failed", reason="stall", detail="freeze confirmed"),
            rec("2026-12-15T10:01:35.000Z", 10, S1, 5001, "path.switch", path_id="p2", key="tcp", from_="p1", to="p2", reason="stall"),
            rec("2026-12-15T10:01:36.000Z", 11, S1, 5001, "path.future_kind", path_id="p2", detail="forward-compat event from a newer client", num={"score_ms": 12.5}),
            rec("2026-12-15T10:01:37.000Z", 12, S1, 5001, "recorder.dropped", n=3, source="kernel_trace"),
            rec("2026-12-15T10:02:00.000Z", 13, S1, 5001, "path.snapshot", paths=[
                {"id": "p1", "state": "failed", "flaps": 1, "verified": True},
                {"id": "p2", "state": "healthy", "rtt_ms": 66, "cost_ms": 66, "conns": 4, "verified": True},
            ]),
            rec("2026-12-15T10:03:00.000Z", 14, S1, 5001, "session.down", reason="signal", detail="SIGTERM"),
        ],
    ))

    # 7. Torn last line + trailing crash evaluated at `at`
    fixtures.append((
        "torn_line_crash",
        "Truncated final JSON line is skipped (torn_lines=1) and unclosed session older than 150s classifies as trailing crash.",
        "torn_line_crash.jsonl",
        "2026-12-15T10:10:00.000Z",
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 6001, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 6001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 41, "cost_ms": 41, "verified": True},
            ]),
            '{"ts":"2026-12-15T10:02:00.000Z","seq":3,"session_id":"10000000000000',
        ],
    ))

    # 8. Active session at tail (no session.down, last event 30s ago -> 0 gaps)
    fixtures.append((
        "active_session",
        "Unclosed session whose last event is 30s before `at` (<= 150s silence threshold) is active, not a crash.",
        "active_session.jsonl",
        "2026-12-15T10:01:30.000Z",
        [
            rec("2026-12-15T10:00:00.000Z", 1, S1, 7001, "session.up", v=1, mode="tun", paths=["p1"]),
            rec("2026-12-15T10:01:00.000Z", 2, S1, 7001, "path.snapshot", paths=[
                {"id": "p1", "state": "healthy", "rtt_ms": 39, "cost_ms": 39, "verified": True},
            ]),
        ],
    ))

    # Fix `from_` keyword workaround in generated lines (`"from_"` -> `"from"`).
    fixed = []
    for name, comment, fname, at_str, lines in fixtures:
        clean_lines = [ln.replace('"from_":', '"from":') for ln in lines]
        fixed.append((name, comment, fname, at_str, clean_lines))
    return fixed


def build_edge_fixtures():
    """Additive negative and edge classification fixtures (spec/telemetry/README.md §2, §5)."""
    fixtures = [
        (
            "silence_gap",
            "Gap > 150s inside an awake online session emits a silence gap.",
            "edge_silence_gap.jsonl",
            None,
            [
                rec("2026-12-15T11:00:00.000Z", 1, S1, 8001, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:00:00.000Z", 2, S1, 8001, "net.change", iface="eth0", has_default_route=True),
                rec("2026-12-15T11:03:00.000Z", 3, S1, 8001, "path.snapshot", paths=[
                    {"id": "p1", "state": "healthy", "rtt_ms": 40, "cost_ms": 40, "verified": True},
                ]),
                rec("2026-12-15T11:04:00.000Z", 4, S1, 8001, "session.down", reason="signal", detail="SIGTERM"),
            ],
        ),
        (
            "unclosed_sleep_inter_session",
            "Session ends without session.down or host.resume before next session -> sleep gap, not crash.",
            "edge_unclosed_sleep_inter.jsonl",
            None,
            [
                rec("2026-12-15T11:00:00.000Z", 1, S1, 8002, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:01:00.000Z", 2, S1, 8002, "host.sleep", gap_ms=600000),
                rec("2026-12-15T11:11:00.000Z", 1, S2, 8003, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:12:00.000Z", 2, S2, 8003, "session.down", reason="signal", detail="SIGTERM"),
            ],
        ),
        (
            "unclosed_sleep_trailing",
            "Trailing unclosed session in host.sleep older than 150s classifies as sleep, not crash.",
            "edge_unclosed_sleep_trailing.jsonl",
            "2026-12-15T11:10:00.000Z",
            [
                rec("2026-12-15T11:00:00.000Z", 1, S1, 8004, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:01:00.000Z", 2, S1, 8004, "host.sleep", gap_ms=540000),
            ],
        ),
        (
            "unclosed_offline",
            "Offline state without recovery closes at S.last_live_ts and suppresses silence gap.",
            "edge_unclosed_offline.jsonl",
            None,
            [
                rec("2026-12-15T11:00:00.000Z", 1, S1, 8005, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:00:00.000Z", 2, S1, 8005, "net.change", has_default_route=False),
                rec("2026-12-15T11:05:00.000Z", 3, S1, 8005, "session.down", reason="user"),
            ],
        ),
        (
            "malformed_envelope_torn",
            "Non-object JSON, missing envelope fields (ts, session_id, kind), and bad timestamps count as torn_lines.",
            "edge_malformed_envelope.jsonl",
            None,
            [
                "[1,2,3]",
                '{"seq":1,"session_id":"' + S1 + '","kind":"session.up"}',
                '{"ts":"2026-12-15T11:00:00.000Z","seq":1,"kind":"session.up"}',
                '{"ts":"2026-12-15T11:00:00.000Z","seq":1,"session_id":"' + S1 + '"}',
                '{"ts":"2026-12-15T11:00:00Z","seq":1,"session_id":"' + S1 + '","kind":"session.up"}',
                rec("2026-12-15T11:00:00.000Z", 1, S1, 8006, "session.up", v=1, mode="tun", paths=["p1"]),
                rec("2026-12-15T11:01:00.000Z", 2, S1, 8006, "session.down", reason="signal", detail="SIGTERM"),
            ],
        ),
    ]
    return fixtures


def generate():
    files = {}
    cases = []
    for name, comment, fname, at_str, lines in build_fixtures():
        # Preserve intentional no-trailing-newline only on torn_line_crash? Keep LF on normal files,
        # torn line has no trailing newline to mimic partial write before SIGKILL.
        if name == "torn_line_crash":
            content = "\n".join(lines)
        else:
            content = "\n".join(lines) + "\n"
        files[fname] = content

        inp = {"file": fname}
        if at_str is not None:
            inp["at"] = at_str
        cases.append({
            "name": name,
            "comment": comment,
            "input": inp,
            "expect": classify_jsonl(content, at_str),
        })

    suite = {
        "suite": "telemetry/classification",
        "version": 1,
        "spec": SPEC,
        "generator": GEN,
        "description": "Gap classification, torn-line recovery, unknown-kind tolerance and per-path state summaries for local JSONL flight-recorder traces.",
        "cases": cases,
    }
    files["classification.json"] = json.dumps(suite, indent=2) + "\n"

    edge_cases = []
    for name, comment, fname, at_str, lines in build_edge_fixtures():
        content = "\n".join(lines) + "\n"
        files[fname] = content
        inp = {"file": fname}
        if at_str is not None:
            inp["at"] = at_str
        edge_cases.append({
            "name": name,
            "comment": comment,
            "input": inp,
            "expect": classify_jsonl(content, at_str),
        })
    edge_suite = {
        "suite": "telemetry/classification_edges",
        "version": 1,
        "spec": SPEC,
        "generator": GEN,
        "description": "Additive negative and edge-case gap classification and torn-envelope recovery vectors (spec/telemetry/README.md §2, §5).",
        "cases": edge_cases,
    }
    files["classification_edges.json"] = json.dumps(edge_suite, indent=2) + "\n"
    return files


def main():
    check = "--check" in sys.argv[1:]
    files = generate()
    failed = False
    for name, want in sorted(files.items()):
        path = os.path.join(OUT, name)
        if check:
            if not os.path.exists(path):
                print(f"missing {path}", file=sys.stderr)
                failed = True
                continue
            with open(path, "r", encoding="utf-8") as f:
                got = f.read()
            if got != want:
                print(f"stale {path}", file=sys.stderr)
                failed = True
        else:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(want)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
