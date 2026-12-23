#!/usr/bin/env python3
"""Concurrency proof for bugcheck_state.py: real processes, counted outcomes.

WHY processes, not threads: parallel agents are processes with separate
connections, and threads sharing one interpreter would prove the GIL, not
SQLite. WHY four phases: each kills a different excuse.

A. claim_next throughput/queueing -- N workers x M transactions against
   exactly N*M bugs. Every transaction must win a distinct bug.
B. same-id race -- every worker attempts every bug in the SAME order (the
   worst hot-row case, on purpose). Exactly one winner per bug.
C. lost writes -- meter increments (read-modify-write under the write lock)
   and version-checked updates of ONE shared bug with retry-on-Conflict.
   Totals must be exact to the unit, or writes were lost.
D. crash -- a worker killed with an uncommitted transaction open; the
   database must recover, keep the committed row, and drop the uncommitted.

Defaults are Antigravity's bar (16 x 1000). Smaller runs are for smoke
checks and must never be quoted as the bar; the evidence JSON records the
parameters actually used, the platform, and synchronous=FULL, because a
number without its conditions is marketing.

Run: python3 state_stress.py [--workers 16] [--txns 1000] [--out EVIDENCE.json]
"""
import argparse, json, multiprocessing, os, platform, random, sqlite3, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bugcheck_state as st


def _bug(i):
    # WHY core-shaped, not {"x": 1}: payload size is part of transaction cost,
    # and a stress test on empty rows would flatter the numbers. One-file
    # snapshot is still small for a real repo; the evidence says so.
    return {"rule": "mutable-default", "path": f"mod{i % 50}.py", "line": i,
            "status": "OPEN", "attempts": 0, "assigned": False,
            "snapshot": {f"mod{i % 50}.py": "h" * 64, "tests.py": "t" * 64},
            "snapshot_truncated": False, "binary_snapshot": {},
            "protected": ["tests.py"], "manifest": "m" * 64, "baseline": None,
            "binary_caps": {}, "excluded_files": [], "exceptions": [],
            "test": None, "proof": None, "history": [], "spend_bytes": 0}


def _retry(fn, counter):
    # WHY hosts retry StateBusy, and why it is counted: measured 2026-12-20,
    # a writer looping back-to-back transactions on slow-fsync btrfs starved
    # 15 of 16 waiters past the 30 s busy_timeout -- SQLite's busy handler
    # is not fair, and the holder re-acquires before sleepers wake. Real
    # agents write minutes apart, but "busy is a named, retryable outcome"
    # has to be the contract, not a hope. Jitter desynchronizes the retries.
    while True:
        try:
            return fn()
        except st.StateBusy:
            counter[0] += 1
            time.sleep(random.uniform(0.01, 0.25))


def _phase_a(path, owner, txns, barrier, queue):
    """Phase A worker: claim throughput. WHY: see the module docstring --
    every transaction must win a DISTINCT bug, or claims double-book."""
    s = st.StateStore(path)  # WHY own connection: see module docstring
    barrier.wait()
    t0 = time.perf_counter()
    got, busy = [], [0]
    for _ in range(txns):
        c = _retry(lambda: s.claim_next(owner, worktree=f"wt-{owner}"), busy)
        got.append(c["id"] if c else None)
    queue.put({"owner": owner, "ids": got, "busy_retries": busy[0],
               "seconds": time.perf_counter() - t0})
    s.close()


def _phase_b(path, owner, ids, barrier, queue):
    """Phase B worker: the same-id race. WHY: every worker attempts every
    bug in the same order -- the worst hot-row case -- and exactly one
    winner per bug is the only acceptable outcome."""
    s = st.StateStore(path)
    barrier.wait()
    busy = [0]
    won = [i for i in ids if _retry(lambda i=i: s.claim_bug(i, owner), busy)]
    queue.put({"owner": owner, "ids": won, "busy_retries": busy[0]})
    s.close()


def _phase_c(path, owner, bug_id, meter_txns, cas_wins, barrier, queue):
    """Phase C worker: lost-write check. WHY: meter increments and
    version-checked updates on ONE shared bug must total exactly, or
    writes were lost under contention and the counts are fiction."""
    s = st.StateStore(path)
    barrier.wait()
    busy = [0]
    for _ in range(meter_txns):
        _retry(lambda: s.increment_meters(meter_a=1, meter_b=3), busy)
    wins = conflicts = 0
    while wins < cas_wins:
        e = s.get_bug(bug_id)
        try:
            _retry(lambda: s.update_bug(
                bug_id, dict(e["bug"], attempts=e["bug"]["attempts"] + 1),
                e["version"]), busy)
            wins += 1
        except st.Conflict:
            # WHY counted, not hidden: conflicts are the cost of optimistic
            # writes on a hot row, and the report must show the retry bill.
            conflicts += 1
    queue.put({"owner": owner, "cas_wins": wins, "cas_conflicts": conflicts,
               "busy_retries": busy[0]})
    s.close()


def _phase_d_child(path):
    """Phase D victim: commit one bug, open a second transaction, die.

    WHY killed mid-transaction: recovery is only proven if the
    committed row survives and the uncommitted one vanishes -- a clean
    shutdown would prove neither.
    """
    s = st.StateStore(path)
    s.file_bug(_bug(1))                       # committed: must survive
    s._db.execute("BEGIN IMMEDIATE")
    s._db.execute("INSERT INTO bugs (id, status, payload_json, version) "
                  "VALUES ('9999-0001', 'OPEN', '{}', 1)")
    os._exit(3)  # WHY _exit: no cleanup, no commit -- a killed agent, honestly


def _run(ctx, target, argsets):
    """Spawn one phase's workers behind a common barrier.

    WHY the barrier: workers must start together, or the race phases
    measure staggered starts instead of contention.
    """
    barrier, queue = ctx.Barrier(len(argsets)), ctx.Queue()
    procs = [ctx.Process(target=target, args=(*a, barrier, queue)) for a in argsets]
    t0 = time.perf_counter()
    [p.start() for p in procs]
    out = []
    while len(out) < len(procs):
        # WHY poll liveness: the first btrfs run lost workers to StateBusy
        # and then waited the full 900 s queue timeout for corpses.
        try:
            out.append(queue.get(timeout=5))
        except Exception:
            dead = [p.exitcode for p in procs if p.exitcode not in (None, 0)]
            if dead:
                [p.terminate() for p in procs if p.is_alive()]
                raise RuntimeError(f"worker exit codes {dead}; stress result is void")
            if time.perf_counter() - t0 > 3600:
                raise RuntimeError("stress phase exceeded one hour")
    [p.join(60) for p in procs]
    bad = [p.exitcode for p in procs if p.exitcode != 0]
    if bad:
        raise RuntimeError(f"worker exit codes {bad}; stress result is void")
    return out, time.perf_counter() - t0


def main():
    """CLI entry. WHY the parameters ride into the evidence JSON: a
    stress number without its worker/txn counts is marketing (see the
    module docstring), so the run records what it actually did."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--txns", type=int, default=1000, help="phase A txns per worker")
    ap.add_argument("--race-bugs", type=int, default=500)
    ap.add_argument("--meter-txns", type=int, default=250)
    ap.add_argument("--cas-wins", type=int, default=50)
    ap.add_argument("--out", default=None)
    # WHY workdir is a parameter and recorded: /tmp is tmpfs on many Linux
    # boxes, where synchronous=FULL fsyncs are nearly free and every timing
    # flatters. Quote numbers only from the filesystem state will live on.
    ap.add_argument("--workdir", default=None,
                    help="directory for the scratch databases (default: system temp)")
    a = ap.parse_args()
    # WHY default context: fork on Linux, spawn on Windows -- the same script
    # is the Windows proof (0720's successor), so it must not assume fork.
    ctx = multiprocessing.get_context()
    ev = {"platform": platform.platform(), "python": sys.version.split()[0],
          "sqlite": sqlite3.sqlite_version, "workers": a.workers,
          "phase_a_txns_per_worker": a.txns, "synchronous": "FULL",
          "journal_mode": "WAL", "payload_note": "core-shaped, 2-file snapshot "
          "(small for a real repo; transaction cost grows with payload)"}
    ev["workdir"] = a.workdir or tempfile.gettempdir()
    with tempfile.TemporaryDirectory(dir=a.workdir) as tmp:
        # --- A: claim_next, exactly workers*txns bugs
        path = str(Path(tmp) / "a.db")
        s = st.StateStore(path)
        total = a.workers * a.txns
        for i in range(0, total, 2000):  # batched filing, as a scan would
            s.file_bugs([_bug(j) for j in range(i, min(i + 2000, total))])
        s.close()
        out, secs = _run(ctx, _phase_a,
                         [(path, f"w{n}", a.txns) for n in range(a.workers)])
        ids = [i for o in out for i in o["ids"]]
        s = st.StateStore(path)
        claimed = s._db.execute("SELECT COUNT(*) FROM bugs WHERE claim_owner "
                                "IS NOT NULL").fetchone()[0]
        events = s._db.execute("SELECT COUNT(*) FROM events WHERE kind='claimed'"
                               ).fetchone()[0]
        s.close()
        ev["A_claim_next"] = {
            "bugs": total, "transactions": total, "claimed": claimed,
            "unique_claims": len(set(ids)), "none_returned": ids.count(None),
            "double_claims": len(ids) - len(set(ids)), "claim_events": events,
            "per_worker": sorted(len(o["ids"]) for o in out),
            "busy_retries": sum(o["busy_retries"] for o in out),
            "seconds": round(secs, 3), "txns_per_second": round(total / secs, 1)}
        # --- B: same-id race, same order for everyone
        path = str(Path(tmp) / "b.db")
        s = st.StateStore(path)
        race_ids = s.file_bugs([_bug(i) for i in range(a.race_bugs)])
        s.close()
        out, secs = _run(ctx, _phase_b,
                         [(path, f"w{n}", race_ids) for n in range(a.workers)])
        won = [i for o in out for i in o["ids"]]
        ev["B_same_id_race"] = {
            "bugs": a.race_bugs, "attempts": a.workers * a.race_bugs,
            "winners": len(won), "unique_winners": len(set(won)),
            "double_claims": len(won) - len(set(won)),
            "losses_returning_none": a.workers * a.race_bugs - len(won),
            "busy_retries": sum(o["busy_retries"] for o in out),
            "seconds": round(secs, 3)}
        # --- C: lost writes
        path = str(Path(tmp) / "c.db")
        s = st.StateStore(path)
        bug_id = s.file_bug(_bug(1))
        s.close()
        meter_txns, cas_wins = a.meter_txns, a.cas_wins
        out, secs = _run(ctx, _phase_c,
                         [(path, f"w{n}", bug_id, meter_txns, cas_wins)
                          for n in range(a.workers)])
        s = st.StateStore(path)
        meta, e = s.store_meta(), s.get_bug(bug_id)
        s.close()
        ev["C_lost_writes"] = {
            "meter_transactions": a.workers * meter_txns,
            "meter_a_expected": a.workers * meter_txns, "meter_a": meta["meter_a"],
            "meter_b_expected": a.workers * meter_txns * 3, "meter_b": meta["meter_b"],
            "cas_successes_expected": a.workers * cas_wins,
            "shared_bug_attempts": e["bug"]["attempts"],
            "shared_bug_version": e["version"],
            "cas_conflicts_retried": sum(o["cas_conflicts"] for o in out),
            "busy_retries": sum(o["busy_retries"] for o in out),
            "seconds": round(secs, 3)}
        # --- D: crash mid-transaction
        path = str(Path(tmp) / "d.db")
        p = ctx.Process(target=_phase_d_child, args=(path,))
        p.start(); p.join(60)
        s = st.StateStore(path)
        rows = [r[0] for r in s._db.execute("SELECT id FROM bugs ORDER BY id")]
        s.increment_meters(meter_b=1)  # usable after recovery, not just readable
        s.close()
        ev["D_crash"] = {"child_exit": p.exitcode, "rows_after_recovery": rows,
                         "committed_kept": rows == ["0001-0001"],
                         "uncommitted_dropped": "9999-0001" not in rows,
                         "writable_after": True}
    ev["pass"] = (
        ev["A_claim_next"]["double_claims"] == 0
        and ev["A_claim_next"]["claimed"] == ev["A_claim_next"]["bugs"]
        and ev["A_claim_next"]["none_returned"] == 0
        and ev["B_same_id_race"]["double_claims"] == 0
        and ev["B_same_id_race"]["winners"] == a.race_bugs
        and ev["C_lost_writes"]["meter_a"] == ev["C_lost_writes"]["meter_a_expected"]
        and ev["C_lost_writes"]["meter_b"] == ev["C_lost_writes"]["meter_b_expected"]
        and ev["C_lost_writes"]["shared_bug_attempts"]
            == ev["C_lost_writes"]["cas_successes_expected"]
        and ev["D_crash"]["committed_kept"] and ev["D_crash"]["uncommitted_dropped"])
    print(json.dumps(ev, indent=1, sort_keys=True))
    if a.out:
        Path(a.out).write_text(json.dumps(ev, indent=1, sort_keys=True) + "\n",
                               encoding="utf-8")
    return 0 if ev["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
