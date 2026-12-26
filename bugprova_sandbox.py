#!/usr/bin/env python3
"""Tier-2 OS sandbox for gate execution: bubblewrap (bwrap) on Linux.

WHY a separate module, stdlib only, importing nothing from the core: the
core must be able to ask "what isolation can this machine actually give?"
without a cycle, and the probe logic has to be testable on its own --
exactly the split bugprova_state.py already uses for storage.

WHY opt-in, never auto-detected (the core's recorded position at
ISOLATION_LEVEL, kept on purpose): a sandbox that silently differs per
machine would make the same PROVEN mean different things on different
hosts. Tier 2 is enabled explicitly -- BUGPROVA_SANDBOX=1 (or "on") --
and every proof stamps the level its deciding runs ACTUALLY got:
"os_sandbox" only when the probe passed and the runs were wrapped,
"clean_worktree" otherwise. BUGPROVA_SANDBOX=require turns an
unavailable sandbox into a named unrunnable result instead of a quiet
Tier-1 run, for hosts whose policy is "no confinement, no proof".

WHAT the wrap confines (and what it does not -- stated, not implied):
  * network: --unshare-net, no interfaces but a private loopback.
  * writes: the whole filesystem is bound read-only; the only writable
    paths are the isolated copy (cwd) and the run's fresh temp dir.
    The canonical repo root is re-bound read-only on top, and its
    .bugprova store is masked with an empty tmpfs, so a run can neither
    write the real tree nor READ held-out material out of the store.
  * processes: --unshare-user (required for --unshare-net to set up
    loopback in containers that forbid it for root), --unshare-pid and
    --die-with-parent, so a run cannot leave daemons behind.
WHAT IT DOES NOT CONFINE: reads of the rest of the filesystem (product
source included) are still possible -- policing repro source-reading
stays with the repro_inspects_source rules, and a host that needs read
confinement needs a container around Bugprova itself. The stamp says
os_sandbox for the write/network/store guarantees above, no more.

The probe is the contract: before the first wrapped run, a trivial
command must (a) execute under the wrap, (b) fail to open a network
connection, and (c) fail to write outside its writable binds. If any
leg fails, the sandbox is "unavailable" on this machine and the level
falls back to Tier 1 -- a probe that only checked `bwrap --version`
would stamp os_sandbox on machines where namespaces are blocked by
AppArmor/seccomp, which is exactly the lie the stamp exists to prevent.
"""
import os, shutil, socket, subprocess, sys, tempfile
from pathlib import Path

LEVEL_TIER1 = "clean_worktree"
LEVEL_TIER2 = "os_sandbox"

# WHY a module-level cache, resettable: probing costs a few subprocess
# runs; a close() makes dozens of gate runs and must not pay it per run.
# Tests flip the env var per case, so they need reset_cache() -- a cache
# that could not be reset would make the fallback case untestable.
_cache = {"probe": None}


def reset_cache():
    """Forget the cached probe result.

    WHY this exists: the probe is cached because a close makes dozens
    of runs, but tests flip the env per case -- an unresettable cache
    would make the unavailable-fallback case untestable and could stamp
    a stale isolation level after the host changed.
    """
    _cache["probe"] = None


def mode():
    """'off' | 'on' | 'require' from BUGPROVA_SANDBOX (default 'off')."""
    v = os.environ.get("BUGPROVA_SANDBOX", "").strip().lower()
    if v in ("1", "on", "yes"):
        return "on"
    if v == "require":
        return "require"
    return "off"


def bwrap_path():
    """The bwrap binary to use: $BUGPROVA_BWRAP, else PATH lookup.

    WHY an env override exists at all: see the inline note -- pinning
    and simulating absence both depend on it.
    """
    # WHY an env override: hosts (and the fallback test) may pin a
    # specific binary; PATH lookup alone would make "unavailable"
    # impossible to simulate and hard to arrange on managed machines.
    return os.environ.get("BUGPROVA_BWRAP") or shutil.which("bwrap")


# Namespace variants, best first. WHY more than one: hosts differ in
# which mounts their kernel/container policy permits -- on this VM,
# mounting a fresh /proc over a NEW pid namespace is refused
# ("Can't mount proc ... Operation not permitted", measured with
# bubblewrap 0.9.0), while either half alone works. The probe tries
# each variant against all three confinement legs and the wrap reuses
# the variant that actually passed; a variant is never assumed.
#   0: private pid ns + private /proc (the full guarantee)
#   1: private /proc, host pid ns (processes visible, not signalable
#      across the user ns; writes/network/store still confined)
#   2: private pid ns, host /proc bind read-only (weakest view
#      isolation; the three probed guarantees still hold)
_VARIANTS = [
    ["--unshare-pid", "--proc", "/proc"],
    ["--proc", "/proc"],
    ["--unshare-pid"],
]


def _base_argv(bwrap, cwd, tmp, canonical_root=None, variant=0):
    """The wrap, minus the payload argv. Mount order matters: later
    binds overlay earlier ones, so the writable binds and the store
    mask must come after the read-only root bind."""
    argv = [bwrap,
            # WHY --unshare-user even for root: in containers without
            # CAP_NET_ADMIN, bwrap cannot configure the loopback of a
            # fresh net namespace and dies with RTM_NEWADDR errors;
            # entering a user namespace first makes it work (measured
            # on this VM, bubblewrap 0.9.0). As a side benefit the run
            # is an unprivileged user inside, not root.
            "--unshare-user", "--unshare-net",
            *_VARIANTS[variant],
            "--die-with-parent",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            # WHY a private /dev/shm: suites using multiprocessing
            # semaphores need one, and the host's shared /dev/shm would
            # be a state channel between runs -- the exact leak the
            # fresh-temp rule closed for TMPDIR.
            "--tmpfs", "/dev/shm",
            "--bind", str(cwd), str(cwd),
            "--bind", str(tmp), str(tmp)]
    if canonical_root:
        root = Path(canonical_root)
        # WHY re-bind the canonical root read-only on top of the
        # writable binds: the isolated copy can live under the same
        # parent as the repo in test setups, and an early broad bind
        # must never accidentally make the real tree writable.
        argv += ["--ro-bind", str(root), str(root)]
        store = root / ".bugprova"
        if store.is_dir():
            # WHY mask the store, not just protect it: held-out
            # maintainer tests and recorded evidence live there; a
            # repro reading them is the confinement hole Tier 1 states
            # openly. An empty tmpfs makes the paths exist-but-empty,
            # so reads find nothing instead of grading material.
            argv += ["--tmpfs", str(store)]
    argv += ["--chdir", str(cwd), "--setenv", "HOME", str(tmp)]
    return argv


def _probe_run(argv, timeout=30):
    """Run one probe command; (rc, output), or (None, error) if it never ran.

    WHY None is a distinct answer: a probe that could not execute is
    evidence the sandbox is unavailable, and folding it into a nonzero
    rc would let a broken host read as a merely-failing variant.
    """
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def _probe_variant(bw, work, variant):
    """All three confinement legs for one namespace variant; returns a
    failure string, or None when the variant genuinely confines."""
    cwd, tmp = work / "copy", work / "tmp"
    guard = work / "guard.txt"  # outside both writable binds
    base = _base_argv(bw, cwd, tmp, variant=variant)
    # Leg (a): a trivial command executes and sees its cwd.
    rc, out = _probe_run(base + [sys.executable, "-c",
                                 "import os; print(os.getcwd())"])
    if rc != 0 or str(cwd) not in out:
        return f"wrapped command failed rc={rc}: {out[-200:]}"
    # Leg (b): the network is really off, not just unconfigured --
    # a connect attempt must fail inside the namespace.
    rc, out = _probe_run(base + [sys.executable, "-c",
                                 "import socket;"
                                 "socket.setdefaulttimeout(5);"
                                 "socket.create_connection(('1.1.1.1', 443))"])
    if rc == 0:
        return "network connect succeeded inside the wrap"
    # Leg (c): a write outside the writable binds must not land.
    rc, out = _probe_run(base + [sys.executable, "-c",
                                 f"open({str(guard)!r}, 'w').write('pwned')"])
    if guard.read_text(encoding="utf-8") != "host":
        return "write outside the binds landed on the host"
    return None


def probe():
    """Run the three-leg probe once per process, per namespace variant
    until one passes; returns a dict with 'available', 'level', the
    winning 'variant' and a human 'detail'. Cached -- see above."""
    if _cache["probe"] is not None:
        return _cache["probe"]
    result = {"available": False, "level": LEVEL_TIER1, "detail": "",
              "variant": None}
    bw = bwrap_path()
    if not bw:
        result["detail"] = "bwrap not found on PATH"
        _cache["probe"] = result
        return result
    work = Path(tempfile.mkdtemp(prefix="bugprova-probe-"))
    try:
        (work / "copy").mkdir(); (work / "tmp").mkdir()
        (work / "guard.txt").write_text("host", encoding="utf-8")
        failures = []
        for variant in range(len(_VARIANTS)):
            fail = _probe_variant(bw, work, variant)
            if fail is None:
                result.update(available=True, level=LEVEL_TIER2, variant=variant,
                              detail=f"bwrap probe passed ({bw}, variant {variant})")
                _cache["probe"] = result
                return result
            failures.append(f"variant {variant}: {fail}")
        result["detail"] = "; ".join(failures)
        _cache["probe"] = result
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def available():
    """True only when Tier 2 is enabled AND the probe proved confinement.

    WHY both halves: "enabled" is a request, "available" is a measured
    fact about this host, and a proof stamp may only ever quote the
    fact -- level() and every receipt rely on this distinction.
    """
    return mode() != "off" and probe()["available"]


def level():
    """The isolation level runs will ACTUALLY get right now."""
    return LEVEL_TIER2 if available() else LEVEL_TIER1


def wrap_argv(argv, cwd, tmp, canonical_root=None):
    """Wrap argv for one gate run, or return None when Tier 2 is not in
    effect (off, or the probe failed). Under 'require', an unavailable
    sandbox raises instead -- the caller turns that into a named
    unrunnable result, never a silent Tier-1 run."""
    if mode() == "off":
        return None
    p = probe()
    if not p["available"]:
        if mode() == "require":
            raise RuntimeError(f"sandbox_required_unavailable: {p['detail']}")
        return None
    # WHY the probe's variant, not a fresh guess: the wrap must be the
    # exact configuration the probe just proved confines on this host.
    return _base_argv(bwrap_path(), cwd, tmp, canonical_root,
                      variant=p["variant"]) + ["--"] + list(argv)
