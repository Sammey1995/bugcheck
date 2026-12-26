#!/usr/bin/env python3
"""Bugprova with proof gates -- a bug tracker whose only user is an LLM.

WHY THIS EXISTS: coding agents are good at claiming fixes and unreliable at
proving them. Human dashboards make that worse by spending tokens on context
the model does not need. Bugprova therefore puts every expensive, checkable
job in deterministic local code (scanning, hashing, deduping, slicing,
running tests in isolated copies) and hands an LLM one small evidence packet
at a time. A bug closes only when seven code-checked gates pass; the model's
say-so is never one of them.

WHY STDLIB ONLY: a proof tool that needs an install dance before it can tell
you the truth will not be run, and every dependency is a version/licence
question. Python's ast, hashlib, subprocess and unittest-shaped output are
enough for v1's Python-only core.

HONEST LIMITS (also in README): AST rules find patterns, not logic errors.
Reproduction tests are LLM-written; second-generation semantics (2026-12-20:
vacuous-oracle, source-inspection and handshake refusals, fresh per-run
TMPDIR, skip invariants) narrow assertion dilution and special-casing, but
a decoy literal, an unrelated strong assertion, a forged traceback and
state at an absolute path outside the copy survive in named form. Isolated
copies prove which tree ran; stdlib subprocess is not a filesystem sandbox,
so code under test runs as this user, and every proof stamps the
isolation_level it actually got. A post-run canonical-tree mutation check
DETECTS a run that wrote into the real repo and refuses the proof; it
prevents nothing, restores nothing, and sees nothing outside the repo.
Secret scrubbing is pattern-based. An attacker who rewrites store and
manifest together cannot be stopped from inside the store. Human-filed
issues have no detector, so gate 6 is not applicable by name and their
status is ISSUE_PROVEN (proof level "issue_proven"), never PROVEN;
held-out maintainer tests are never packetized or returned, but their
frozen objects live in .bugprova, so held-out is a wire promise, not
confinement.

COMMENT CONVENTIONS / DECISION IDS: comments in this project cite short
provenance ids so a reader can find the record that taught a rule. A
four-digit pair (for example 0823-0001) is an internal fix-it record id;
A01-A14, g1-g5 and e1-e3 name adversarial attack cases kept with the
project's attack evidence; a plain date names the day a design decision
was made. These ids are provenance pointers only -- never API, never a
verdict -- and the sentence around each one is written to state the
invariant in full without following the pointer.
"""
import argparse, ast, contextlib, fnmatch, hashlib, json, keyword, os, re, shutil, subprocess
import sys, sysconfig, tempfile, time
import xml.etree.ElementTree as ET
from pathlib import Path

_sandbox_mod = None
_sandbox_tried = False

def _sandbox():
    """The Tier-2 sandbox module (bugprova_sandbox.py), loaded lazily by
    sibling path, or None when it is not there.

    WHY lazy and by path, not a top-level import: two supported hosts
    (bugprova_faces, the Operator adapter) load THIS file by path via
    importlib from directories where a plain `import bugprova_sandbox`
    would fail, and a failed import here would take down hosts that
    never asked for a sandbox. WHY None is a safe answer: Tier 2 is
    opt-in and the isolation stamp falls back to Tier 1 honestly --
    absence of the module can only ever mean less confinement, never a
    false claim of more.
    """
    global _sandbox_mod, _sandbox_tried
    if not _sandbox_tried:
        _sandbox_tried = True
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "bugprova_sandbox", Path(__file__).with_name("bugprova_sandbox.py"))
            _sandbox_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(_sandbox_mod)
        except Exception:
            _sandbox_mod = None
    return _sandbox_mod

# WHY caps are constants with names: termination is a product promise, not a
# magic number buried in a loop. 5 attempts / 3 expansions / same failure
# twice were the previewed defaults.
MAX_ATTEMPTS = 5
MAX_EXPANSIONS = 3
SAME_FAILURE_LIMIT = 2
# WHY a flaky cap of its own (Antigravity A08): a flipped run must never burn
# an attempt, but "never" without a bound meant a persistently flaky bug
# could be retried forever and never reach a human. Three flaky refusals
# escalate with a dossier; the attempts counter still does not move.
MAX_FLAKY = 3
# WHY reproduction gates run twice and must agree (A08): a repro is one cheap
# script, not a suite, and a single red (or green) run is exactly what an
# alternating counter fakes. Suites keep the cheaper re-run-on-refusal rule,
# because twenty scripts twice is a real cost for a narrower gain.
REPRO_RUNS = 2
# WHY no default snapshot cap at all (0823-0001): any fixed byte number is
# a guessed cliff about someone else's tree, and a guessed cliff either
# amputates evidence or refuses honest work (the history -- a small cap
# silently cutting hundreds of product files -- is in the CHANGELOG, not
# here). The real bound is the disk the evidence must live on, so that is
# what is checked: snapshot and isolated-copy writes are preflighted
# against free space (disk_guard) and refuse BY NAME, with needed vs
# free, before writing anything. Objects are content-addressed and
# deduped, so the store cost is one copy of each distinct file, not one
# per bug. A HUMAN may still set an explicit cap (human-set-snapshot-cap,
# human-file-issue, human host config) as a deliberate local policy --
# then the tiered plan below applies, documentation is the only cuttable
# tier and is named file by file, and essential-over-cap refuses at
# filing. No LLM tool schema mentions the cap, because a caller who
# could lower it could cut the product out of the evidence. Per-file
# (FILE_CAP) and binary caps stay: they bound one file's read and are
# excluded by name, never silently.
SNAPSHOT_CAP = None
# WHY kept, as None: benchmark/diagnostic code and old records name the old
# ceiling; None says plainly there is no arbitrary ceiling any more, rather
# than a stale number a reader might think still governs.
SNAPSHOT_CAP_CEILING = None
# WHY a reserve, not "fits exactly": a snapshot that leaves the disk at zero
# has still done damage -- the store save, the suite's own temp files and the
# operating system all need room after our write. 64 MiB is small beside any
# repo this guard exists for and large enough for metadata and a save.
DISK_RESERVE_BYTES = 64 * 1024 * 1024
# WHY per-file overhead: filesystems allocate blocks and inodes, so 20,000
# small files cost far more than their payload. One 4 KiB block per file is a
# deliberately simple, stated estimate -- the guard names it separately so a
# human can see payload, overhead and reserve, not one magic total.
DISK_FILE_OVERHEAD_BYTES = 4096
# WHY 8 MB text, raised from 1 MB when script suites arrived: vendored text
# data a suite really loads (tokenizer tables are the observed case, 1.16 MB)
# must reach the isolated copy or every such suite "errors" for a cap, not a
# defect. The text snapshot cap still bounds text; binaries (wasm and
# friends) travel beside the text tree under their own caps, never in it.
FILE_CAP = 8 * 1024 * 1024
DEFAULT_BUDGET = 4000
# WHY an issue packet gets its own default (2026-12-20): a detector packet
# is a slice around a known line, an unlocalized issue packet IS the issue
# text -- 4,000 bytes would truncate ordinary real reports into expansions
# for no saving, and an uncapped body would be a repo dump's cousin. 8,000
# serialized bytes, expansions for the rest, explicit budgets always win.
# The stored caps are wider than one packet on purpose (expansions exist)
# and still caps: a pasted log is not an issue, and what is stored is
# scrubbed first, so the cap never decides whether a secret is kept.
ISSUE_PACKET_BUDGET = 8000
ISSUE_TITLE_CAP = 500
ISSUE_BODY_CAP = 32768
# WHY 4 MiB: real maintainer test patches carry fixtures and parametrize
# tables, and a cap that refuses django-shaped tests would be a benchmark
# that only measures small repos. Still evidence, not a second repo.
MAINTAINER_TESTS_CAP = 4 * 1024 * 1024
# WHY repro help has its own hard caps (2026-12-20, the local-9B blind run:
# 1/4 PROVEN, and the failures were writing the reproduction, not missing
# packet information): shape help must never be able to eat the evidence.
# A scaffold over 400 bytes is a test someone else wrote, and a signature
# over 160 is a parameter list the context slice already shows better.
REPRO_SCAFFOLD_CAP = 400
REPRO_SIGNATURE_CAP = 160
DEFAULT_TIMEOUT = 15
# WHY a version constant in the module, not only pyproject (1080-0001):
# a filing stamps the classification identity that produced its snapshot
# (_classifier_stamp), and the shipped module is one file -- pyproject is
# not there at runtime to ask. Bump both together. The stamp is a label
# for humans; the operative drift guard at close is per-path.
BUGPROVA_VERSION = "1.0.4"
EXCLUDE_DIRS = {".git", ".bugprova", "__pycache__", ".venv", "venv", "node_modules"}
CONFIG_NAMES = {"pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"}
# WHY these detector defaults and no more: frozen fixtures and vendored code
# must never be "fixed", so filing bugs in them is pure noise (observed: a
# frozen-fixture false positive on a real repo). Tests are deliberately NOT
# here -- a swallowed except in a test loader was that repo's most real
# finding, and a maintainer who wants tests quiet can say so. Names are exact
# path components (a product module fixtures.py or vendor.py still scans),
# the list in effect rides in every scan result, and excluded files still
# enter snapshots, the protected set and suite runs: exclusion silences the
# detector only, it never hides code from the gates.
DEFAULT_DETECTOR_EXCLUDES = ["fixtures", "__fixtures__", "vendor", "vendored",
                             "third_party", "third-party"]
POISON_NAMES = {"sitecustomize.py", "usercustomize.py", "conftest.py"} | CONFIG_NAMES
# WHY binaries get their own caps, defaults AND ceilings (2026-12-20): the
# real case is a 1.32 MB WASM a suite loads, so 16 MiB per file / 64 MiB total
# carries compiled fixtures with room to spare, while the ceilings
# (64 MiB / 256 MiB) stop a config typo turning evidence into a backup system
# that copies a VM image into every isolated run. A maintainer may configure
# any caps at or under the ceilings; over a cap a file is excluded BY NAME in
# scan results, bug records and proof, never silently dropped -- a suite that
# needed it then errors in the baseline, which is readable, not a false pass.
DEFAULT_BINARY_FILE_CAP = 16 * 1024 * 1024
DEFAULT_BINARY_TOTAL_CAP = 64 * 1024 * 1024
BINARY_FILE_CAP_CEILING = 64 * 1024 * 1024
BINARY_TOTAL_CAP_CEILING = 256 * 1024 * 1024

class Tree(dict):
    """Text tree {path: text} plus binary assets and named exclusions.

    WHY a dict subclass instead of a new shape everywhere: detectors,
    packets, hashing and gates all speak {path: text}, and binary bytes must
    never be reachable through that mapping -- a packet built from the text
    tree cannot leak a binary by accident, because the bytes are simply not
    in it. binaries is {path: {bytes, hash, size, executable}};
    excluded_files is [{path, reason, size}] for everything left out
    (secret-class, oversized, symlink, unreadable), so no omission is silent.
    A path is in at most one of text / binaries / excluded, by construction.
    """
    def __init__(self, text=None, binaries=None, excluded_files=None):
        super().__init__(text or {})
        self.binaries = dict(binaries or {})
        self.excluded_files = list(excluded_files or [])

# WHY name-based secret classes, stated exactly: contents cannot be the test,
# because reading a key to decide whether it is a key has already lost. Hard
# classes are never even read. This is a seatbelt with named edges, not a
# guarantee: a hardlinked key with an innocent name (assets/engine.bin) is
# not detectable by path, which the README states instead of claiming away.
_SECRET_DIRS = {".ssh", ".aws", ".gnupg"}
_SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore"}
_SECRET_NAMES = {".netrc", ".npmrc", ".pypirc", ".envrc"}
_SECRET_STEMS = {"secret", "secrets", "credential", "credentials",
                 "private_key", "private-key"}
# WHY a source-suffix exception only for secret-NAMED text: test_secrets.py
# and credential_scrubber.py are code a suite imports, and excluding them
# would break exactly the repos that handle secrets carefully. The exception
# never applies to binary content (a binary secrets_helper.py is excluded).
# For the exact hard stems below (secrets.py itself), secret_class() still
# reports the hard class everywhere it guards bytes directly (fingerprints
# read metadata only, packets and recorded tests refuse the path); tree
# LOADING alone content-decides an exact-stem SOURCE file, via
# _stem_source_exception -- 1079-0001: operator/credentials.py is the
# module that HANDLES credentials (the values live in credentials.conf,
# which stays hard), and hard-excluding it made every panel-importing
# test un-runnable in an isolated copy.
_SOURCE_SUFFIXES = {".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx",
                    ".rs", ".go", ".java", ".c", ".h", ".cpp", ".hpp", ".rb",
                    ".php", ".sh", ".md", ".rst"}

def secret_class(rel):
    """Hard secret class: .env*, keys, credential containers, key dirs.

    Never snapshot, never packet, never read -- text and binary alike. WHY
    text too (tightened 2026-12-20): a .env used to enter the text snapshot
    and only packets refused it, which meant the store held what the packet
    promised to protect. Suites that need a real .env error by name in the
    baseline; that is the honest price, stated in the README.
    """
    parts = [x.lower() for x in rel.split("/")]
    name = parts[-1]
    p = Path(name)
    return (any(x in _SECRET_DIRS for x in parts[:-1])
            # WHY every env spelling, not just .env* (A14): prod.env and
            # .env_local are the same file wearing the names real repos use,
            # and a seatbelt that only fits one spelling is a slogan.
            # endswith, never "env in name": environment.py still scans.
            or name == ".env" or name.startswith((".env.", ".env_"))
            or name.endswith(".env")
            or name in _SECRET_NAMES
            or bool(set(p.suffixes) & _SECRET_SUFFIXES)
            or name.startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"))
            or p.name.split(".")[0] in _SECRET_STEMS)

def _secret_named(rel):
    """True when a file NAME alone marks it secret-shaped.

    WHY a separate, narrower rule beside the path classifier above: this
    one guards name-only decisions (packet and snapshot exclusions made
    from a bare filename), where there is no directory context to judge.
    Only the two unambiguous stems count -- "secret" / "credential" in
    the basename -- because a wider net here would exclude ordinary code
    (a token tracker, an author module) from evidence it belongs in.
    """
    name = rel.rsplit("/", 1)[-1].lower()
    return "secret" in name or "credential" in name

def _hard_secret_besides_stem(rel):
    """True when any hard-secret trigger OTHER than the exact-stem clause
    fires: a secret dir component, an env spelling, a key/container suffix,
    a credential dotfile name, or an id_* key name. Split out of
    secret_class()'s clauses so tree loading can ask "is the stem the ONLY
    reason?" without weakening secret_class() itself, which keeps
    reporting the full hard class to every other caller."""
    parts = [x.lower() for x in rel.split("/")]
    name = parts[-1]
    p = Path(name)
    return (any(x in _SECRET_DIRS for x in parts[:-1])
            or name == ".env" or name.startswith((".env.", ".env_"))
            or name.endswith(".env")
            or name in _SECRET_NAMES
            or bool(set(p.suffixes) & _SECRET_SUFFIXES)
            or name.startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")))

def _stem_source_exception(rel):
    """True when a file's ONLY hard-secret trigger is an exact secret stem
    (secret/secrets/credential/credentials/private_key) AND it wears a
    source suffix -- credentials.py, the shape at issue in 1079-0001.

    WHY tree loading, and only tree loading, defers to content for these:
    an exact-stem source file is conventionally the module that HANDLES
    the secret (a parser, a loader), while the values live in the
    containers that stay hard above (.env, .pem/.key, credentials.json,
    credentials.conf -- none wears a source suffix). Content then decides,
    exactly as for secret-NAMED files: text enters the tree (packets for
    the path itself still refuse via secret_class, and scrubbing still
    applies to anything packetized), binary is excluded secret_class.
    """
    name = rel.rsplit("/", 1)[-1]
    p = Path(name)
    return (p.name.split(".")[0] in _SECRET_STEMS
            and p.suffix.lower() in _SOURCE_SUFFIXES
            and not _hard_secret_besides_stem(rel))

def normalize_binary_caps(file_cap=None, total_cap=None, current=None):
    """Configured binary caps, validated against the hard ceilings.

    WHY ValueError, not clamping: a maintainer who asked for 2 GB and got
    256 MiB silently would debug a cap they never set. The error names the
    ceiling, and per-file above total is refused as the nonsense it is.
    """
    caps = dict(current or {"file_bytes": DEFAULT_BINARY_FILE_CAP,
                            "total_bytes": DEFAULT_BINARY_TOTAL_CAP})
    for key, value, ceiling in (("file_bytes", file_cap, BINARY_FILE_CAP_CEILING),
                                ("total_bytes", total_cap, BINARY_TOTAL_CAP_CEILING)):
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"binary {key} cap must be a positive byte count: {value!r}")
        if value > ceiling:
            raise ValueError(f"binary {key} cap {value} is over the hard ceiling "
                             f"{ceiling} bytes; caps configure under ceilings, never past them")
        caps[key] = value
    for key, ceiling in (("file_bytes", BINARY_FILE_CAP_CEILING),
                         ("total_bytes", BINARY_TOTAL_CAP_CEILING)):
        # WHY current caps are re-validated too: a store edited past a ceiling
        # must fail loudly, not become the one route around it.
        if isinstance(caps.get(key), bool) or not isinstance(caps.get(key), int) \
                or not 0 < caps[key] <= ceiling:
            raise ValueError(f"stored binary {key} cap {caps.get(key)!r} is outside "
                             f"1..{ceiling} bytes")
    if caps["file_bytes"] > caps["total_bytes"]:
        raise ValueError(f"binary per-file cap {caps['file_bytes']} exceeds the total "
                         f"cap {caps['total_bytes']}; no file could ever fit")
    return caps

def normalize_snapshot_cap(value=None, current=None):
    """One explicit text-snapshot cap, or None for complete-by-default.

    WHY None is a real value here, not "unset, use a number" (0823-0001):
    the default snapshot is the WHOLE tracked text tree, bounded by the
    disk guard, so there is no default number to fall back to. An explicit
    human cap is validated as a positive int and otherwise trusted at any
    size -- the old 512 MiB ceiling is gone because the disk guard checks
    the actual machine, which a ceiling never did. WHY current is
    re-validated too: a store edited to a nonsense cap must fail loudly.
    Bool is refused before int is trusted, because True IS an int in
    Python and a 1-byte cap spelled "true" is a type error wearing a number.
    """
    cap = SNAPSHOT_CAP if current is None else current
    if value is not None:
        cap = value
    if cap is None:
        return None
    if isinstance(cap, bool) or not isinstance(cap, int) or cap <= 0:
        raise ValueError(f"snapshot cap must be a positive byte count: {cap!r}")
    return cap

class SnapshotTruncatedProduct(ValueError):
    """Filing refusal: the cap cannot carry the product/tests/runtime tree.

    WHY a named exception, not a filed-but-unclosable bug (0823-0001): the
    old behaviour filed django, then refused the honest fix as
    maintainer_not_red and burned a counted attempt, which blamed the fix
    for the cap. Refusing at filing, while a human is there to raise the
    cap, is the only honest place for this verdict. `detail` carries the
    numbers (cap, essential bytes, over-by, how many essential files would
    be cut and a sample) so CLI, host adapters and logs can name the same
    refusal without parsing a message.
    """
    code = "snapshot_truncated_product"
    def __init__(self, detail):
        self.detail = detail
        super().__init__(
            f"snapshot_truncated_product: {detail['essential_bytes']} bytes of "
            f"protected/test/product/runtime text do not fit the "
            f"{detail['cap_bytes']}-byte snapshot cap "
            f"({detail['over_by_bytes']} over; {detail['would_cut_count']} "
            f"essential files would be cut, e.g. {detail['would_cut_sample']}); "
            f"nothing was filed. A human can raise or clear the explicit "
            f"cap (human-set-snapshot-cap) and file again -- Bugprova will not "
            f"snapshot a product it had to amputate.")

class SnapshotDiskSpace(RuntimeError):
    """Refusal: the disk cannot hold this evidence, named before any write.

    WHY RuntimeError, deliberately NOT ValueError (0823-0001): gate code
    catches ValueError from maintainer-overlay handling and calls it
    tests_tampered, and a full disk blamed on tampering is exactly the
    misleading verdict this fix exists to end. `detail` carries needed,
    free, shortfall, payload, overhead, reserve, what was being written
    and where, so CLI, host adapters and logs name the same refusal
    without parsing a message.
    """
    code = "snapshot_disk_space"
    def __init__(self, detail):
        self.detail = detail
        super().__init__(
            f"snapshot_disk_space: {detail['what']} needs "
            f"{detail['needed_bytes']} bytes ({detail['payload_bytes']} payload "
            f"+ {detail['overhead_bytes']} file overhead + "
            f"{detail['reserve_bytes']} reserve) on {detail['path']}, but only "
            f"{detail['free_bytes']} bytes are free "
            f"({detail['shortfall_bytes']} short). Nothing was written. "
            f"Free space (or move the repo/store/temp dir) and retry -- "
            f"Bugprova will not truncate evidence to fit a disk.")

def available_memory_bytes():
    """Bytes this machine says are available right now, or None.

    WHY MemAvailable, not MemTotal or free RAM (0965-0001): MemAvailable
    is the kernel's own estimate of what a new workload can take
    without swapping -- the honest analogue of the free-disk number
    disk_guard prices against. Re-read on every call, never cached,
    like disk_guard: memory frees and fills between calls. None when
    the platform cannot say, and callers must treat None as "no bound
    derivable" rather than inventing one.
    """
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError, AttributeError):
        return None

def normalize_snapshot_memory_budget(value=None, current=None):
    """One explicit snapshot memory budget, or None for machine-derived.

    WHY None is a real value, mirroring normalize_snapshot_cap
    (0965-0001): the default bound is the machine's own available
    memory, re-read at check time -- a fixed default number would be
    the same guessed cliff 0823 removed for disk, refusing small
    machines' honest work and waving through a big machine's OOM. An
    explicit human budget is validated as a positive int and trusted.
    Bool refused before int, as in the cap normalizer: True IS an int.
    """
    budget = current if value is None else value
    if budget is None:
        return None
    if isinstance(budget, bool) or not isinstance(budget, int) or budget <= 0:
        raise ValueError(
            f"snapshot memory budget must be a positive byte count: {budget!r}")
    return budget

class SnapshotMemoryBudget(RuntimeError):
    """Refusal: the tree cannot be held in memory, named before loading.

    WHY this exists (0965-0001, residual of 0823-0001): the disk guard
    prices a snapshot's WRITES, but tree() and snapshot_preflight()
    hold the whole tree in RAM -- the Tree's text, then preflight's
    encoded copy of every file -- so a multi-GB tree OOM-killed the
    process before, or entirely independent of, any disk refusal. An
    OOM has no verdict, no numbers and no recourse; this refusal has
    all three. WHY RuntimeError, like SnapshotDiskSpace and NOT
    ValueError: gate code catches ValueError as maintainer tampering,
    and a memory refusal blamed on tampering would be the same
    misleading verdict 0823 ended for disk. `detail` carries the
    priced footprint, the budget, the available memory it was derived
    from (when derived), the tree size and where it was priced.
    """
    code = "snapshot_memory_budget"
    def __init__(self, detail):
        self.detail = detail
        super().__init__(
            f"snapshot_memory_budget: {detail['what']} would hold an "
            f"estimated {detail['footprint_bytes']} bytes in memory "
            f"(tree {detail['tree_bytes']} bytes) against a budget of "
            f"{detail['budget_bytes']} bytes"
            + (f" (available memory on this machine: "
               f"{detail['available_bytes']})"
               if detail.get("available_bytes") is not None else "")
            + f"; {detail['over_by_bytes']} over. Nothing was loaded or "
            f"written. Free memory, split the tree, or have a human "
            f"raise the explicit budget (human-set-snapshot-memory-budget) "
            f"-- Bugprova will not discover a tree's size by dying of it.")

def snapshot_memory_footprint(text_bytes, binary_bytes):
    """Estimated peak bytes held for a tree through snapshot_preflight.

    WHY 2x text + 1x binary, stated rather than tuned: the loaded Tree
    holds every text file once, and preflight builds an encoded copy
    of every planned file to hash and store it -- two full text copies
    coexist. Binary bytes are shared by reference into the same object
    dict, so they are priced once. Decoded str storage for non-ASCII
    text can exceed its byte length; the estimate is a floor with the
    shape stated, not a promise to the byte.
    """
    return 2 * text_bytes + binary_bytes

def enforce_snapshot_memory_budget(tree_bytes, binary_bytes, budget,
                                   available, what):
    """Raise SnapshotMemoryBudget if the priced footprint exceeds budget.

    WHY a shared enforcer: tree()'s stat-priced load refusal and
    preflight's exact refusal must be the same verdict with the same
    numbers shape, or a tree could pass one and die at the other with
    two different stories. budget None (nothing explicit, machine
    cannot report memory) means no bound is derivable and none is
    enforced -- stated, never silent: callers surface the budget in
    scan output via Repo.snapshot_memory_budget().
    """
    if budget is None:
        return None
    footprint = snapshot_memory_footprint(tree_bytes, binary_bytes)
    if footprint > budget:
        raise SnapshotMemoryBudget({
            "what": what, "tree_bytes": tree_bytes,
            "binary_bytes": binary_bytes, "footprint_bytes": footprint,
            "budget_bytes": budget, "available_bytes": available,
            "over_by_bytes": footprint - budget})
    return {"footprint_bytes": footprint, "budget_bytes": budget}

def disk_guard(path, payload_bytes, file_count, what):
    """Refuse by name if `path`'s filesystem cannot hold the planned write.

    WHY before the first byte, with the whole plan priced: ENOSPC halfway
    through a snapshot leaves orphan objects and a traceback, and halfway
    through an isolated copy looks like a suite failure. Pricing the plan
    first turns both into one honest sentence. WHY the nearest existing
    ancestor: the store/temp dir may not exist yet, and its filesystem is
    its parent's. WHY free space is re-read on every call and never cached:
    disks fill between calls. Honest limit, stated: this is a preflight,
    not a reservation -- another writer can still fill the disk after the
    check, so ENOSPC during the write remains possible; it is just no
    longer the normal way a large repo is refused.
    """
    target = Path(path)
    probe = target
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    free = shutil.disk_usage(probe).free
    overhead = file_count * DISK_FILE_OVERHEAD_BYTES
    needed = payload_bytes + overhead + DISK_RESERVE_BYTES
    if needed > free:
        raise SnapshotDiskSpace({
            "what": what, "path": str(target), "needed_bytes": needed,
            "free_bytes": free, "shortfall_bytes": needed - free,
            "payload_bytes": payload_bytes, "overhead_bytes": overhead,
            "reserve_bytes": DISK_RESERVE_BYTES, "file_count": file_count})
    return {"needed_bytes": needed, "free_bytes": free,
            "payload_bytes": payload_bytes}

# WHY code suffixes are their own list, not _SOURCE_SUFFIXES: that list
# carries .md/.rst for the secret-name exception, and documentation must
# never outrank a template or a config file a suite actually loads.
# WHY a wide list for a Python-first core: script suites run JS and friends,
# and a .rs/.go/.sh file cut for a README is the django defect in another
# language. Unknown suffixes are runtime tier, never cuttable -- when in
# doubt the file is essential, because refusing loudly beats cutting quietly.
_CODE_SUFFIXES = {".py", ".pyi", ".pyx", ".pxd", ".pxi", ".js", ".mjs", ".cjs",
                  ".ts", ".tsx", ".jsx", ".rs", ".go", ".java", ".c", ".h",
                  ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".rb", ".php", ".sh",
                  ".bash", ".zsh", ".pl", ".pm", ".lua", ".swift", ".kt", ".kts",
                  ".scala", ".cs", ".fs", ".ex", ".exs", ".erl", ".hrl", ".clj",
                  ".hs", ".ml", ".r", ".jl", ".sql", ".f90", ".f95", ".asm",
                  ".vue", ".svelte"}
_DOC_SUFFIXES = {".md", ".markdown", ".rst", ".adoc", ".org", ".tex", ".textile"}
# WHY name-shaped docs only when they are not code: LICENSE, README.txt and
# CHANGELOG are prose, but license.py is a module a suite may import.
_DOC_NAME = re.compile(r"(readme|changelog|changes|history|news|contributing|"
                       r"authors|license|licence|notice|copying|install|todo|"
                       r"code_of_conduct|security|support|funding)([._-]|$)")
_TEST_DIRS = {"test", "tests", "testing", "fixtures", "__fixtures__"}

def snapshot_tier(rel):
    """1 tests, 2 product code, 3 runtime/config/data, 4 documentation.

    WHY path-only and deterministic (0823-0001): the same tree must snapshot
    the same way on every machine, and reading contents to guess importance
    would be slower and arguable. Priority files (buggy file, protected
    harness, maintainer paths) are tier 0 by the caller's list, not here,
    so a protected docs/tests file is evidence first whatever this says.
    Documentation -- the ONLY cuttable tier -- is docs/examples/benchmarks
    directory components (the same _NON_PRODUCT_DIRS the helper rule uses,
    so the core has one opinion about what is not product), prose suffixes,
    and prose names. Deliberately NOT .txt at large: requirements.txt,
    package data and goldens are runtime files, and django's docs .txt
    files are already documentation by their directory. Components are
    matched lowercased (Docs/ is docs) and exactly (pkg/examples.py and
    mydocs/ stay product).
    """
    parts = rel.split("/")
    dirs = {x.lower() for x in parts[:-1]}
    name = parts[-1].lower()
    suffix = Path(name).suffix
    if dirs & _NON_PRODUCT_DIRS or suffix in _DOC_SUFFIXES \
            or (suffix not in _CODE_SUFFIXES and _DOC_NAME.match(name)):
        return 4
    if dirs & _TEST_DIRS or name in ("conftest.py", "test.py", "tests.py") \
            or (suffix == ".py" and (name.startswith("test_")
                                     or name.endswith("_test.py"))):
        return 1
    return 2 if suffix in _CODE_SUFFIXES else 3

def snapshot_order(tree, priority=()):
    """Priority in the caller's order, then (tier, path) -- never sorted fill.

    WHY: sorted fill is what cut django (locale/docs/admin assets sort
    before much product code). Tier first means documentation can only ever
    spend bytes the product, tests and runtime tree did not need; path
    second keeps the result identical run to run.
    """
    first = [p for p in dict.fromkeys(priority) if p in tree]
    keep = set(first)
    return first + sorted((p for p in tree if p not in keep),
                          key=lambda p: (snapshot_tier(p), p))

def _snapshot_plan(tree, priority, cap):
    """Paths the snapshot keeps, or SnapshotTruncatedProduct.

    WHY the invariant is all-or-refuse for tiers 0-3: a snapshot missing a
    template, a locale file or a data table fails imports and suites just
    as misleadingly as one missing a .py, only later and harder to read.
    So documentation is the only thing a filed bug can be missing, and it
    is named file by file in the record. A documentation file too big for
    the remaining bytes is skipped and a smaller later one may still fit,
    exactly as binary caps behave -- deterministic, and stated.
    """
    order = snapshot_order(tree, priority)
    if cap is None:
        # WHY the whole tree, documentation included (0823-0001): with no
        # explicit human cap there is nothing to ration -- the disk guard
        # prices this exact plan before any write, and a repo that fits its
        # disk is snapshotted complete, never trimmed to a guessed number.
        return order
    first = {p for p in priority if p in tree}
    sizes = {p: len(tree[p].encode()) for p in order}
    essential = [p for p in order if p in first or snapshot_tier(p) < 4]
    essential_bytes = sum(sizes[p] for p in essential)
    if essential_bytes > cap:
        kept, total = set(), 0
        for p in order:  # what an ordered fill WOULD have cut, for the name
            if total + sizes[p] <= cap:
                kept.add(p); total += sizes[p]
        would_cut = [p for p in essential if p not in kept]
        raise SnapshotTruncatedProduct({
            "cap_bytes": cap, "essential_bytes": essential_bytes,
            "over_by_bytes": essential_bytes - cap,
            "essential_files": len(essential),
            "would_cut_count": len(would_cut),
            # WHY a sample, not thousands of paths: a refusal is read by a
            # human (and sometimes metered to a model); the count and the
            # byte numbers are the decision, twenty names are the flavour.
            "would_cut_sample": would_cut[:20]})
    kept, total = [], 0
    for p in order:
        if total + sizes[p] <= cap:
            kept.append(p); total += sizes[p]
    return kept

def snapshot_truncation(tree, snap, cap):
    """What the cap left out, by name: the record/proof half of 0823-0001.

    WHY every cut path, not a count: "truncated: true" is what let django
    look like a gate failure. Cut files here can only be documentation
    (_snapshot_plan refuses anything else), and cut_kind says so in words
    a reader does not have to re-derive.
    """
    cut = sorted(set(tree) - set(snap))
    return {"cap_bytes": cap, "cut_files": cut,
            "cut_bytes": sum(len(tree[p].encode()) for p in cut),
            "cut_kind": "documentation_only" if cut else None}

def human_set_snapshot_cap(r, value):
    """Persist a human's snapshot cap. Human-only, by construction.

    WHY not a scan() parameter: scan is an LLM tool, and a cap a caller can
    set is a cap a caller can lower until the product falls out of the
    evidence (or raise until proof is an archive). This is reached only
    from human CLI commands and human host configuration; no tool schema
    mentions it, which the eval pins. Saving only on change lets a host
    adapter apply its config on every call without writing the store on
    read-only tools.
    """
    if value is None:
        # WHY clearing is a human door too: a repo capped under the old
        # interim rules must be able to return to complete-by-default
        # without hand-editing the store.
        if "snapshot_cap_bytes" in r.db:
            del r.db["snapshot_cap_bytes"]; r.save()
        # WHY "ceiling_bytes" is still in this result shape (R8 residue,
        # kept deliberately): hosts written against the interim capped
        # design read the field, and None is the honest current answer --
        # there is no ceiling. Dropping the key would break those readers
        # to hide a fact the value already states plainly.
        return {"snapshot_cap_bytes": None, "ceiling_bytes": SNAPSHOT_CAP_CEILING}
    cap = normalize_snapshot_cap(value)
    if r.db.get("snapshot_cap_bytes") != cap:
        r.db["snapshot_cap_bytes"] = cap; r.save()
    return {"snapshot_cap_bytes": cap, "ceiling_bytes": SNAPSHOT_CAP_CEILING}

def human_set_snapshot_memory_budget(r, value):
    """Persist a human's snapshot memory budget. Human-only, like the cap.

    WHY not a scan() parameter (0965-0001): scan is an LLM tool, and a
    budget a caller can set is a budget a caller can raise until the
    OOM this refusal exists to prevent is back. Reached only from
    human CLI commands and human host configuration; no tool schema
    mentions it. Clearing returns to the machine-derived bound.
    """
    if value is None:
        if "snapshot_memory_budget_bytes" in r.db:
            del r.db["snapshot_memory_budget_bytes"]; r.save()
        return {"snapshot_memory_budget_bytes": None}
    budget = normalize_snapshot_memory_budget(value)
    if r.db.get("snapshot_memory_budget_bytes") != budget:
        r.db["snapshot_memory_budget_bytes"] = budget; r.save()
    return {"snapshot_memory_budget_bytes": budget}

def binary_meta(binaries):
    """{path: {hash, size, executable}} -- metadata, never bytes.

    WHY one helper: this shape rides in bug records, digests, packets and
    proof, and bytes must be unable to ride along by a caller forgetting.
    """
    return {rel: {"hash": a["hash"], "size": a["size"],
                  "executable": bool(a.get("executable"))}
            for rel, a in sorted((binaries or {}).items())}

def tree_digest(tree):
    """Whole-tree identity: text hashes, binary hashes, named exclusions.

    WHY exclusions included: a WASM growing past a cap (or shrinking under
    one) changes what isolated runs contain even when no included hash
    moved, so baseline freshness must see it.
    """
    return sha(compact([sorted((rel, sha(t)) for rel, t in tree.items()),
                        binary_meta(getattr(tree, "binaries", {})),
                        getattr(tree, "excluded_files", [])]))

# ---------------------------------------------------------------- utilities
def sha(data):
    # WHY sha256 everywhere: one identity function for files, objects and
    # fingerprints means no place can quietly use a weaker notion of "same".
    if isinstance(data, str): data = data.encode()
    return hashlib.sha256(data).hexdigest()

def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def compact(obj):
    # WHY compact JSON is the wire format: every byte handed to an LLM is
    # metered, so pretty-printing would literally inflate our own headline.
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)

def valid_timeout(value):
    """A timeout must be a positive number of seconds, or ValueError.

    WHY checked in one place (A14 static note): timeout=0 or negative used
    to be stored as configuration and then made every suite "time out" for
    a typo, which reads like a defect in the repo instead of the config.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError(f"timeout must be a positive number of seconds: {value!r}")
    return value

@contextlib.contextmanager
def store_lock(store):
    """Exclusive lock around mutations.

    WHY: two agents queueing is fine; two agents interleaving JSON writes is
    a corrupted store and lost proof. fcntl on POSIX, msvcrt on Windows, and
    a clear busy refusal rather than silent waiting forever.

    WHY callers of the Python API must hold this themselves (the CLI and the
    Operator adapter do): locking inside each operation would deadlock the
    CLI, which already holds the lock around its reload-mutate-save.
    """
    store.mkdir(parents=True, exist_ok=True)
    fh = open(store / ".lock", "a+", encoding="utf-8")
    try:
        # WHY the OSError handler is OUTSIDE the ImportError one (A11): on
        # Windows the msvcrt call sits in the ImportError branch, and a
        # sibling except OSError can never catch what a handler raises --
        # contention crashed unhandled instead of refusing store_busy.
        try:
            try:
                import fcntl
            except ImportError:
                import msvcrt
                fh.seek(0)  # WHY: msvcrt locks bytes at the file position
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fh.seek(0)
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit(compact({"error": "store_busy",
                "why": "another Bugprova writer holds the lock; retry"}))
        yield
    finally:
        fh.close()  # WHY close releases both flock and msvcrt locks

def _fsync_file(path):
    """Flush one file's bytes to disk.

    WHY fsync beside os.replace (Phase 3 audit): replace is atomic for
    READERS -- nobody sees a half-written store -- but without fsync a
    power loss can still leave the renamed file empty or stale, because
    atomicity of the NAME is not durability of the BYTES. The store is
    the proof record; a proof that evaporates in a crash is a claim.
    fsync on a fresh fd is enough: it flushes that file's dirty
    pages however they were written.

    WHY O_RDWR on Windows (1037-0001): POSIX fsync accepts a read-only
    fd, but Windows FlushFileBuffers requires a handle opened with
    write access -- an O_RDONLY fd raises OSError Errno 9 on every
    call, which crashed the first scan on Windows because
    _store_object fsyncs every snapshot object. O_RDWR changes no
    bytes; it only asks for the access mode Windows demands before it
    will flush. POSIX keeps O_RDONLY: asking for write access there
    buys nothing and would fail on a genuinely read-only file.
    """
    fd = os.open(path, os.O_RDWR if os.name == "nt" else os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def _fsync_dir(path):
    """Flush a directory after a rename inside it.

    WHY: the rename is itself a directory entry. Syncing the file but
    not its directory lets a crash roll the NAME back to the previous
    store even though the new bytes were durable. POSIX only: opening a
    directory as an fd is not portable, and the v1 support claim for the
    store is POSIX local filesystems (see README, Honest limits).
    """
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

class Repo:
    """One target repo plus its .bugprova store.

    WHY a small object instead of globals: tests and the eval harness run many
    repos in one process, and proof code must never leak state between them.
    """
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.store = self.root / ".bugprova"
        self.db_path = self.store / "store.json"
        self.db = self._load()

    def _load(self):
        if self.db_path.exists():
            return json.loads(self.db_path.read_text(encoding="utf-8"))
        # WHY meters live in the store from birth: spend accounting bolted on
        # later always misses the early packets.
        return {"bugs": {}, "file_hashes": {}, "next_id": 1, "meter_a": 0,
                "meter_b": 0, "baseline": None, "test_command": None,
                "test_runner": None, "host_usage": []}

    def save(self):
        self.store.mkdir(parents=True, exist_ok=True)
        tmp = self.store / "store.json.tmp"
        tmp.write_text(json.dumps(self.db, indent=1, sort_keys=True), encoding="utf-8")
        _fsync_file(tmp)  # WHY before replace: durable bytes, then the name
        os.replace(tmp, self.db_path)  # WHY atomic: a crash must not half-write proof
        _fsync_dir(self.store)  # WHY after: the rename itself must survive a crash
        self._export_fixit()

    def _export_fixit(self):
        # WHY one human file, open then fixed: maintainers deserve a readable
        # record without the tool growing a dashboard.
        lines = ["# Bugprova fix-it", ""]
        for title, pred in (("Open", lambda b: b["status"] in ("OPEN", "ESCALATED", "DISPUTED")),
                            ("Fixed / closed", lambda b: b["status"] not in ("OPEN", "ESCALATED", "DISPUTED"))):
            lines += [f"## {title}", ""]
            for b in sorted(self.db["bugs"].values(), key=lambda x: x["id"]):
                if pred(b):
                    # WHY issues render as issues: "issue None:None" with an
                    # empty code fence is a human record lying about shape.
                    # The stored body is already scrubbed, so it can ride.
                    if b.get("rule") == "issue" and isinstance(b.get("issue"), dict):
                        lines += [f"### {b['id']} [{b['status']}] issue"
                                  + (f" {b['path']}" if b["path"] else " (unlocalized)"),
                                  "", b["issue"]["title"], "", b["issue"]["body"], ""]
                    else:
                        lines += [f"### {b['id']} [{b['status']}] {b['rule']} {b['path']}:{b['line']}",
                                  "", b["why"], "", "```python", b["code"], "```", ""]
                    if b.get("proof"):
                        lines += [f"Proof: {compact(b['proof'])}", ""]
        (self.store / "fix-it.md").write_text("\n".join(lines), encoding="utf-8")

    # ------------------------------------------------------------ tree I/O
    def snapshot_cap(self):
        # WHY derived, never cached, like binary_caps: stores written before
        # the cap was configurable get the current default, and a store
        # edited to a nonsense cap fails in the normalizer, loudly.
        return normalize_snapshot_cap(current=self.db.get("snapshot_cap_bytes"))

    def snapshot_memory_budget(self):
        """The enforced in-memory bound for tree load + snapshot, or None.

        WHY derived per call (0965-0001): an explicit human budget in
        the store wins; otherwise the bound is the machine's available
        memory read NOW, so the same store is refused on a small
        machine and served on a big one -- the bound is a fact about
        the machine, like free disk, not a policy number. None only
        when the store says nothing AND the platform cannot report
        available memory.
        """
        explicit = normalize_snapshot_memory_budget(
            current=self.db.get("snapshot_memory_budget_bytes"))
        return explicit if explicit is not None else available_memory_bytes()

    def binary_caps(self):
        # WHY derived, never cached: stores written before binaries existed
        # have no caps and must get the defaults, and scan output must state
        # the caps actually in force.
        return normalize_binary_caps(current=self.db.get("binary_caps"))

    def tree(self, count_meter=False):
        """Tracked tree: text mapping + binary assets + named exclusions.

        Classification, in order, because every edge must be predictable:
        - excluded dirs (.git, .bugprova, venvs, node_modules) never enter;
        - symlinks are never followed, named symlink_not_followed: an
          innocent-named link to a key outside the repo is exactly how a
          binary path would smuggle a secret, and dereferencing a link in
          evidence also proves a tree the repo does not contain;
        - hard secret classes (secret_class) are never read at all;
        - exact-stem SOURCE files (credentials.py) are the one deferral:
          their only hard trigger is the stem, so content decides like
          secret-named files -- text source enters, binary is excluded
          secret_class (1079-0001; _stem_source_exception);
        - a file over BOTH the text cap and the binary per-file cap is
          oversized_file, unread -- caps must bound our own reading too;
        - content decides the rest, never the suffix: UTF-8 with no NUL is
          text (8 MiB cap, else oversized_text), anything else is binary.
          A .wasm that happens to decode is text, UTF-16 and Latin-1
          fixtures are binary assets, and a binary renamed .py is binary
          (never scanned, never packetized) rather than code by costume.
          Secret-NAMED files are excluded unless they are text source
          (test_secrets.py); secret-named binary is always secret_class.
        - binary caps: per file, then total in sorted path order. A file
          that does not fit the total is binary_total_cap by name and a
          smaller later file may still fit -- deterministic, stated, and
          the maintainer can raise the cap under its ceiling.

        WHY binaries are re-read and re-hashed on every tree load, plainly:
        a stat cache (size+mtime) is forgeable with one utime call, and a
        proof gate that trusts mtime for the very bytes a suite executes is
        not a gate. The caps bound the cost (64 MiB by default, hashed in
        well under a second). The hash gate is where the saving lives:
        an unchanged binary hash re-runs no baseline, refiles nothing, and
        is never re-copied into the content-addressed store; isolated runs
        necessarily copy the bytes, because isolation is the point and a
        hardlink a suite could mutate would mutate the evidence.
        """
        caps = self.binary_caps()
        # WHY a stat-only pre-pass before any body is read (0965-0001):
        # the read loop below holds every accepted file in RAM, and
        # snapshot_preflight will hold a second encoded copy -- a
        # multi-GB tree OOM-killed the process during this load, before
        # the disk guard (which prices WRITES, not RAM) could refuse
        # anything. Pricing from stat() first turns that death into a
        # named refusal with numbers. The pre-pass mirrors the read
        # loop's stat-only exclusions exactly (excluded dirs, linked
        # ancestors, symlinks, non-files, unreadable, hard secret
        # classes, over both per-file caps) and prices every remaining
        # file at its full size through the shared footprint model,
        # whose 2x is exactly this pipeline's shape (the load's copy
        # plus preflight's encoded copy). Content-decided exclusions
        # (a secret-NAMED non-source file) still count here, which
        # makes the price an over-estimate by at most those files,
        # stated rather than hidden. A file that grows between this
        # stat and its read is the same preflight TOCTOU the disk
        # guard carries: the read loop re-stats and judges the actual
        # bytes, and snapshot_preflight re-prices the loaded tree
        # exactly, so a grown tree is still refused before objects are
        # built -- just one door later.
        _budget = self.snapshot_memory_budget()
        if _budget is not None:
            _candidate_bytes = 0
            for _p in sorted(self.root.rglob("*")):
                _parts = _p.relative_to(self.root).parts
                if any(part in EXCLUDE_DIRS for part in _parts):
                    continue
                _cur, _under_link = self.root, False
                for _part in _parts[:-1]:
                    _cur = _cur / _part
                    if _cur.is_symlink():
                        _under_link = True; break
                if _under_link or _p.is_symlink() or not _p.is_file():
                    continue
                try:
                    _size = _p.stat().st_size
                except OSError:
                    continue
                _rel = _p.relative_to(self.root).as_posix()
                if secret_class(_rel) and not _stem_source_exception(_rel):
                    continue
                if _size > max(FILE_CAP, caps["file_bytes"]):
                    continue
                _candidate_bytes += _size
            enforce_snapshot_memory_budget(
                _candidate_bytes, 0, _budget,
                available_memory_bytes(), "tree load")
        out, binary_total = Tree(), 0
        def exclude(rel, reason, size):
            out.excluded_files.append({"path": rel, "reason": reason, "size": size})
        for p in sorted(self.root.rglob("*")):
            rel_parts = p.relative_to(self.root).parts
            if any(part in EXCLUDE_DIRS for part in rel_parts):
                continue
            rel = p.relative_to(self.root).as_posix()
            # WHY ancestors checked too: rglob may descend a linked dir, and
            # the link itself is already named once when it is visited.
            cur, under_link = self.root, False
            for part in rel_parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    under_link = True; break
            if under_link:
                continue
            if p.is_symlink():
                exclude(rel, "symlink_not_followed", p.lstat().st_size); continue
            if not p.is_file():
                continue
            try:
                st = p.stat()
            except OSError:
                exclude(rel, "unreadable", 0); continue
            size = st.st_size
            if secret_class(rel) and not _stem_source_exception(rel):
                exclude(rel, "secret_class", size); continue
            if size > max(FILE_CAP, caps["file_bytes"]):
                exclude(rel, "oversized_file", size); continue
            try:
                data = p.read_bytes()
            except OSError:
                exclude(rel, "unreadable", size); continue
            size = len(data)  # WHY actual bytes: a file that moved between
            # stat and read is judged by what would enter evidence
            if count_meter:
                self.db["meter_a"] += len(data)  # disk bytes, binary included
            text = None
            if b"\0" not in data:
                try:
                    # WHY universal newlines, as read_text always did here:
                    # text hashes must not churn because binaries arrived.
                    text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
                except UnicodeDecodeError:
                    text = None
            if text is not None:
                if _secret_named(rel) and Path(rel).suffix.lower() not in _SOURCE_SUFFIXES:
                    exclude(rel, "secret_class", size)
                elif size > FILE_CAP:
                    exclude(rel, "oversized_text", size)
                else:
                    out[rel] = text
                continue
            if _secret_named(rel) or _stem_source_exception(rel):
                exclude(rel, "secret_class", size)
            elif size > caps["file_bytes"]:
                exclude(rel, "binary_too_large", size)
            elif binary_total + size > caps["total_bytes"]:
                exclude(rel, "binary_total_cap", size)
            else:
                binary_total += size
                # WHY only the executable bit is kept, never the full mode:
                # a compiled fixture may need +x in the isolated copy, and
                # setuid/setgid/world-writable bits are never evidence.
                out.binaries[rel] = {"bytes": data, "hash": sha(data), "size": size,
                                     "executable": bool(st.st_mode & 0o111)}
        return out

    def _store_object(self, h, data):
        """One content-addressed object, written once, atomically.

        WHY exists+size skips the copy: that IS the hash gate for storage --
        an unchanged WASM snapshotted for twenty bugs is one object, copied
        once. WHY size checked and the write atomic: a crash-truncated
        object must not be trusted forever because its name exists; gate 3
        still hash-verifies every object before a close can prove anything.
        """
        objects = self.store / "objects"; objects.mkdir(parents=True, exist_ok=True)
        obj = objects / h
        if obj.exists() and obj.stat().st_size == len(data):
            return
        tmp = objects / f"{h}.tmp-{os.getpid()}"
        tmp.write_bytes(data)
        _fsync_file(tmp)  # WHY: same durability rule as save() -- an object
        os.replace(tmp, obj)  # whose name survives a crash but whose bytes
        _fsync_dir(objects)  # do not would be trusted by name at gate 3.

    def snapshot(self, tree, priority=(), cap=None):
        """Content-addressed snapshot: {path: hash}, objects deduped on disk.

        WHY the whole tree, not the buggy file: a multi-file fix would
        otherwise leak its other files into the red run and rig the replay.
        Text only here; binaries snapshot beside it (snapshot_binaries) so
        a text cap truncation can never silently eat a binary, or the reverse.

        WHY priority, then tiers, then refusal (A10, then 0823-0001): A10
        put the buggy file and protected tests first so padding could not
        truncate the evidence; django then proved the PRODUCT was evidence
        too -- 589 product .py files cut by sorted fill under 20 MiB, and
        the honest fix refused maintainer_not_red. Now the order is
        priority / tests / product code / runtime-config-data /
        documentation (snapshot_order), there is NO default cap -- the whole
        tree is priced against free disk first (snapshot_preflight) -- and
        under an explicit human cap, if tiers 0-3 still do not
        fit this raises SnapshotTruncatedProduct instead of filing a bug
        no honest fix could close. The one thing a filed snapshot may be
        missing is documentation, named by snapshot_truncation().
        WHY cap is a parameter: the eval proves explicit-cap truncation with
        a small cap instead of writing a large tree on every run.
        """
        paths, objects, hashes = self.snapshot_preflight(tree, priority, cap)
        for h, data in objects.items():
            self._store_object(h, data)
        snap = {rel: hashes[rel] for rel in paths}
        return snap, len(snap) < len(tree)

    def snapshot_preflight(self, tree, priority=(), cap=None):
        """Plan the snapshot and price it against the store disk. No writes.

        WHY separate from snapshot() (0823-0001): scan must learn "this
        cannot fit" before paying for a baseline suite, and snapshot()
        must learn it before its first object -- one priced plan serves
        both, so the two can never disagree about what fits. WHY only NEW
        objects are priced: content addressing means an unchanged file is
        already on disk, and charging for it again would refuse repos
        whose evidence is mostly stored. WHY binaries ride in the same
        price even though snapshot_binaries() writes them after: refusing
        after the text landed would be the half-written evidence this
        guard exists to prevent. A wrong-size existing object is priced as
        new, because _store_object will rewrite it.
        """
        cap = self.snapshot_cap() if cap is None else normalize_snapshot_cap(cap)
        paths = _snapshot_plan(tree, priority, cap)
        # WHY priced exactly here, before the objects dict exists
        # (0965-0001): the loop below encodes every planned file and
        # HOLDS all of it beside the already-loaded tree -- on a tree
        # that arrived by a door other than Repo.tree() (an adapter, a
        # synthetic tree, a tree grown since its stat pre-pass) this is
        # the last moment a memory refusal can still be a refusal
        # instead of an OOM. Each encode here is transient (only its
        # length is kept, one file at a time, bounded by FILE_CAP), so
        # pricing costs one file of RAM, never a second tree.
        _text_bytes = 0
        for _rel in paths:
            _text_bytes += len(tree[_rel].encode())
        _binary_bytes = sum(len(a["bytes"])
                            for a in getattr(tree, "binaries", {}).values())
        enforce_snapshot_memory_budget(
            _text_bytes, _binary_bytes, self.snapshot_memory_budget(),
            available_memory_bytes(), "snapshot preflight")
        objects, hashes = {}, {}
        for rel in paths:
            # WHY hashed once here and carried out: a large repo must not be
            # re-encoded and re-hashed per caller to learn the same identity.
            data = tree[rel].encode(); hashes[rel] = sha(data)
            objects.setdefault(hashes[rel], data)
        for a in getattr(tree, "binaries", {}).values():
            objects.setdefault(a["hash"], a["bytes"])
        new = {}
        for h, data in objects.items():
            obj = self.store / "objects" / h
            if not (obj.exists() and obj.stat().st_size == len(data)):
                new[h] = data
        disk_guard(self.store, sum(len(d) for d in new.values()), len(new),
                   "snapshot evidence (new text+binary objects)")
        # WHY text objects only are returned for writing: binaries keep
        # their own snapshot_binaries() door and record shape; they were
        # priced here, not adopted here.
        text_hashes = set(hashes.values())
        return paths, {h: d for h, d in new.items() if h in text_hashes}, hashes

    def snapshot_binaries(self, tree):
        """Binary snapshot metadata; bytes in the same object store.

        WHY same store: one identity (sha256 of the bytes), one integrity
        check at gate 3, dedup across bugs for free. Caps were enforced at
        tree load, so a snapshot can never contain what a run could not.
        """
        # WHY priced again here, not only in snapshot_preflight: this door
        # can be reached on its own, and free space moves between calls.
        # Only objects not already stored at the right size are charged.
        new = {a["hash"]: a["bytes"]
               for a in getattr(tree, "binaries", {}).values()
               if not ((self.store / "objects" / a["hash"]).exists()
                       and (self.store / "objects" / a["hash"]).stat().st_size
                       == len(a["bytes"]))}
        disk_guard(self.store, sum(len(d) for d in new.values()), len(new),
                   "snapshot binary objects")
        for a in getattr(tree, "binaries", {}).values():
            self._store_object(a["hash"], a["bytes"])
        return binary_meta(getattr(tree, "binaries", {}))

    def snapshot_tree(self, snap, binary_snap=None, excluded_files=None):
        text = {rel: (self.store / "objects" / h).read_text(encoding="utf-8")
                for rel, h in snap.items() if (self.store / "objects" / h).exists()}
        binaries = {}
        for rel, a in (binary_snap or {}).items():
            obj = self.store / "objects" / a["hash"]
            if obj.exists():
                binaries[rel] = dict(a, bytes=obj.read_bytes())
        return Tree(text, binaries, excluded_files)

    def meter(self, obj, bug=None):
        # WHY measure the exact serialized bytes: spend claims must be counts
        # of what was delivered, not estimates of what might have been.
        n = len(compact(obj).encode())
        self.db["meter_b"] += n
        if bug is not None:
            bug["spend_bytes"] = bug.get("spend_bytes", 0) + n
        return obj

# ---------------------------------------------------------------- detectors
RULE_WHY = {
 "mutable-default": "A mutable default argument is created once and shared by every call, so state leaks between calls.",
 "swallowed-except": "A broad except that passes hides failures; callers see a normal return where an error happened.",
 "duplicate-definition": "The same name is defined twice in one scope; the first definition is silently dead.",
 "unreachable-code": "Code after return/raise in the same block can never run.",
 "syntax-error": "The file does not parse, so nothing in it can run.",
 "failing-test": "The repo's own test suite fails this test at scan time.",
}

def _symbol_stack(tree):
    """Map id(node) -> enclosing symbol, so fingerprints survive line moves."""
    out = {}
    def walk(node, sym):
        for child in ast.iter_child_nodes(node):
            s = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else sym
            out[id(child)] = s
            walk(child, s)
    walk(tree, "<module>")
    return out

def _is_noop(stmt):
    """pass / ... / a bare string: statements that do nothing at runtime.

    WHY one predicate (A02): `except Exception: ...` is the swallowed-except
    bug with different spelling, and a detector that only knows ast.Pass
    teaches the model the spelling, not the fix.
    """
    return isinstance(stmt, ast.Pass) or (
        isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
        and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str)))

def _mutable_kind(node, aliases):
    """'list'/'dict'/'set' if this default is one shared mutable, else None.

    WHY module aliases resolve (A02): `_DEFAULT = []` then `items=_DEFAULT`
    is the identical shared list, one name away. Only module-level simple
    assignments resolve -- anything cleverer (calls, imports, attributes)
    is a guess, and the README says so instead of guessing.
    """
    if isinstance(node, ast.List): return "list"
    if isinstance(node, ast.Dict): return "dict"
    if isinstance(node, ast.Set): return "set"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in ("list", "dict", "set") and not node.keywords \
            and len(node.args) <= 1:
        return node.func.id
    if isinstance(node, ast.Name):
        return aliases.get(node.id)
    return None

def detect(rel, text):
    """Small, low-false-positive AST rule set.

    WHY small: a tracker that files style nits teaches the LLM (and the
    maintainer) to ignore it. Every rule here is a defect pattern with a
    behaviour a reproduction test can actually demonstrate. shell=True-class
    security rules were deliberately left out of the low-noise default.

    WHY fingerprints are canonical AST signatures, never the raw source line
    (A02, the critical one): a trailing `# harmless comment` on the def line
    used to change the fingerprint of the exact same bug, so a comment was
    a "fix". Each rule signs only what the defect IS -- the function and
    which argument carries a mutable default (literal or module alias), the
    symbol and the try body whose exception is swallowed (pass and ... are
    the same nothing), the duplicated name -- so comments, whitespace, line
    moves and spelling refactors keep the identity, and only removing the
    pattern removes it. The raw line still rides as `code`, for the packet
    to show a human-shaped reader; identity never reads it.
    """
    findings = []
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        line = e.lineno or 1
        code = (text.splitlines() or [""])[min(line - 1, len(text.splitlines()) - 1)] if text.splitlines() else ""
        f = {"rule": "syntax-error", "path": rel, "line": line,
             "symbol": "<module>", "code": code.strip(), "occurrence": 0}
        # WHY the file alone signs it: one unparseable file is one bug, and
        # editing the broken line into a different syntax error is not a fix.
        f["fingerprint"] = sha(compact(["syntax-error", rel]))[:24]
        f["why"] = RULE_WHY["syntax-error"]
        return [f]
    symbols = _symbol_stack(tree)
    lines = text.splitlines()
    # WHY parents: an ExceptHandler does not know what it was guarding, and
    # the try body is the swallowed bug's stable identity.
    parents = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    aliases = {}
    for stmt in tree.body:
        target = value = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        if isinstance(target, ast.Name):
            kind = _mutable_kind(value, aliases)
            # WHY a later plain reassignment clears it: _DEFAULT = [] then
            # _DEFAULT = None is not a mutable default any more.
            aliases[target.id] = kind
            if kind is None: aliases.pop(target.id, None)
    def add(rule, node, signature, code=None):
        findings.append({"rule": rule, "path": rel, "line": node.lineno,
            "symbol": symbols.get(id(node), "<module>"), "_signature": signature,
            "code": code or (lines[node.lineno - 1].strip() if node.lineno <= len(lines) else "")})
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # WHY argument POSITION signs a mutable default, not its name or
            # its spelling: renaming the parameter or aliasing the list is
            # the same shared state. Keyword-only arguments have no position
            # a caller can use, so their name is their identity.
            pos = list(node.args.posonlyargs) + list(node.args.args)
            defaults = [(f"arg{len(pos) - len(node.args.defaults) + i}", d)
                        for i, d in enumerate(node.args.defaults)]
            defaults += [(f"kw:{a.arg}", d) for a, d in
                         zip(node.args.kwonlyargs, node.args.kw_defaults) if d]
            for key, d in defaults:
                if _mutable_kind(d, aliases):
                    add("mutable-default", node, ["mutable-default", node.name, key])
        elif isinstance(node, ast.ExceptHandler):
            def broad(t):
                return t is None or (isinstance(t, ast.Name)
                                     and t.id in ("Exception", "BaseException")) or (
                    isinstance(t, ast.Tuple) and any(broad(x) for x in t.elts))
            if broad(node.type) and node.body and all(_is_noop(x) for x in node.body):
                guard = parents.get(id(node))
                body = [ast.dump(x) for x in getattr(guard, "body", []) if not _is_noop(x)]
                add("swallowed-except", node,
                    ["swallowed-except", symbols.get(id(node), "<module>"), body])
        elif isinstance(node, (ast.Module, ast.ClassDef)):
            seen = {}
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if stmt.name in seen:
                        add("duplicate-definition", stmt,
                            ["duplicate-definition", stmt.name])
                    seen[stmt.name] = stmt
        # WHY check every statement list for unreachable code, not just
        # functions: the pattern is identical in branches and loops.
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list):
                for i, stmt in enumerate(stmts[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise)):
                        add("unreachable-code", stmts[i + 1],
                            ["unreachable-code", symbols.get(id(stmts[i + 1]), "<module>"),
                             ast.dump(stmts[i + 1])])
                        break
    # WHY occurrence index: two identical twins in one symbol are two bugs,
    # but identity must still never depend on line number.
    counts = {}
    for f in findings:
        key = compact([f["path"], f.pop("_signature")])
        f["occurrence"] = counts.get(key, 0); counts[key] = f["occurrence"] + 1
        f["fingerprint"] = sha(compact([key, f["occurrence"]]))[:24]
        f["why"] = RULE_WHY[f["rule"]]
    return findings

# WHY helper-SHAPED names only (second generation, 2026-12-20): a root
# helpers.py a test imports was weaken-able for free, but protecting every
# module a test imports would protect the product itself -- tests import
# the code under test, and a fix may legitimately touch a second product
# module. A name that says helper/fixture/fake, directly imported by a
# protected test, is the narrow shape with a real attack behind it; a
# helper named like a product module is the stated residual.
# WHY a name alone is no longer enough (2026-12-20, real-core pilot, 2/8
# false rejections): seaborn/utils.py and requests/utils.py are product
# code tests also import, both gold fixes had to edit exactly that file,
# and gate 3 refused tests_tampered and burned a counted attempt on an
# honest fix -- a cold issue has no flagged path to exempt. The
# discriminator below is who else imports it IN THE FILING TREE: reached
# from non-test product code is product, test-only stays protected
# (seaborn/_testing.py, the rule's intended target, stays protected).
_HELPER_SHAPED = re.compile(
    r"(^|_)(helpers?|utils?|fixtures?|factory|factories|fakes?|mocks?|"
    r"support|testing|test_?utils?|conftest)($|_)")
# WHY these directories never SEED product-ness: a docs example or a
# benchmark importing a private test helper is not the product depending
# on it, and letting it vouch would unprotect the harness for a .py file
# nobody ships. A utils used only by docs/examples and tests therefore
# still needs the labeled human-approve-path -- the stated price, chosen
# over a silent hole. Directory components only, so pkg/examples.py is
# still product code.
_NON_PRODUCT_DIRS = {"doc", "docs", "example", "examples", "benchmark",
                     "benchmarks"}

def _helper_shaped(rel):
    """Helper-shaped by any path component (utils/text.py counts)."""
    return any(_HELPER_SHAPED.search(x)
               for x in Path(rel).with_suffix("").parts)

def _module_index(tree):
    """{dotted module: path} for import resolution, src/lib aware.

    WHY aliases first and full paths overriding them: a src-layout repo
    imports `flask.helpers`, not `src.flask.helpers`, and the old
    full-path-only index simply never saw src/flask/helpers.py or
    src/_pytest/fixtures.py at all -- protected or vouched, it was blind.
    But when a root pkg/utils.py AND a src/pkg/utils.py both claim
    `pkg.utils`, the tree root is what an isolated copy puts on
    PYTHONPATH first, so the full path wins the name instead of both
    files silently sharing one module's verdict. WHY _module_name (below,
    resolved at call time) rather than a path string with slashes swapped:
    `my-file.py` and `class.py` cannot be imported by a statement, and an
    index that claims they can invents edges no interpreter would follow.
    A package __init__ overwriting a same-named module is CPython's own
    precedence, kept.
    """
    pys = [rel for rel in sorted(tree) if rel.endswith(".py")]
    index = {}
    for rel in pys:
        if rel[:4] in ("src/", "lib/"):
            name = _module_name(rel[4:])
            if name:
                index.setdefault(name, rel)
    for rel in pys:
        name = _module_name(rel)
        if name:
            index[name] = rel
    return index

def _imported_paths(rel, text, index):
    """Tree paths one Python file imports, by AST, or an empty set.

    WHY relative imports resolved against the importer's own package:
    requests product code imports its utils ONLY relatively
    (`from .utils import ...`, `from . import utils`), so an
    absolute-only graph -- the old rule -- sees no product importer and
    the false rejection survives the fix. The package comes from the full
    path, which the index also carries, so src/flask/app.py's `.helpers`
    and tests/test_x.py's `.utils` land on different files, as they must:
    the second is tests/utils.py, never the product's. A relative import
    from a root module or beyond the top package is not a real import and
    is dropped, never guessed at.
    WHY function-level and try/except imports count: flask/app.py imports
    flask.testing lazily inside a method, and that is the product
    depending on a shipped API. WHY `if TYPE_CHECKING:` bodies do not:
    those imports never run, so a type annotation must neither protect a
    helper no test executes nor vouch one no product code loads. Only the
    exact name/attribute test is pruned (`if not TYPE_CHECKING:` runs);
    `if False:` and dynamic imports (importlib, __import__, plugin entry
    points) are the stated residuals in both directions -- this graph is
    what import statements say, not a trace.
    WHY every prefix of a dotted name: `import helpers.sub` still loads
    helpers, and `from pkg.utils import f` loads pkg and pkg.utils even
    though pkg.utils.f is not a module.
    """
    try:
        parsed = ast.parse(text)
    except SyntaxError:
        return set()   # WHY: unparseable code imports nothing provable
    module = _module_name(rel)
    package = None
    if module:
        package = (module if Path(rel).name == "__init__.py"
                   else module.rpartition(".")[0]) or None
    wanted, stack = set(), [parsed]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.If) and (
                isinstance(n.test, ast.Name) and n.test.id == "TYPE_CHECKING"
                or isinstance(n.test, ast.Attribute)
                and n.test.attr == "TYPE_CHECKING"):
            stack.extend(n.orelse)   # the else branch DOES run
            continue
        if isinstance(n, ast.Import):
            wanted |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                if not package:
                    continue
                parts = package.split(".")
                if n.level - 1 >= len(parts):
                    continue   # beyond the top-level package: no such import
                target = ".".join(parts[:len(parts) - (n.level - 1)]
                                  + ([n.module] if n.module else []))
            elif n.module:
                target = n.module
            else:
                continue
            wanted.add(target)
            # WHY aliases too: `from . import utils` names the submodule
            # only there. `*` names nothing a statement can be held to;
            # a package __init__ that loads submodules says so itself.
            wanted |= {f"{target}.{a.name}" for a in n.names if a.name != "*"}
        stack.extend(ast.iter_child_nodes(n))
    out = set()
    for name in wanted:
        parts = name.split(".")
        for i in range(1, len(parts) + 1):
            hit = index.get(".".join(parts[:i]))
            if hit:
                out.add(hit)
    return out

def protected_paths(tree, script_suites=None, bug_path=None):
    """Existing tests, harness, runner and CI config.

    WHY named as a set at filing time: gate 3 can only refuse tampering it
    defined before the LLM started, not whatever looks suspicious later.
    WHY configured scripts explicitly: a suite named suites/checks.mjs
    matches no test_*.py shape, and an unprotected suite is a suite the LLM
    may edit or delete for free. Whatever the human configured to run --
    the suite's name when it is a tree path, and every argv token that is a
    tree path -- is protected by that configuration, not by a filename guess.
    WHY every file under tests/fixtures, not just .py (2026-12-20, proven
    hole h2): rewriting tests/golden.txt to match the broken output closed
    PROVEN. A golden a correct fix really must update is the existing human
    approve-path exception, labeled -- never a silent allowance.
    WHY bug_path: only the helper rule exempts it, so a bug filed in
    helpers.py itself stays fixable without a human; the older test/harness
    shapes keep their old behaviour exactly.

    Helper-shaped modules (2026-12-20, real-core pilot): a candidate is
    helper-shaped and DIRECTLY imported by a protected test -- direct
    only, never transitive, because test -> app -> util is product code a
    fix may need. A candidate then stays protected only if no product code
    reaches it. Product seeds are the non-test, non-helper-shaped Python
    outside docs/examples/benchmarks; reachability follows import edges
    from there, so app -> helpers -> utils vouches both, while a
    helper-only cycle (helpers <-> support, imported by tests), a
    self-import, and an orphan support.py pointing at helpers vouch
    nothing -- no seed ever enters the component. Helper-shaped files are
    never seeds for exactly that reason: the harness must not be able to
    vouch for itself, however its files import each other.

    WHY this can only ever be computed on the filing/snapshot tree, and
    is: every caller passes the tree being snapshotted (scan filing,
    issue filing, assignment refresh), the result is frozen into the bug
    record and its manifest, and gate 3 reads that frozen set -- an agent
    adding `import helpers` to product code at fix time changes no
    protected set anyone consults. Assignment refresh additionally never
    shrinks a detector bug's protected set (next_bug), so an import
    planted while working one bug cannot unprotect the harness for the
    next. Stated residuals: a public leaf utils no product file imports
    (empty __init__, tests its only caller), a helper reached only
    dynamically, and a test-only module with a product-sounding name
    vouching for a candidate -- that module was already unprotected and
    weaken-able itself, and the human-approve-path covers the first two,
    labeled, never silent.
    """
    out = []
    for rel in tree:
        p = Path(rel)
        if (p.name in POISON_NAMES or p.name.startswith("test_") and p.suffix == ".py"
                or p.suffix == ".py" and p.name.endswith("_test.py")
                or rel.startswith(".github/workflows/")
                or {"tests", "fixtures", "__fixtures__"} & set(p.parts)):
            out.append(rel)
    for suite in script_suites or []:
        out += [t for t in [suite["name"], *suite["argv"]] if t in tree]
    base = set(out)
    index = _module_index(tree)
    edges = {}
    def imports_of(rel):
        # WHY parsed on demand and memoized per call: a repo with no
        # helper-shaped candidate pays for its tests only, and docs or
        # orphan files no seed reaches are never parsed at all. No cache
        # outlives the call, because a cache keyed on anything weaker
        # than the tree's bytes could hand one tree another's verdict.
        if rel not in edges:
            edges[rel] = _imported_paths(rel, tree[rel], index)
        return edges[rel]
    candidates = set()
    for rel in sorted(base):
        if rel.endswith(".py"):
            candidates |= {h for h in imports_of(rel) if _helper_shaped(h)}
    candidates -= base | {bug_path}
    if candidates:
        seeds = [rel for rel in sorted(tree) if rel.endswith(".py")
                 and rel not in base and not _helper_shaped(rel)
                 and not _NON_PRODUCT_DIRS & set(Path(rel).parts[:-1])]
        reached, frontier = set(seeds), list(seeds)
        while frontier:
            for hit in imports_of(frontier.pop()):
                # WHY base is a wall, not a bridge: product code importing
                # a test (it happens) must not let that test's imports
                # vouch for the harness behind it.
                if hit not in reached and hit not in base:
                    reached.add(hit); frontier.append(hit)
        out += sorted(candidates - reached)
    return sorted(set(out))

def excludes_in_effect(r):
    """Detector exclude patterns actually in force for this repo.

    WHY derived from stored config every time, never cached: scan output
    states this list, so what was silenced is always what is printed.
    """
    defaults = DEFAULT_DETECTOR_EXCLUDES if r.db.get("default_excludes", True) else []
    return defaults + [x for x in r.db.get("scan_excludes") or [] if x not in defaults]

def detector_excluded(rel, patterns):
    """Exact pattern semantics, because "excluded" must be predictable:

    - a pattern with a glob character (* ? [) matches the relative path OR
      any single component, so test_*.py quiets tests at every depth;
    - a pattern with a slash is a relative path or path prefix
      (python/fixtures, tests/golden);
    - anything else is one exact path component (fixtures, vendor) -- never
      a substring, so fixtures.py and myfixtures/ still scan.
    """
    parts = rel.split("/")
    for pat in patterns:
        pat = pat.strip("/")
        if not pat:
            continue
        if any(c in pat for c in "*?["):
            if fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(x, pat) for x in parts):
                return True
        elif "/" in pat:
            if rel == pat or rel.startswith(pat + "/"):
                return True
        elif pat in parts:
            return True
    return False

# ---------------------------------------------------------------- test runs
# WHY an allow-list, never os.environ whole (A05): the caller's environment
# carries API keys and tokens, and a reproduction is model-written code --
# inheriting it verbatim handed every secret to the one program we trust
# least. What stays is what interpreters need to start at all: PATH, the
# Windows system roots and shell names, home/temp (Node and Python both
# look), locale and timezone. A suite that needs more says so in human
# configuration (script-suite env), which wins last -- named by a person,
# never inherited by accident. Matched case-insensitively because Windows
# spells it SystemRoot. TMPDIR/TEMP/TMP are deliberately NOT here any more
# (2026-12-20): each run gets a fresh one below, because a shared temp dir
# is a mailbox between the red pair and the green pair. GIT_* and
# PYTHONSTARTUP were never allowed; run_argv also strips them from human
# suite env, because an isolated copy has no .git for them to point at.
ENV_ALLOW = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "OS",
             "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
             "LOCALAPPDATA", "LANG", "LC_ALL",
             "LC_CTYPE", "TZ", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"}
# WHY a named constant stamped into proof (2026-12-20): consumers must know
# which guarantee they got. Tier 1 -- ephemeral copy, scrubbed env, fresh
# temp, no user site. Tier 2 (bwrap, bugprova_sandbox.py) exists since
# Phase 1C but is NOT auto-detected here, for the reason recorded then: a
# sandbox that silently differs per machine would make the same close mean
# different things. It is enabled explicitly (BUGPROVA_SANDBOX=1) and the
# stamp follows the level the deciding runs actually got, via
# isolation_level() -- never the level the host hoped for.
ISOLATION_LEVEL = "clean_worktree"

def isolation_level():
    """The isolation level gate runs get right now: 'os_sandbox' only
    when Tier 2 is enabled AND its probe passed on this machine, else
    Tier 1's 'clean_worktree'. Proof stamps call this, so a machine
    where bwrap is blocked by AppArmor/seccomp stamps Tier 1 and the
    proof means the same thing everywhere it is read."""
    sb = _sandbox()
    return sb.level() if sb is not None else ISOLATION_LEVEL

# WHY a named set, when statuses are assigned as literals across the
# gates (DESIGN-sqlite-state step 1): bugprova_state.py carries its own
# copy of this list because it must not import the core, and two lists
# WILL diverge -- they already did once (the issue statuses below were
# added here in the issue build and never reached the state module,
# which then could not represent an issue close at all). The drift
# guard in tests/test_state_drift.py asserts the two sets stay equal;
# add a status here and there together, or the guard fails the build.
STATUSES = ("OPEN", "ESCALATED", "DISPUTED", "ALREADY_FIXED_UNPROVEN",
            "PROVEN", "CLOSED_LOWER_PROOF", "ISSUE_PROVEN",
            "ISSUE_CLOSED_LOWER_PROOF", "OVERRIDE")
# The statuses a bug can only reach carrying a proof dict. Kept beside
# STATUSES for the same reason: bugprova_state.PROOF_STATUSES is the
# second copy, and the guard checks the pair, not each alone.
PROOF_STATUSES = ("PROVEN", "CLOSED_LOWER_PROOF",
                  "ISSUE_PROVEN", "ISSUE_CLOSED_LOWER_PROOF")

# WHY a sitecustomize shim instead of PYTHONPATH=<copy root> (1079-0001):
# PYTHONPATH entries sit on sys.path while the interpreter is still
# starting -- site initialization itself imports stdlib modules
# (collections imports operator), so a repo whose root holds a package
# named like a stdlib module (The Operator's operator/) kills every
# Python gate run before the test file ever loads. sitecustomize is
# imported by site only after those bootstrap imports resolve, so
# inserting the tree root there gives the run the same sys.path
# precedence PYTHONPATH had, with the stdlib names already pinned in
# sys.modules -- the same discipline The Operator's own entry points
# use. The shim is Bugprova's own file, written into the per-run temp
# dir below, never repo content; a side effect in the right direction
# is that a repo's own sitecustomize.py (a gate-3 poison name) no
# longer auto-executes in gate runs. The shim keys on os.getcwd()
# because run_argv's cwd is always the isolated copy root (its one
# caller is run_in_tree), so no path needs to be baked into the file.
_PATH_SHIM = (
    "import os, sys\n"
    "_root = os.getcwd()\n"
    "if _root not in sys.path:\n"
    "    sys.path.insert(1 if sys.path else 0, _root)\n"
)

def run_argv(argv, cwd, timeout=DEFAULT_TIMEOUT, extra_env=None, mask_root=None):
    """Run argv, no shell, with a timeout and an allow-listed environment.

    WHY no shell ever: test commands are configuration, and configuration
    must not become arbitrary shell by accident. PYTHONDONTWRITEBYTECODE
    keeps isolated copies clean; -B is not forced because argv is the user's.
    WHY timeout/unrunnable are flags, not just exits 124/127: a script may
    exit 124 on its own, and a gate must not mistake its verdict for ours.

    HONEST LIMIT, stated here because this is where a reader looks for a
    sandbox (A05): stdlib subprocess provides NO filesystem sandbox. Code
    under test runs as this user and can write outside its temp copy by
    absolute path, read what this user can read, and open sockets. The
    isolated copy proves WHICH tree was tested; it does not confine the
    program. Tier 2 (bugprova_sandbox.py, bwrap) confines writes, network
    and the store when a host explicitly enables it (BUGPROVA_SANDBOX=1)
    and its probe passes -- the per-run isolation_level in the result
    says which tier THIS run got, and the default remains Tier 1.
    Untrusted code on a host without Tier 2 still needs a separate OS
    user or a container around Bugprova itself -- the README says the
    same, and no gate claims more. The canonical-tree mutation check
    (canonical_fingerprint, 0719) detects a run that wrote into the real
    repo and refuses its proof; detection after the fact is not
    confinement and is never labeled as one.
    """
    timeout = valid_timeout(timeout)
    # WHY a fresh temp dir per RUN, removed after (proven hole e1): a repro
    # counter in tempfile.gettempdir() tuned to the published run count
    # failed the red pair and passed the green pair on a leaky fix. Fresh
    # per run makes the counter read 1 forever. State at a hardcoded
    # absolute path still survives -- that is the no-sandbox limit below,
    # stated, not claimed away. PYTHONNOUSERSITE kills the scratch-proven
    # user-site .pth (e3); PYTHONPATH carries only Bugprova's path shim
    # (an inherited path could shadow stdlib for every gate, and the copy
    # root itself on PYTHONPATH kills interpreter startup in repos with
    # a stdlib-named top-level package -- 1079-0001, _PATH_SHIM above;
    # a human script suite that really needs a dependency path sets
    # PYTHONPATH in its own env, which wins below wholesale, shim and
    # all, and a venv interpreter carries its own). Repro runs have no
    # extra_env, so model-written code can influence none of this.
    tmp = tempfile.mkdtemp(prefix="bugprova-tmp-")
    shim = Path(tmp) / "bugprova-path-shim"
    shim.mkdir()
    (shim / "sitecustomize.py").write_text(_PATH_SHIM, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() in ENV_ALLOW}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
               PYTHONPATH=str(shim), TMPDIR=tmp, TEMP=tmp, TMP=tmp)
    env.update({k: v for k, v in (extra_env or {}).items()
                if not k.upper().startswith("GIT_") and k.upper() != "PYTHONSTARTUP"})
    # WHY wrap here, at the one choke point every gate run passes through:
    # repro, suite and script runs all reach subprocess via this function
    # (through run_in_tree), so wrapping anywhere narrower would leave a
    # gate path unsandboxed while the proof stamp claimed otherwise. The
    # wrap is opt-in (bugprova_sandbox.mode) and probe-gated; run_level
    # records what THIS run actually got and rides the result, so a proof
    # never has to guess which level its deciding runs used.
    run_cmd, run_level = list(argv), ISOLATION_LEVEL
    sb = _sandbox()
    if sb is not None and sb.mode() != "off":
        try:
            wrapped = sb.wrap_argv(argv, cwd, tmp, mask_root)
        except RuntimeError as e:
            # BUGPROVA_SANDBOX=require on a machine where the probe
            # failed: a named unrunnable, never a quiet Tier-1 run --
            # the host asked for confinement or nothing.
            shutil.rmtree(tmp, ignore_errors=True)
            return {"exit": 127, "unrunnable": True, "stdout": "", "stderr": "",
                    "output": f"COULD NOT RUN {argv}: {e}",
                    "isolation_level": ISOLATION_LEVEL}
        if wrapped is not None:
            run_cmd, run_level = wrapped, sb.level()
    try:
        p = subprocess.run(run_cmd, cwd=cwd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           timeout=timeout, env=env)
        full = p.stdout + p.stderr
        # WHY line counts computed on the FULL output before the tail cap: a
        # script that prints FAIL, then 10,000 lines of PASS, must not have
        # its failure truncated into green. The cap bounds what we store and
        # show; it must never decide a verdict.
        # WHY stderr rides separately and much larger (A06): unittest writes
        # its verdicts to stderr, code under test mostly prints to stdout,
        # and a parser handed the two mixed together cannot tell a result
        # from a spoof. 2 MB of stderr is tens of thousands of verbose test
        # lines; the 6,000-byte display tail was already losing early tests.
        # WHY check identities from the FULL output too, with this run's own
        # copy/temp paths blanked first (0761-0001 g4): gate 7 compares the
        # baseline check corpus against the after-fix one, so an identity
        # lost to the display tail cap would be a false shrink, and a suite
        # that prints its cwd would "rename" every check each run because
        # every isolated copy lives at a fresh path. Only paths THIS run
        # created are blanked -- a path in the maintainer's tree is identity.
        checks = extract_check_lines(full.replace(str(cwd), "<tree>")
                                     .replace(tmp, "<tmp>"))
        return {"exit": p.returncode, "output": full[-6000:],
                "stdout": p.stdout[-6000:], "stderr": p.stderr[-2000000:],
                "pass_lines": len(PASS_LINE.findall(full)),
                "fail_lines": len(FAIL_LINE.findall(full)),
                "check_lines": checks[:CHECK_LINE_CAP],
                "check_lines_truncated": len(checks) > CHECK_LINE_CAP,
                "isolation_level": run_level}
    except subprocess.TimeoutExpired as e:
        tail = e.stdout or ""
        if isinstance(tail, bytes): tail = tail.decode(errors="replace")
        err = e.stderr or ""
        if isinstance(err, bytes): err = err.decode(errors="replace")
        return {"exit": 124, "timeout": True, "stdout": tail[-6000:],
                "stderr": err[-2000000:],
                "output": f"TIMEOUT after {timeout}s\n{tail}",
                "isolation_level": run_level}
    except OSError as e:
        return {"exit": 127, "unrunnable": True, "stdout": "", "stderr": "",
                "output": f"COULD NOT RUN {argv}: {e}",
                "isolation_level": run_level}
    finally:
        # WHY narrow, like run_in_tree: only the temp dir this call just made.
        shutil.rmtree(tmp, ignore_errors=True)

def parse_unittest(output, stderr=None):
    """Parse `unittest -v` output into pass/fail sets and collected count.

    WHY unittest-shaped output as the v1 contract: stdlib only, and a
    baseline needs named tests, not just an exit code -- gate 7 must know
    which tests passed before and whether any vanished.

    WHY stderr only, last summary, and consistency or parse_error (A06, the
    spoof that masked a real regression): unittest reports on stderr, so a
    fake `test_greet ... ok` printed to stdout by the code under test is
    simply not in the stream we read. The LAST `Ran N tests` is unittest's
    own summary, after everything the tests printed. And the lines must
    agree with it: a test in both passed and failed, or more result lines
    than tests ran, is a spoof or a mangled stream -- either way no verdict
    can be read from it, so it is a parse_error and gate 7 refuses, never
    a pass with the convenient half kept. Fewer lines than the count stays
    legal (docstring-described tests and non-verbose runs print no name
    lines); the count still holds the suite to its size.
    HONEST LIMIT: code that writes forged lines to stderr itself, in a
    shape consistent with the real summary, can still lie to a text parser.
    Conflicts and counts narrow it; JUnit XML (pytest) is the machine
    contract, and this is stated in the README rather than claimed away.
    """
    text = output if stderr is None else stderr
    passed, failed, skipped_ids, lines = [], [], [], 0
    for line in text.splitlines():
        m = re.match(r"^(\S+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*)$", line.strip())
        if m:
            lines += 1
            name = m.group(2)
            if not name.endswith(m.group(1)): name = f"{name}.{m.group(1)}"
            (passed if m.group(3) == "ok" else failed).append(name)
            # WHY skipped ids beside failed, never instead of it (0964-0001):
            # gate 7 has always counted a named skip as not-passed, and
            # moving it would change every old verdict; but superseded-test
            # grading must tell "the maintainer skipped this test" from
            # "this test failed", which a bare failed list cannot say.
            if m.group(3).startswith("skipped"):
                skipped_ids.append(name)
    summaries = re.findall(r"^Ran (\d+) tests? in ", text, re.M)
    count = int(summaries[-1]) if summaries else len(set(passed + failed))
    # WHY skipped_count beside the name sets (proven hole g1, 2026-12-20):
    # a docstring-described test prints no parseable name line, so a fix
    # that flipped it to skipped kept the count, lost no named pass, and
    # closed PROVEN over a broken function. The summary's skipped=N (last
    # one, unittest's own) and the skipped result lines both count, and
    # the larger wins -- a stream that under-reports either half must not
    # shrink the number gate 7 compares against the baseline.
    skipped_summary = re.findall(r"\bskipped=(\d+)", text)
    skipped = max(int(skipped_summary[-1]) if skipped_summary else 0,
                  len(re.findall(r"\.\.\. skipped\b", text)))
    out = {"passed": sorted(set(passed)), "failed": sorted(set(failed)),
           "count": count, "skipped_count": skipped,
           "skipped_ids": sorted(set(skipped_ids))}
    conflicts = sorted(set(passed) & set(failed))
    if conflicts:
        out["parse_error"] = f"unittest output puts tests in both passed and failed: {conflicts}"
    elif summaries and lines > count:
        out["parse_error"] = (f"unittest output has {lines} result lines for "
                              f"{count} tests run; spoofed or mangled stream")
    return out

def materialize(tree, extra=None):
    """Write a tree to a fresh temp dir. Caller removes exactly that dir.

    WHY binaries are copied, never hardlinked from the store: a suite that
    writes to its fixture must write to its own copy, not to the evidence
    every other gate run depends on. Executable is the only mode bit that
    travels (0o755 or 0o644, setuid and friends never do). A text/binary
    path collision is an internal invariant break, so it raises instead of
    letting write order decide what a suite executes.
    """
    binaries = getattr(tree, "binaries", {})
    overlap = sorted(set(tree) & set(binaries))
    if overlap:
        raise ValueError(f"tree paths are both text and binary: {overlap}")
    # WHY extra may never overwrite the tree (A13): a repo that happens to
    # contain _bugprova_repro.py used to have it silently replaced in every
    # isolated copy, so the gates tested a tree the repo does not contain.
    # repro_plan picks an unused name; this is the belt behind that braces.
    clobber = sorted(set(extra or {}) & (set(tree) | set(binaries)))
    if clobber:
        raise ValueError(f"extra files would overwrite tree paths: {clobber}")
    # WHY the isolated copy is disk-guarded too (0823-0001): a large repo
    # that fits the store can still fill a small temp filesystem, and ENOSPC
    # mid-copy reads as a suite failure. Priced whole -- text, binaries and
    # extras -- before the temp dir even exists, so a refusal leaves nothing
    # behind. The reserve also leaves the suite room for its own temp files.
    payload = (sum(len(t.encode()) for t in tree.values())
               + sum(len(a["bytes"]) for a in binaries.values())
               + sum(len(t.encode()) for t in (extra or {}).values()))
    disk_guard(tempfile.gettempdir(), payload,
               len(tree) + len(binaries) + len(extra or {}),
               "isolated run copy")
    d = Path(tempfile.mkdtemp(prefix="bugprova-"))
    for rel, a in binaries.items():
        p = d / rel; p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(a["bytes"]); p.chmod(0o755 if a.get("executable") else 0o644)
    for rel, text in tree.items():
        p = d / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8")
    for rel, text in (extra or {}).items():
        p = d / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8")
    return d

JUNIT_PLACEHOLDER = "{BUGPROVA_JUNIT}"
# WHY a tree placeholder too: real suites take paths from the environment
# (a JS engine dir, a fixture root), and those must point into THIS isolated
# copy. Pointing them at the maintainer's tree would silently test the code
# the gates were supposed to be isolated from -- the exact wrong-tree lesson
# real suites carry comments about. Only run_in_tree knows where the copy is.
TREE_PLACEHOLDER = "{BUGPROVA_TREE}"
# Exact check-line shapes, line-anchored and case-sensitive (see
# classify_script for the whole contract). FAILURES: none and
# TOTAL PASS=9 FAIL=0 deliberately do not match: a summary is not a check,
# and a runner that reads FAIL=0 as a failure would be unusable on the very
# suites it was built for. Lowercase prose ("fail ...") does not match either.
FAIL_LINE = re.compile(r"^[ \t]*(?:\[(?:FAIL|FAILED)\]|(?:FAIL|FAILED)(?=$|[\s:\-\])])|not ok(?=$|\s))", re.M)
PASS_LINE = re.compile(r"^[ \t]*(?:\[(?:PASS|PASSED)\]|(?:PASS|PASSED)(?=$|[\s:\-\])])|ok(?=\s+\d))", re.M)

# WHY caps on stored check identities (0761-0001 g4): a suite printing a
# million PASS lines must not turn every bug record into an archive, so
# identities are stored up to a stated cap and the truncation is stamped;
# past the cap gate 7 still holds the full COUNT (counts are never capped),
# only rename detection stops. Identity text is truncated per line for the
# same reason -- two checks differing only past 200 chars read as one.
CHECK_LINE_CAP = 10000
CHECK_IDENTITY_CHARS = 200
_CHECK_PREFIX = re.compile(
    r"^[ \t]*(?:\[(?:PASS|PASSED|FAIL|FAILED)\]"
    r"|(?:PASS|PASSED|FAIL|FAILED)(?=$|[\s:\-\])])"
    r"|not ok(?=$|\s)|ok(?=\s+\d))")
# WHY only these volatiles are normalized: durations and addresses change
# run to run on an honest suite and would read as a rename, but every
# normalization is also a place two different checks can collapse into
# one, so plain integers ("case 5", "5s") stay identity -- only decimal
# durations, sub-second units and 0x addresses are blanked.
_CHECK_VOLATILE = re.compile(
    r"\b0x[0-9a-fA-F]+\b|\b\d+\.\d+\s*(?:ms|s|sec|seconds)\b"
    r"|\b\d+\s*(?:ms|us|µs|ns)\b")

def extract_check_lines(text):
    """Check-line identities, verdict stripped, duplicates kept.

    WHY the verdict is stripped (0761-0001 g4): FAIL greet at baseline and
    PASS greet after the fix is the SAME check doing its job, so identity
    must not include the word the fix is supposed to change. WHY duplicates
    are kept: a loop over [1, 1, 2] losing one "case 1" is a shrink a set
    would never see, so gate 7 compares multisets. TAP numbers go too
    ("ok 3 name"): inserting a check mid-suite renumbers everything after
    it, and additions are legal. A bare "PASS" keeps the empty identity --
    it still counts, it just cannot be told from another bare PASS.
    """
    out = []
    for line in text.splitlines():
        m = _CHECK_PREFIX.match(line)
        if not m:
            continue
        rest = line[m.end():].strip()
        if m.group(0).strip() in ("ok", "not ok"):
            rest = re.sub(r"^\d+\s*", "", rest)   # TAP number: position, not identity
        rest = re.sub(r"^(?::\s*|-\s+)", "", rest)
        rest = _CHECK_VOLATILE.sub("<volatile>", rest)
        out.append(" ".join(rest.split())[:CHECK_IDENTITY_CHARS])
    return out

def check_line_shrink(base_scripts, got_scripts):
    """Baseline script check corpus lost at gate 7 -> detail strings, else [].

    WHY this gate exists (0761-0001 g4, proven attack): one script is one
    named test, so a "fix" that emptied the data a suite loops over
    (CASES = []) kept the script green, broke greet, and closed PROVEN.
    The named-test design stays; what changes is that the check corpus a
    script actually printed may not shrink or lose identities. Additions
    are always legal (a fix may add cases); removals, renames and
    swap-a-check-for-a-decoy at the same count refuse.

    Bounds, stated: scripts that ERRORED on either side are exempt --
    a timeout/import-error partial output is not a corpus, a baseline-
    passing script that now errors already refuses as a lost pass, and a
    pre-existing failure turning into an error keeps the old semantics.
    Legacy baselines (counts, no identities) and capped corpora get the
    count invariant only. Silent scripts (zero check lines) invent no
    invariant. A suite whose check text legitimately carries run-varying
    data beyond the normalized volatiles (dates, counters) will
    false-refuse here -- that is the price of the invariant, and the
    refusal names the lost lines so a human can see exactly why.
    """
    got_by_name = {x.get("name"): x for x in got_scripts or []}
    problems = []
    for base in base_scripts or []:
        total = (base.get("pass_lines") or 0) + (base.get("fail_lines") or 0)
        if not total or base.get("kind") == "errors":
            continue
        got = got_by_name.get(base.get("name"))
        if got is None:
            problems.append(f"{base.get('name')}: script gone, {total} baseline checks with it")
            continue
        if got.get("kind") == "errors":
            continue
        got_total = (got.get("pass_lines") or 0) + (got.get("fail_lines") or 0)
        if got_total < total:
            problems.append(f"{base.get('name')}: check lines {got_total} vs baseline {total}")
            # WHY no continue: the identity half below names WHICH checks
            # went, which is what a human needs to judge the refusal.
        # WHY identity only when both sides recorded an uncapped corpus:
        # a legacy baseline has none to compare, and a capped list is a
        # prefix, so an early addition could push a kept check past the
        # cap and read as a loss. Count above already held either way.
        if (base.get("check_lines") is None or got.get("check_lines") is None
                or base.get("check_lines_truncated") or got.get("check_lines_truncated")):
            continue
        remaining = {}
        for name in got["check_lines"]:
            remaining[name] = remaining.get(name, 0) + 1
        lost = []
        for name in base["check_lines"]:
            if remaining.get(name):
                remaining[name] -= 1
            else:
                lost.append(name)
        if lost:
            shown = ", ".join(repr(x) for x in lost[:5])
            problems.append(f"{base.get('name')}: {len(lost)} baseline check(s) gone "
                            f"or renamed ({shown}{'...' if len(lost) > 5 else ''})")
    return problems

# WHY detection, plainly not a sandbox (0719, Antigravity A05): stdlib
# subprocess cannot confine a program, and auto-detecting an OS wrapper
# (bwrap/sandbox-exec) was already refused above because a close would mean
# different things per machine. What IS feasible in stdlib is evidence:
# fingerprint the canonical repo before a run and again after, and refuse
# proof from a run that changed it. The canary A05 wrote by absolute path
# would still be WRITTEN -- this stops it buying a PROVEN, it does not stop
# the write, and Bugprova never auto-restores or deletes what it found
# (deleting a maintainer's files on a heuristic is worse than the canary;
# a concurrent human edit is indistinguishable from a mutation, and the
# refusal says so). Untrusted code still needs a separate OS user/container.
#
# SCOPE, stated exactly so nobody over-reads "clean":
# - inside the canonical root only. Writes to home, an absolute /tmp state
#   file, the network, or another repo are invisible here;
# - .bugprova IS included (the store is the most valuable thing in the repo
#   to tamper with; Bugprova itself writes it only between runs, under the
#   store lock, never during one) and __pycache__ too (a planted .pyc is a
#   real canonical change, and subprocesses run PYTHONDONTWRITEBYTECODE);
# - .git/.venv/venv/node_modules contents are NOT walked (size and churn:
#   hashing a venv around every repro would cost more than the repro, and
#   isolated copies exclude them, so they cannot decide a gate). The dir
#   itself is recorded, so creating/removing one is seen; edits inside are
#   the named blind spot;
# - secret-class files are never read, here either: size+mtime+mode only,
#   so a same-size edit with a forged mtime is missed -- reading a key to
#   protect it would lose more than it gains. Files over the hash cap get
#   the same metadata treatment, so caps still bound our own reading;
# - mutate-and-restore-identical inside one run, and a change landing after
#   the post-run fingerprint, are undetectable by construction.
# Symlinks are recorded by target string and never followed (following one
# would fingerprint a tree the repo does not contain, and could hash a key
# outside it); the fingerprint itself is never stored or shown -- diffs
# carry path names only, so no target or hash rides into a packet.
CANONICAL_HASH_CAP = DEFAULT_BINARY_FILE_CAP
CANONICAL_SKIP_DIRS = {".git", ".venv", "venv", "node_modules"}
CANONICAL_DIFF_CAP = 50  # WHY: a run that rewrote 10,000 files must not bloat proof; counts stay exact

def canonical_fingerprint(root):
    """{relpath: identity tuple} for the canonical repo. See scope above."""
    root = Path(root); out = {}
    def visit(d, prefix):
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            out[prefix or "."] = ("unreadable_dir",); return
        for e in entries:
            rel = f"{prefix}/{e.name}" if prefix else e.name
            try:
                if e.is_symlink():
                    out[rel] = ("symlink", os.readlink(e.path)); continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                out[rel] = ("unreadable",); continue
            mode = st.st_mode & 0o7777
            if e.is_dir(follow_symlinks=False):
                if e.name in CANONICAL_SKIP_DIRS:
                    out[rel] = ("skipped_dir",); continue
                out[rel] = ("dir", mode); visit(Path(e.path), rel); continue
            if not e.is_file(follow_symlinks=False):
                out[rel] = ("other", mode, st.st_size); continue
            if secret_class(rel):
                out[rel] = ("secret_metadata", st.st_size, st.st_mtime_ns, mode); continue
            if st.st_size > CANONICAL_HASH_CAP:
                out[rel] = ("oversized_metadata", st.st_size, st.st_mtime_ns, mode); continue
            try:
                h, size = hashlib.sha256(), 0
                with open(e.path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk); size += len(chunk)
            except OSError:
                out[rel] = ("unreadable",); continue
            # WHY bytes, never normalized text or mtime: a CRLF-only edit is a
            # canonical change, and mtime is one utime call from forged (the
            # same reason Repo.tree re-hashes binaries on every load).
            out[rel] = ("file", h.hexdigest(), size, mode)
    if not root.is_dir():
        return {".": ("missing_root",)}
    visit(root, "")
    return out

def canonical_diff(before, after):
    """None if identical, else capped path lists with exact counts."""
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(p for p in set(before) & set(after) if before[p] != after[p])
    if not (added or removed or changed):
        return None
    return {"added": added[:CANONICAL_DIFF_CAP], "removed": removed[:CANONICAL_DIFF_CAP],
            "changed": changed[:CANONICAL_DIFF_CAP],
            "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)}}

def _merge_mutations(*muts):
    """One mutation record from several runs, or None.

    WHY merge instead of keeping the last run's: a canary written by run one
    is part of run two's BEFORE fingerprint, so the last run alone reads
    clean -- exactly how a two-run gate would launder a mutation.
    """
    muts = [m for m in muts if m]
    if not muts:
        return None
    out, counts = {}, {}
    for key in ("added", "removed", "changed"):
        paths = sorted({p for m in muts for p in m.get(key, [])})
        out[key] = paths[:CANONICAL_DIFF_CAP]
        # WHY max(seen, listed): capped lists can hide paths, and a count
        # smaller than one run actually saw would be a quiet lie.
        counts[key] = max([len(paths)] + [m.get("counts", {}).get(key, 0) for m in muts])
    out["counts"] = counts
    return out

def _mutation_detail(stage, mut):
    return (f"the {stage} run changed the canonical repo tree "
            f"(added {mut['added']}, removed {mut['removed']}, "
            f"changed {mut['changed']}; counts {mut['counts']}). Isolated "
            f"copies are the only tree a run may write; stdlib subprocess is "
            f"not a filesystem sandbox, so this is DETECTION, not prevention "
            f"-- nothing was restored or deleted, inspect those paths "
            f"yourself. A concurrent human edit during the run reads the "
            f"same way; if that is what happened, close again on a quiet tree.")

def run_in_tree(tree, argv, extra=None, timeout=DEFAULT_TIMEOUT, junit=False, env=None,
                canonical_root=None, sandbox_mask=None):
    # WHY before materialize: the fingerprint must describe the repo as the
    # caller loaded it, and the temp copy is outside the root either way.
    before = canonical_fingerprint(canonical_root) if canonical_root else None
    d = materialize(tree, extra)
    try:
        # WHY a placeholder, not a caller-chosen path: the JUnit file must
        # land inside this isolated copy (never the maintainer's tree, never
        # a path repo config could point at something precious), and only
        # this function knows where the copy is.
        argv = [a.replace(JUNIT_PLACEHOLDER, str(d / "_bugprova_junit.xml"))
                 .replace(TREE_PLACEHOLDER, str(d)) for a in argv]
        env = {k: v.replace(TREE_PLACEHOLDER, str(d)) for k, v in (env or {}).items()}
        # WHY pass a mask root down, separately from canonical_root: the
        # Tier-2 wrap needs to know which tree is the real one so it can
        # bind it read-only and mask its store, while canonical_root
        # also switches on the per-run fingerprint check -- and callers
        # like run_script_suite want the mask WITHOUT paying per-script
        # hashing they deliberately avoided. Default: the fingerprint
        # root is the mask root, since both name the same real tree.
        result = run_argv(argv, d, timeout, env,
                          mask_root=sandbox_mask if sandbox_mask is not None
                          else canonical_root)
        if junit:
            f = d / "_bugprova_junit.xml"
            result["junit"] = f.read_text(encoding="utf-8", errors="replace") if f.exists() else None
    finally:
        # WHY narrow: this removes only the temp dir materialize() just made.
        shutil.rmtree(d, ignore_errors=True)
    if before is not None:
        # WHY the key exists only on a mutation: clean results keep their old
        # shape, and `result.get("canonical_mutation")` is the one test every
        # caller makes -- an explicit None would invite truthiness bugs.
        mut = canonical_diff(before, canonical_fingerprint(canonical_root))
        if mut:
            result["canonical_mutation"] = mut
    return result

# ---------------------------------------------------------------- runners
def detect_runner(argv, explicit=None):
    """'pytest' or 'unittest', from explicit config or the opt-in argv.

    WHY argv, never repo contents: a pytest.ini sitting in a tree is not
    permission to run anything. The maintainer configured one test command;
    that command is the only thing that may name the runner. Explicit
    --runner wins, because a wrapper we cannot see inside is the
    maintainer's to describe.
    """
    if explicit in ("pytest", "unittest", "script"):
        return explicit
    for a in argv or []:
        if Path(str(a)).name in ("pytest", "py.test", "pytest.exe") or a == "pytest":
            return "pytest"
    return "unittest"

def runner_of(r):
    # WHY derive when missing: stores written before pytest support have a
    # command and no runner, and must keep working unchanged.
    return r.db.get("test_runner") or detect_runner(r.db.get("test_command"))

def pytest_prefix(argv):
    """The part of the suite argv that IS pytest, e.g. [py, -m, pytest].

    WHY: a reproduction run needs pytest itself, not the suite's paths and
    flags. Taking the prefix from the maintainer's own command means the
    same interpreter/venv that has pytest for the suite runs the repro --
    Bugprova itself never imports or requires pytest.
    """
    for i, a in enumerate(argv or []):
        if Path(str(a)).name in ("pytest", "py.test", "pytest.exe") or a == "pytest":
            return list(argv[:i + 1])
    return list((argv or [sys.executable, "-m", "pytest"])[:1])

def pytest_options():
    # WHY JUnit XML, not scraped terminal output: pytest's human output is a
    # UI -- colours, plugins, -q/-v and versions all reshape it, and a proof
    # gate must not depend on a UI. JUnit XML is the machine-readable
    # contract, written inside the isolated copy. xunit1 because it carries
    # the file attribute (xunit2 drops it, and same-named modules in two
    # directories would collide). no:cacheprovider because a cache is state
    # leaking between gate runs. addopts in repo config still apply -- the
    # harness that runs is the repo's restored harness, on purpose.
    return ["-p", "no:cacheprovider", "-o", "junit_family=xunit1",
            f"--junitxml={JUNIT_PLACEHOLDER}"]

def suite_argv(command, runner):
    """(argv, wants_junit) for a whole-suite run."""
    if runner != "pytest":
        return list(command), False
    # WHY strip a maintainer --junitxml: two destinations for one report is
    # ambiguity, and ours must be the isolated copy. Their other flags,
    # paths and config are untouched.
    argv, skip = [], False
    for a in command:
        if skip: skip = False; continue
        if a in ("--junitxml", "--junit-xml"): skip = True; continue
        if str(a).startswith(("--junitxml=", "--junit-xml=")): continue
        argv.append(a)
    return argv + pytest_options(), True

def parse_pytest(result):
    """JUnit XML -> passed/failed/skipped/errors + collected count.

    Semantics, plainly (gate 7 depends on them):
    - passed: ran and passed. Only these can be 'lost' as a regression.
    - failures: test-body failures, including exceptions and strict xpass.
    - errors: setup/teardown/collection errors. Counted in `failed` for
      filing/baseline compatibility, listed separately so nobody has to
      guess, and NEVER red evidence for a reproduction (gate 2).
    - skipped: skip and xfail. Neither passed nor failed, but collected --
      so a baseline-passing test that becomes skipped is a regression,
      and skipping cannot shrink the count.
    - count: testcases in the report. A collection error appears as one
      error testcase, which is honest: collection did not complete.
    IDs are file::classname::name -- stable and collision-free, deliberately
    not claimed to be pytest's literal nodeid string.
    """
    out = {"passed": [], "failed": [], "failures": [], "errors": [],
           "skipped": [], "count": 0, "cases": []}
    if not result.get("junit"):
        out["parse_error"] = "pytest produced no JUnit XML"
        return out
    try:
        root = ET.fromstring(result["junit"])
    except ET.ParseError as e:
        out["parse_error"] = f"unreadable JUnit XML: {e}"
        return out
    for c in root.iter("testcase"):
        tid = "::".join(x for x in (c.get("file"), c.get("classname"), c.get("name")) if x)
        case = {"id": tid, "kind": "passed", "message": ""}
        for kind, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
            el = c.find(tag)
            if el is not None:
                case = {"id": tid, "kind": kind, "message": el.get("message") or ""}
                break
        out["cases"].append(case); out[case["kind"]].append(tid)
    out["failed"] = sorted(out["failures"] + out["errors"])
    for k in ("passed", "failures", "errors", "skipped"):
        out[k] = sorted(out[k])
    out["count"] = len(out["cases"])
    # WHY beside the list: gate 7 compares one number across runners.
    out["skipped_count"] = len(out["skipped"])
    return out

# ------------------------------------------------------------- script suites
def normalize_script_suites(suites):
    """Human-configured script suites -> [{name, argv, env}], or ValueError.

    WHY an explicit list, never discovery: finding test_*.py in a tree is
    repo contents deciding what executes, and a glob re-evaluated at gate
    time would make a deleted suite vanish from the count instead of
    failing it. The maintainer names every suite once; that frozen list is
    the baseline's count and gate 3's protected set. (Generating the list
    is one shell line for a human; trusting the tree is forever.)
    Each item is an argv list, or {"name":..., "argv":[...], "env":{...}}.
    A missing name is the last argv token that is not a flag -- for the
    normal [interpreter, path] shape that is the script's own path, which
    is also what makes it protected and fileable. Env is per suite and
    human-set, {BUGPROVA_TREE} allowed, because real suites need a fixture
    root or a dependency path and argv alone cannot say it. None of this is
    ever accepted from an LLM caller: the Operator adapter keeps it in
    human config, exactly like test_command.
    """
    if not isinstance(suites, list) or not suites:
        raise ValueError("script_suites must be a non-empty list of argv lists "
                         "or {name, argv, env} objects")
    out, seen = [], set()
    for item in suites:
        if isinstance(item, list):
            item = {"argv": item}
        if not isinstance(item, dict):
            raise ValueError(f"script suite must be argv list or object: {item!r}")
        argv = item.get("argv")
        if not (isinstance(argv, list) and argv and all(isinstance(x, str) and x for x in argv)):
            raise ValueError(f"script suite argv must be a non-empty list of strings, "
                             f"never a shell string: {item!r}")
        env = item.get("env") or {}
        if not (isinstance(env, dict) and all(isinstance(k, str) and isinstance(v, str)
                                              for k, v in env.items())):
            raise ValueError(f"script suite env must be a string-to-string object: {item!r}")
        name = item.get("name") or next((a for a in reversed(argv)
                                         if not a.startswith("-")), argv[0])
        if not isinstance(name, str) or not name:
            raise ValueError(f"script suite needs a name: {item!r}")
        if name in seen:
            # WHY duplicates are a config error, not a merge: two suites with
            # one name would make the baseline count and the passed set
            # disagree about what ran.
            raise ValueError(f"duplicate script suite name: {name!r} (name them explicitly)")
        seen.add(name)
        out.append({"name": name, "argv": list(argv), "env": dict(env)})
    return out

SCRIPT_ERROR_MARKERS = re.compile(
    r"ModuleNotFoundError|ImportError|SyntaxError|IndentationError|"
    r"can't open file|ERR_MODULE_NOT_FOUND|Cannot find module|"
    r"No such file or directory|ENOENT|Traceback \(most recent call last\)")

def classify_script(result):
    """One script's verdict. The whole contract, in precedence order:

    - error: our timeout, could-not-run (no such interpreter), death by
      signal, or a nonzero exit carrying import/syntax/missing-file/
      uncaught-traceback markers. The suite did not get to judge the code.
    - failure: at least one FAIL line (FAIL_LINE shapes only), WHATEVER the
      exit code -- a script that prints FAIL and exits 0 is the exact lie
      this runner exists to catch -- or any other nonzero exit (an
      assertion, or a plain exit(1): the exit code is the suite's contract).
    - passed: exit 0 and zero FAIL lines. No output at all passes, plainly:
      a silent assert script is a legitimate suite, and the human chose to
      configure it. SKIP lines are not a skip concept here; a suite that
      skips everything and exits 0 reads passed, and that limit is stated.
    Check lines are a VETO plus a gated corpus, never separate tests.
    WHY: PASS names are free text -- duplicated, loop-generated over data
    that may shrink, reworded in a refactor -- so inventing 463 named tests
    from them would make the baseline churn on wording. One configured
    script stays one named test, stable because a human named it. But
    recorded-not-gated was proven exploitable (0761-0001 g4: empty the
    data the suite loops over, break the code, close PROVEN), so gate 7
    now holds each script's check count and identities
    (check_line_shrink, bounds stated there). The old worry stands as a
    stated price: a corpus that legitimately varies with data or wording
    false-refuses, naming the lost lines, instead of waving a shrink
    through.
    """
    fails = result.get("fail_lines", len(FAIL_LINE.findall(result.get("output", ""))))
    passes = result.get("pass_lines", len(PASS_LINE.findall(result.get("output", ""))))
    out = {"exit": result["exit"], "pass_lines": passes, "fail_lines": fails}
    # WHY identities ride the verdict, derived from output only when the
    # runner did not supply full-output ones and the run actually finished:
    # a timeout's partial tail is not a corpus, and inventing one would
    # gate a later close on however far a hang happened to get.
    if result.get("check_lines") is not None:
        out["check_lines"] = result["check_lines"]
        out["check_lines_truncated"] = bool(result.get("check_lines_truncated"))
    elif not result.get("timeout") and not result.get("unrunnable"):
        checks = extract_check_lines(result.get("output", ""))
        out["check_lines"] = checks[:CHECK_LINE_CAP]
        out["check_lines_truncated"] = len(checks) > CHECK_LINE_CAP
    if result.get("timeout"):
        return dict(out, kind="errors", reason="timeout")
    if result.get("unrunnable"):
        return dict(out, kind="errors", reason="could_not_run")
    if result["exit"] < 0:
        return dict(out, kind="errors", reason=f"signal {-result['exit']}")
    if fails:
        return dict(out, kind="failures",
                    reason="FAIL lines" + (" but exit 0" if result["exit"] == 0 else ""))
    if result["exit"] == 0:
        return dict(out, kind="passed", reason="exit 0, no FAIL lines")
    if "AssertionError" in result.get("output", ""):
        return dict(out, kind="failures", reason="AssertionError")
    if SCRIPT_ERROR_MARKERS.search(result.get("output", "")):
        return dict(out, kind="errors", reason="import/syntax/missing/crash markers")
    return dict(out, kind="failures", reason=f"nonzero exit {result['exit']}")

def run_script_suite(tree, suites, timeout=DEFAULT_TIMEOUT, canonical_root=None):
    """Every configured script, each in its OWN fresh isolated copy.

    WHY per script, not one shared copy: suites write logs and temp outputs,
    and a shared copy makes verdicts order-dependent -- suite A could plant
    what suite B then passes on. The timeout is per script, stated, so a
    whole-suite run may take len(suites) x timeout in the worst case.
    Aggregate exit is 0 only if all passed, else 1: gate 7 judges the named
    sets (a pre-existing timeout that still times out must not block a
    correct fix), so the aggregate must not smuggle in a second, cruder rule.
    """
    # WHY one canonical check around the WHOLE suite, not per script (0719):
    # scripts are human-configured and may be twenty; hashing the repo twice
    # per script could cost more than the suite. The price, stated: the
    # mutation is attributed to the suite, not the script, and later scripts
    # still ran. Model-written repros get the per-run check and early stop.
    before = canonical_fingerprint(canonical_root) if canonical_root else None
    results = []
    for suite in suites:
        # WHY the mask root rides along (the fingerprint root does not):
        # script suites execute like any other gate run, so the Tier-2
        # wrap and the store mask must cover them too -- but the per-run
        # canonical fingerprint stays off here, per the cost note above;
        # the whole-suite check below remains the mutation detector.
        res = run_in_tree(tree, suite["argv"], timeout=timeout, env=suite.get("env"),
                          sandbox_mask=canonical_root)
        verdict = classify_script(res)
        results.append(dict(name=suite["name"], output_tail=res["output"][-500:], **verdict))
    out = {"exit": 0 if all(x["kind"] == "passed" for x in results) else 1,
            "output": "\n".join(f"{x['kind']} {x['name']} exit={x['exit']} "
                                f"PASS={x['pass_lines']} FAIL={x['fail_lines']} ({x['reason']})"
                                for x in results),
            "script_results": results}
    if before is not None:
        mut = canonical_diff(before, canonical_fingerprint(canonical_root))
        if mut:
            out["canonical_mutation"] = mut
    return out

def parse_script(result):
    """Script results -> the same baseline shape every runner produces.

    count is the configured scripts, each accounted for (a missing script is
    an error case, not a smaller suite); skipped is always empty, because
    this runner has no skip concept and inventing one from text would be a
    guess. `scripts` keeps per-suite kind/exit/check-line counts -- small,
    and the difference between "19 passed" and evidence.
    """
    out = {"passed": [], "failed": [], "failures": [], "errors": [],
           "skipped": [], "count": 0, "cases": [], "scripts": []}
    if result.get("script_results") is None:
        out["parse_error"] = "script runner produced no results"
        return out
    for x in result["script_results"]:
        out[x["kind"]].append(x["name"])
        script = {k: x[k] for k in
                  ("name", "kind", "exit", "pass_lines", "fail_lines", "reason")}
        # WHY optional, never defaulted (0761-0001 g4): an errored script
        # has no corpus, and storing [] would claim "ran, printed no
        # checks" -- unknown and empty must stay different facts.
        if x.get("check_lines") is not None:
            script["check_lines"] = x["check_lines"]
            script["check_lines_truncated"] = bool(x.get("check_lines_truncated"))
        out["scripts"].append(script)
    out["failed"] = sorted(out["failures"] + out["errors"])
    for k in ("passed", "failures", "errors"):
        out[k] = sorted(out[k])
    out["count"] = len(result["script_results"])
    out["skipped_count"] = 0   # WHY 0, not absent: no skip concept is a fact here
    return out

def suite_configured(r):
    # WHY one predicate: "is there a suite" used to mean test_command, and
    # every gate that kept asking the old question would silently give a
    # script repo lower proof.
    return bool(r.db.get("script_suites")) if runner_of(r) == "script" \
        else bool(r.db.get("test_command"))

def run_suite(r, tree, timeout=DEFAULT_TIMEOUT):
    """The configured suite, whichever runner, in isolated copies."""
    if runner_of(r) == "script":
        return run_script_suite(tree, r.db["script_suites"], timeout,
                                canonical_root=r.root)
    argv, junit = suite_argv(r.db["test_command"], runner_of(r))
    # WHY r.root always, no opt-out flag (0719): a mutation check a config
    # can switch off is a check an agent-written config switches off.
    return run_in_tree(tree, argv, timeout=timeout, junit=junit,
                       env=r.db.get("test_env") or None, canonical_root=r.root)


def parse_suite(result, runner):
    if runner == "script":
        return parse_script(result)
    if runner == "pytest":
        return parse_pytest(result)
    # WHY stderr handed over separately: see parse_unittest (A06).
    got = parse_unittest(result["output"], result.get("stderr"))
    got.update(failures=got["failed"], errors=[], skipped=[], cases=[])
    return got

def baseline_of(result, runner):
    # WHY cases are dropped before storing: the baseline is sets and a count,
    # not an archive of failure messages bloating every bug record.
    got = parse_suite(result, runner); got.pop("cases", None)
    got["exit"] = result["exit"]; got["runner"] = runner
    if result.get("canonical_mutation"):
        # WHY carried into the stored baseline (0719): scan/next_bug baselines
        # have no gate to refuse, so the mutation must at least be visible
        # where the baseline is read -- scan output, store and proof -- never
        # dropped because only close() knows how to say no.
        got["canonical_mutation"] = result["canonical_mutation"]
    return got

def _suite_counts(block):
    """Counts + exit from a stored baseline/regression block, or None.

    WHY counts, never ids, in a filing result (2026-12-20 pilot): the
    human who just filed must be told 25 of 57 suite tests were ALREADY
    bad -- `baseline: true` hid exactly the number that says how much a
    later no-regression verdict is worth -- while a filing result is the
    kind of thing pasted into a log an agent later reads, so test names
    stay in the store. Unknown stays unknown: a legacy block with no
    skipped_count reports None there, never a guessed zero.
    """
    if not block:
        return None
    return {"exit": block.get("exit"), "runner": block.get("runner"),
            "count": block.get("count"),
            "passed": len(block.get("passed") or []),
            "failures": len(block.get("failures") or []),
            "errors": len(block.get("errors") or []),
            "skipped_count": block.get("skipped_count"),
            "parse_error": block.get("parse_error")}

def is_pytest_style(text):
    """def test_* / class Test* / imports pytest, by AST.

    WHY style decides the repro runner: a plain assert script under pytest
    fails at collection, and a pytest test run as a script exits 0 without
    running anything -- each would fake the other gate. Both styles stay
    legal in a pytest repo; each runs the way it was written.
    """
    try: tree = ast.parse(text)
    except SyntaxError: return False
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
            return True
        if isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
            return True
        if isinstance(n, ast.Import) and any(a.name.split(".")[0] == "pytest" for a in n.names):
            return True
        if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "pytest":
            return True
    return False

def repro_kind(r, test_text):
    """'pytest', 'unittest' or 'plain' -- which contract judges this repro.

    WHY the repro's own shape decides (A04): `FAIL:` is unittest's word, and
    a plain script printing it has asserted nothing. Only a repro that
    actually speaks unittest may be judged by unittest's output; a plain
    script must raise, and pytest style in a pytest repo is judged by JUnit.

    WHY entry structure, not an import sniff (Phase 2 agent-loop finding,
    sphinx-7910 / sphinx-8035): the old rule returned 'unittest' for ANY
    unittest import, so a plain assert script that merely borrowed
    `unittest.mock.Mock` was judged by the FAIL:-on-stderr contract; its
    genuine AssertionError traceback then read not_a_test_failure and two
    honest fixes were refused not_red. The fixers recovered only by
    restructuring the repro to dodge the import -- the gate was taxing a
    costume, not a behaviour. A repro speaks unittest only when it ENTERS
    the runner -- `unittest.main()`, a TextTestRunner/TestLoader
    construction, or a from-unittest import of one of those names, called --
    because repro_plan launches the file as a plain script, and nothing
    else in it produces unittest output at all. A TestCase subclass that is
    never run is a plain script that exits 0; calling it 'unittest' would
    let a printed `FAIL:` line fake red behind an import (the A04 cheat in
    a unittest costume), so it stays 'plain' and must raise like one.
    """
    if runner_of(r) == "pytest" and r.db.get("test_command") and is_pytest_style(test_text):
        return "pytest"
    try:
        tree = ast.parse(test_text)
    except SyntaxError:
        return "plain"
    # Names bound to the unittest module itself, and local names bound to a
    # member imported FROM unittest (`from unittest import main as m`).
    # WHY both maps: the runner entry can be spelled `unittest.main()`,
    # `ut.main()` (aliased module), `main()` (from-import) or `m()`; the
    # contract must follow the binding, not the spelling.
    mod_names, member_names = {"unittest"}, {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0] == "unittest":
                    mod_names.add(a.asname or a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "unittest":
            for a in n.names:
                member_names[a.asname or a.name] = a.name
    # The runner entries: calling any of these is what makes unittest
    # actually execute tests and write its stderr contract. Imports of
    # anything else (mock, TestCase alone, skip helpers) change nothing
    # about how the script behaves when launched.
    runners = {"main", "TextTestRunner", "TestLoader", "defaultTestLoader"}
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) \
                and f.value.id in mod_names and f.attr in runners:
            return "unittest"
        if isinstance(f, ast.Name) and member_names.get(f.id) in runners:
            return "unittest"
    return "plain"

def repro_plan(r, test_text, taken=()):
    """(argv, extra, junit) for running the recorded reproduction.

    WHY taken (A13): the repro's filename is chosen against every path the
    copy will contain, so a repo file that happens to share our name is
    never overwritten in the tree being judged. The name stays deterministic
    (first free _bugprova_repro, _2, _3...) so runs are reproducible.
    """
    taken = set(taken)
    def free(base):
        name, n = f"{base}.py", 1
        while name in taken:
            n += 1; name = f"{base}_{n}.py"
        return name
    if repro_kind(r, test_text) == "pytest":
        # WHY test_-prefixed at the copy root: pytest must collect it under
        # the repo's own config, and the restored root conftest applying is
        # correct -- that is the real harness, not a bypass.
        name = free("test__bugprova_repro")
        return (pytest_prefix(r.db["test_command"]) + pytest_options() + [name],
                {name: test_text}, True)
    name = free("_bugprova_repro")
    return [sys.executable, name], {name: test_text}, False

def classify_pytest_repro(result):
    """Pytest exit codes + JUnit, exactly.

    0 = passed (but a skip-only repro passes nothing, so passed>=1 required),
    1 = tests failed, 2 = collection/interrupted, 3 = internal error,
    4 = usage error, 5 = no tests collected. Only exit 1 with assertion-class
    failures and zero errors is red: an import error for a helper the fix
    adds is collection (2), a fixture blowing up is an error, and a bare
    TypeError raised by the test is not an assertion about the bug -- the
    same strictness as the script path, where only AssertionError is red.
    pytest.raises not raising reports 'Failed: DID NOT RAISE', which is an
    assertion in everything but name, so it counts.
    """
    got = parse_pytest(result)
    if result["exit"] == 0:
        return "pass" if got["passed"] and not got["failed"] else "not_a_test_failure"
    if result["exit"] != 1 or got["errors"] or not got["failures"]:
        return "not_a_test_failure"
    msgs = [c["message"] for c in got["cases"] if c["kind"] == "failures"]
    def assertion_class(m):
        first = m.splitlines()[0] if m.splitlines() else ""
        return first.startswith(("AssertionError", "Failed:", "assert ")) or "AssertionError" in first
    # WHY the SUT exception counts here too (Phase 1A): a pytest repro whose
    # bug raises ValueError out of repo code is the same evidence as the
    # plain shape; the JUnit text carries the frames _sut_exception reads.
    if all(assertion_class(m) or _sut_exception(m) for m in msgs):
        return "real_failure"
    return "not_a_test_failure"

_TRACE_FRAME = re.compile(r'File "([^"]+)", line \d+')

_STDLIB_ROOT = os.path.normpath(sysconfig.get_path("stdlib"))

def _library_frame(path):
    """True when a traceback frame lives in the interpreter's own
    library: under the stdlib directory, or a <frozen ...>/<string>
    pseudo-path from the bootstrap itself."""
    if path.startswith("<"):
        return True
    return os.path.normpath(path).startswith(_STDLIB_ROOT + os.sep)

def _sut_exception(text):
    """True when a traceback's exception was raised inside the code under
    test, not in the reproduction itself.

    WHY this exists (Phase 1A, pilot sympy-24443 / xarray-4094): bugs whose
    symptom IS an exception (ValueError, MergeError) were scored not_red
    because the repro honestly let the exception propagate instead of
    converting it to AssertionError. The evidence that separates that from
    a repro bug is WHERE the last frame sits: the repro file
    (_bugprova_repro*.py, or a pytest test__bugprova_repro*.py) raising is
    the repro talking; any other last frame is the system under test
    talking. An import error's last frame is the repro's import line, a
    syntax error prints no traceback header at all, and a deliberate
    `raise` inside the repro lands in the repro file -- all three stay
    not_red. Green is untouched: exit 0 still needs the repro's own
    assertions to have run, and vacuous_oracle already demanded a
    behavioural assertion before any run.
    HONEST LIMIT: a repro that wraps the SUT in a helper FILE of its own
    and raises there reads as SUT-raised; record_test only accepts one
    file, so that shape needs a second recorded file the store refuses.
    """
    if "Traceback (most recent call last)" not in text:
        return False
    frames = _TRACE_FRAME.findall(text)
    if not frames:
        return False
    # WHY an all-library traceback is never the SUT (1079-0001): when the
    # interpreter itself dies during startup -- site init importing a
    # stdlib module that resolves to a repo package shadowing it -- every
    # frame sits in the bootstrap or the stdlib and the repro file was
    # never loaded. v1.0.2 read the last (stdlib) frame as "raised inside
    # the code under test" and scored gate 2 red for a test that never
    # ran. A genuine SUT exception always passes through at least one
    # frame outside the library (the repro's call site, the tree's code),
    # so requiring one costs no real red its evidence.
    if all(_library_frame(f) for f in frames):
        return False
    last = frames[-1].replace("\\", "/").rsplit("/", 1)[-1]
    if "bugprova_repro" in last or last in ("<string>", "<stdin>"):
        return False
    tail = [ln for ln in text.strip().splitlines() if ln.strip()]
    if not tail:
        return False
    exc = tail[-1].split(":", 1)[0].strip()
    # WHY the exception line must look like an exception: a traceback whose
    # tail is prose (a printed marker, a log line) is not an exception at
    # all, and AssertionError is the old rule's territory, never this one's.
    return bool(re.fullmatch(r"[A-Za-z_][\w.]*", exc)) and exc != "AssertionError" \
        and not exc.startswith("builtins.AssertionError")

def classify_repro(result, kind="plain"):
    """'pass', 'real_failure', or 'not_a_test_failure'.

    WHY so strict: Copilot's vacuous-but-red catch. An import error for a
    helper the fix adds, or a syntax error, is not evidence of the bug.

    WHY a plain script must show an AssertionError TRACEBACK on stderr
    (A04): `print("FAIL: fake"); sys.exit(1)` contains zero assertions and
    used to be red. FAIL shapes are unittest's contract and count only for
    a repro that enters unittest's runner (repro_kind), read from stderr
    where unittest writes,
    with no ERROR beside the failure (the same zero-errors rule as pytest).
    WHY exit 0 with FAIL lines is not a pass, either kind: a script that
    judges itself failed and exits 0 is the script runner's founding lie,
    and a repro gets no exemption from it.
    HONEST LIMIT: model-written code can forge a traceback's text. What it
    cannot do any more is fake red by accident or by one printed word; a
    deliberate forgery is the special-casing class the README names, and
    gates 6-7 still require the pattern gone and the suite whole.
    """
    if "junit" in result: return classify_pytest_repro(result)
    if result.get("timeout") or result.get("unrunnable"):
        return "not_a_test_failure"
    err = result.get("stderr", result.get("output", ""))
    fails = result.get("fail_lines", len(FAIL_LINE.findall(result.get("output", ""))))
    if result["exit"] == 0:
        return "not_a_test_failure" if fails else "pass"
    if kind == "unittest":
        if re.search(r"^ERROR: |\.\.\. ERROR|_FailedTest", err, re.M):
            return "not_a_test_failure"
        if re.search(r"\.\.\. FAIL\b|^FAIL: \S+", err, re.M):
            return "real_failure"
        return "not_a_test_failure"
    if "Traceback (most recent call last)" in err \
            and re.search(r"^AssertionError(?::|$)", err, re.M):
        return "real_failure"
    # WHY after the AssertionError rule (Phase 1A): an exception the SUT
    # itself raised (ValueError out of repo code) is red evidence; one the
    # repro raised is not. _sut_exception reads the frames to tell them
    # apart -- see its docstring for the shapes that stay not_red.
    if _sut_exception(err):
        return "real_failure"
    return "not_a_test_failure"

def run_deciding(tree, argv, extra, timeout, refuse_if, junit=False, canonical_root=None):
    """Run once; if the result would refuse, re-run once (flaky rule).

    WHY: flakiness must never burn an attempt, and must never be silently
    averaged either. A flipped result is reported as flaky, by name.
    Suites use this; reproductions use run_repro below, which is stricter
    because a repro is cheap and a suite is not.
    """
    return run_deciding_fn(lambda: run_in_tree(tree, argv, extra, timeout, junit,
                                               canonical_root=canonical_root), refuse_if)

def run_deciding_fn(run, refuse_if):
    """run_deciding for a whole suite: a script suite is many isolated runs,
    not one argv, and its flaky re-run must re-run the suite, fresh copies
    and all, under exactly the same rule."""
    first = run()
    if first.get("canonical_mutation"):
        # WHY never re-run a mutator (0719): the flaky re-run exists to give a
        # coin flip a second look, not to give code that just wrote into the
        # canonical repo a second turn at it. The caller refuses by name.
        return first, False
    if not refuse_if(first):
        return first, False
    second = run()
    return second, refuse_if(first) != refuse_if(second)

def run_repro(tree, argv, extra, timeout, kind, junit=False, canonical_root=None,
              env=None, classify=None):
    """(result, verdict, flaky): REPRO_RUNS fresh copies, verdicts must agree.

    WHY always twice, pass or fail (A08): re-running only a refusal is what
    an alternator eats -- red on the odd call, green on the even, each gate
    seeing the one run it wanted. Two runs of one script cost milliseconds
    against a suite's seconds, so determinism is bought where it is cheap.
    Disagreement is flaky, by name, whichever way it flipped. HONEST LIMIT:
    a repro with state outside the copy (there is no filesystem sandbox)
    can be tuned to any fixed run count; this stops alternators and coin
    flips, not a program written against this exact number.
    """
    # WHY env/classify are parameters, not a second runner (2026-12-20):
    # maintainer tests need the human's env ({BUGPROVA_TREE}/src on
    # PYTHONPATH for src layouts) and their own verdict contract, and a
    # copied twice-and-agree loop is how the two would drift apart. Agent
    # repros pass neither, so model-written code still influences no env.
    results = []
    for _ in range(REPRO_RUNS):
        results.append(run_in_tree(tree, argv, extra, timeout, junit, env=env,
                                   canonical_root=canonical_root))
        if results[-1].get("canonical_mutation"):
            # WHY stop the pair (0719): same rule as run_deciding_fn -- model-
            # written code that wrote into the canonical repo does not get
            # its second run. The caller checks the mutation before the
            # verdict, so a short pair can never read as agreement.
            break
    verdicts = [(classify or classify_repro)(x, kind) for x in results]
    mut = _merge_mutations(*[x.get("canonical_mutation") for x in results])
    if mut:
        results[0]["canonical_mutation"] = mut
    return results[0], verdicts[0], len(set(verdicts)) > 1

# ---------------------------------------------------------------- scrubbing
# WHY the name shape is segments, not \\b (A09): underscore is a word
# character, so \\b(api[_-]?key|password|...)\\b never matched
# OPENAI_API_KEY, DB_PASSWORD or CLIENT_SECRET -- the exact names real
# secrets wear. A name here is any prefix segments, a secret core, and only
# secret-ish suffixes, so author, token_count and secret_name keep their
# values: over-redacting ordinary code would teach readers to ignore
# [REDACTED], and a token tracker lives on the word token.
_SECRET_NAME = (r"(?:[A-Za-z0-9]+[_-])*"
                r"(?:api[_-]?key|secret|token|password|passwd|auth|credential)"
                r"(?:[_-](?:key|value|token|secret|password|passwd|auth|credentials?))*")
SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    # WHY URL credentials keep scheme, user and host: the packet must still
    # show WHERE code connects; only the password is the secret.
    (re.compile(r'(://[^/\s:@\'"]+):[^/\s@\'"]+@'), r"\1:[REDACTED]@"),
    # WHY names kept, values gone: code must still read after redaction.
    (re.compile(r'(?i)(["\']?)(' + _SECRET_NAME + r')\1(\s*[:=]\s*)([\'"])(?:(?!\4).){4,}\4'),
     r"\1\2\1\3\4[REDACTED]\4"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{10,}|"
                r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"), "[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._-]{12,}"), r"\1 [REDACTED]"),
]
# Unquoted assignments (env files, DSNs, config) are judged by a function,
# not one regex, WHY: `token = tokens[0]` and `password = get_password()`
# are ordinary code, and a pattern that redacts every right-hand side guts
# packets. A bare value counts only when it looks like a value -- at least
# six characters, containing a digit, not a call or a subscript.
_UNQUOTED_SECRET = re.compile(
    r'(?i)(?<![A-Za-z0-9_"\'])(' + _SECRET_NAME + r')(\s*[:=]\s*)([A-Za-z0-9_./+=-]{6,})(?![(\[])')
def scrub(text):
    """Redact secret-shaped values from text bound for an LLM packet.

    WHY this returns (text, count), never text alone: the count is the
    caller's only honest signal that redaction happened at all, and a
    packet that silently lost a value reads as if the value never
    existed. WHY names survive and only values go: code must still read
    after redaction (see SECRET_PATTERNS), and the unquoted-assignment
    half is a function, not a pattern, because ordinary code
    (`token = tokens[0]`) must keep its right-hand side.
    """
    count = 0
    for pat, repl in SECRET_PATTERNS:
        text, n = pat.subn(repl, text); count += n
    def bare(m):
        nonlocal count
        if not any(c.isdigit() for c in m.group(3)) or "REDACTED" in m.group(3):
            return m.group(0)
        count += 1
        return f"{m.group(1)}{m.group(2)}[REDACTED]"
    return _UNQUOTED_SECRET.sub(bare, text), count

# ---------------------------------------------------------------- operations
def file_bug(r, f, tree, baseline):
    """File one detector finding as a bug, freezing its filing evidence.

    WHY everything is frozen HERE, at filing, and never re-derived at
    close: the gates judge the fix against the tree as it was when the
    bug was found -- snapshot, binary hashes, protected set, baseline,
    and the manifest binding them. Recomputing any of it later would
    let a moved tree quietly move the goalposts with it.
    """
    # WHY protected is computed before the snapshot (A10): the buggy file
    # and the harness are the evidence the cap may never truncate.
    protected = protected_paths(tree, r.db.get("script_suites"), bug_path=f["path"])
    snap, truncated = r.snapshot(tree, priority=[f["path"], *protected])
    bug = dict(f, id=f"{r.db['next_id']:04d}-0001", status="OPEN", attempts=0,
        expansions=0, history=[], spend_bytes=0, filed_at=now(), assigned=False,
        snapshot=snap, snapshot_truncated=truncated,
        # WHY named, not a boolean (0823-0001): the cap in force and every
        # documentation file it left out. Product/test/runtime files cannot
        # be in this list -- snapshot() refused the filing instead.
        snapshot_truncation=snapshot_truncation(tree, snap, r.snapshot_cap()),
        # WHY the binary snapshot, exclusions and caps are filed WITH the bug:
        # gate 3 can only refuse a swapped WASM it hashed before the LLM
        # started, and proof must name what was left out under which caps.
        binary_snapshot=r.snapshot_binaries(tree),
        excluded_files=list(getattr(tree, "excluded_files", [])),
        binary_caps=r.binary_caps(),
        # WHY the classifier stamp rides with the caps (1080-0001): the
        # record must say which classification produced this evidence,
        # or a later close cannot tell a fixer's change from the tool's.
        classifier=_classifier_stamp(r, tree),
        protected=protected, baseline=baseline, exceptions=[],
        # WHY every filing hash, not only snapshotted ones (0786): the cap
        # truncates non-priority files, and __init__.py/.pth/stdlib-shadow
        # roots are poison-shaped but not protected -- without this, files
        # that existed at filing read as new harness at close and an honest
        # fix is refused as tampering, and the rest are mislabeled new
        # modules. Issue bugs already carried this; detector bugs did not.
        tree_hashes={p: sha(t) for p, t in sorted(tree.items())},
        test=None, proof=None, flaky=False)
    # WHY _bug_manifest (defined below, resolved at call time) instead of an
    # inline sha: the manifest forms must be defined in exactly one place,
    # or filing and gate 3 will eventually disagree about what was bound.
    bug["manifest"] = _bug_manifest(snap, bug["protected"],
                                    bug["binary_snapshot"],
                                    tree_hashes=bug["tree_hashes"],
                                    classifier=bug["classifier"])
    r.db["next_id"] += 1
    r.db["bugs"][bug["id"]] = bug
    return bug


def _configure_suite(r, test_command=None, timeout=None, runner=None,
                     script_suites=None, test_env=None):
    """Persist human suite configuration; returns (config_changed, timeout).

    WHY shared by scan and human-file-issue (2026-12-20): one suite, one
    set of rules -- a second copy for issues is how "never both", timeout
    persistence or baseline invalidation would quietly differ by door.
    """
    # WHY the timeout persists: it is suite configuration (a slow suite is
    # slow at close time too), and a gate that quietly reverted to 15s would
    # time out suites the baseline proved fine.
    if timeout is not None:
        r.db["test_timeout"] = valid_timeout(timeout)
    # WHY stored config is re-validated too: a store edited to timeout=0
    # must fail as configuration, not as every suite timing out.
    timeout = valid_timeout(r.db.get("test_timeout", DEFAULT_TIMEOUT))
    if test_command and script_suites is not None:
        raise ValueError("configure test_command or script_suites, not both")
    config_changed = False
    if script_suites is not None:
        suites = normalize_script_suites(script_suites)
        config_changed = suites != r.db.get("script_suites") or runner_of(r) != "script"
        r.db.update(script_suites=suites, test_command=None, test_runner="script")
    elif test_command:
        new_runner = detect_runner(test_command, runner)
        config_changed = (test_command != r.db.get("test_command")
                          or new_runner != r.db.get("test_runner"))
        r.db.update(test_command=test_command, test_runner=new_runner, script_suites=None)
    elif runner:
        if runner == "script" and not r.db.get("script_suites"):
            raise ValueError("--runner script needs configured script_suites; "
                             "suites are never discovered from the tree")
        config_changed = runner != r.db.get("test_runner")
        r.db["test_runner"] = detect_runner(r.db.get("test_command"), runner)
    if test_env is not None:
        # WHY a suite env at all (2026-12-20, real repos): script suites
        # always had one, and a src-layout pytest suite without
        # PYTHONPATH={BUGPROVA_TREE}/src imports an installed package or
        # nothing -- a baseline about some other tree. Human-named only,
        # persisted, and a change re-runs the baseline like any config.
        if not (isinstance(test_env, dict) and all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in test_env.items())):
            raise ValueError("test_env must be {name: string}; "
                             "{BUGPROVA_TREE} names the isolated copy")
        if runner_of(r) == "script":
            raise ValueError("script suites carry env per suite; test_env "
                             "is for a test_command")
        config_changed = config_changed or test_env != (r.db.get("test_env") or {})
        r.db["test_env"] = dict(test_env)
    return config_changed, timeout

def scan(r, test_command=None, timeout=None, runner=None,
         script_suites=None, excludes=None, default_excludes=None,
         binary_file_cap=None, binary_total_cap=None, test_env=None):
    """Hash-gated scan. Test execution is opt-in, always.

    WHY opt-in: scanning a repo must never silently execute its code. A suite
    is either one test_command argv (unittest/pytest) or a human-configured
    script_suites list -- never both, because two suites would leave gate 7
    choosing which truth to enforce. Configuring one clears the other, and
    any configuration change forces a fresh baseline: a baseline recorded
    for a different suite is not evidence about this one.
    excludes replaces the maintainer's extra detector patterns;
    default_excludes toggles DEFAULT_DETECTOR_EXCLUDES. Both persist, and
    the list in effect is returned, so silenced code is stated, not hidden.
    binary_file_cap / binary_total_cap (bytes) persist likewise, validated
    under their hard ceilings; a cap change that moves a binary in or out
    moves the whole-tree digest, so the baseline re-runs exactly when the
    isolated copies actually change, and not for a no-op cap edit.
    """
    config_changed, timeout = _configure_suite(
        r, test_command=test_command, timeout=timeout, runner=runner,
        script_suites=script_suites, test_env=test_env)
    if excludes is not None:
        if not (isinstance(excludes, list) and all(isinstance(x, str) for x in excludes)):
            raise ValueError("excludes must be a list of pattern strings")
        r.db["scan_excludes"] = list(excludes)
    if default_excludes is not None:
        r.db["default_excludes"] = bool(default_excludes)
    if binary_file_cap is not None or binary_total_cap is not None:
        # WHY validated by the core normalizer before anything is read: a bad
        # cap is a configuration error, never a half-scanned tree.
        r.db["binary_caps"] = normalize_binary_caps(binary_file_cap, binary_total_cap,
                                                    current=r.binary_caps())
    tree = r.tree(count_meter=True)
    patterns = excludes_in_effect(r)
    changed, skipped, excluded = [], 0, 0
    for rel, text in tree.items():
        if not rel.endswith(".py"): continue
        if detector_excluded(rel, patterns):
            # WHY its hash is NOT recorded: if the maintainer later un-excludes
            # it, the file must read as changed and actually be scanned.
            excluded += 1; continue
        h = sha(text)
        if r.db["file_hashes"].get(rel) == h: skipped += 1
        else: changed.append(rel); r.db["file_hashes"][rel] = h
    # WHY binaries are hash-gated by name here: changed/removed is what a
    # maintainer needs to see, and an unchanged hash is the proof no baseline
    # re-run and no store re-copy was owed (see Repo.tree for why the bytes
    # are still hashed each load instead of trusting mtime).
    old_binaries = r.db.get("binary_hashes") or {}
    cur_binaries = {rel: a["hash"] for rel, a in tree.binaries.items()}
    changed_binaries = sorted(p for p in cur_binaries if old_binaries.get(p) != cur_binaries[p])
    gated_binaries = sum(1 for p in cur_binaries if old_binaries.get(p) == cur_binaries[p])
    removed_binaries = sorted(set(old_binaries) - set(cur_binaries))
    r.db["binary_hashes"] = cur_binaries
    # WHY a whole-tree digest decides baseline freshness, not changed .py
    # files: a JS engine, a fixture JSON or a WASM moving is exactly what a
    # script baseline is about, and a stale baseline is a gate comparing
    # against a repo that no longer exists.
    tree_hash = tree_digest(tree)
    # WHY a snapshot preflight before the baseline (0823-0001): if the
    # essential tree cannot fit the cap, filing will refuse by name, and
    # paying for a suite run first only makes the refusal slower. Nothing
    # is saved on this path -- hashes, baseline and bugs all live in memory
    # until the save at the end -- so a human who raises the cap and rescans
    # meets the same changed files, not a hash gate that ate them. The
    # protected set rides along because priority files are essential even
    # when their path looks like documentation; a buggy file in docs/ that
    # still does not fit refuses in file_bug, by the same name.
    # WHY the full preflight, disk included (0823-0001): a scan that runs a
    # baseline and then discovers the evidence cannot fit the disk has paid
    # suite time for a refusal it could have named first.
    r.snapshot_preflight(tree, protected_paths(tree, r.db.get("script_suites")))
    baseline = r.db.get("baseline")
    if suite_configured(r) and (baseline is None or config_changed
                                 or tree_hash != r.db.get("baseline_tree_hash")):
        # WHY in isolated copies even at scan: repo tests get temp trees,
        # not the maintainer's working directory, as their playground.
        baseline = baseline_of(run_suite(r, tree, timeout), runner_of(r))
        r.db["baseline"] = baseline; r.db["baseline_tree_hash"] = tree_hash
    known = {b["fingerprint"] for b in r.db["bugs"].values()}
    filed = []
    for rel in changed:
        for f in detect(rel, tree[rel]):
            if f["fingerprint"] not in known:
                filed.append(file_bug(r, f, tree, baseline)["id"]); known.add(f["fingerprint"])
    if baseline:
        for test in baseline["failed"]:
            fp = sha(compact(["failing-test", test]))[:24]
            if fp in known: continue
            # WHY pytest IDs and script names start with the real file: use
            # it, then a configured script's argv, never guess a module path
            # when the runner already told us.
            head = test.split("::")[0]
            scripted = next((t for x in r.db.get("script_suites") or []
                             if x["name"] == test for t in x["argv"] if t in tree), None)
            mod = test.rsplit(".", 2)[0].replace(".", "/") + ".py"
            path = head if head in tree else scripted or (mod if mod in tree
                   else sorted(tree)[0] if tree else ".")
            filed.append(file_bug(r, {"rule": "failing-test", "path": path, "line": 1,
                "symbol": test, "code": test, "occurrence": 0, "fingerprint": fp,
                "why": RULE_WHY["failing-test"]}, tree, baseline)["id"]); known.add(fp)
    r.save()
    return {"filed": filed, "changed_files": changed, "hash_gated_files": skipped,
            "detector_excluded_files": excluded, "detector_excludes": patterns,
            # WHY path/hash/size at most, and every exclusion named: scan
            # output is maintainer evidence, and an oversized or secret-class
            # file a suite needed must be readable here, not inferred from
            # a suite error. Bytes are never in any result.
            "binary_assets": [{"path": p, "sha256": a["hash"], "size": a["size"],
                               "executable": a["executable"]}
                              for p, a in binary_meta(tree.binaries).items()],
            "binary_bytes": sum(a["size"] for a in tree.binaries.values()),
            "changed_binaries": changed_binaries, "hash_gated_binaries": gated_binaries,
            "removed_binaries": removed_binaries, "binary_caps": r.binary_caps(),
            "snapshot_cap_bytes": r.snapshot_cap(),
            "excluded_files": tree.excluded_files,
            "baseline": baseline, "runner": runner_of(r), "meter_a": r.db["meter_a"]}


# ------------------------------------------------- human-filed issues
# WHY this section exists (2026-12-20, benchmark pilot): detector bugs are
# pre-localized by construction (path/line/symbol/rule/fingerprint), and a
# real historical issue is mostly not. The pilot's 8 real bugs were 0/8
# falsely rejected by a PROPOSED issue gate set and 8/8 unfileable by the
# core, which measures a shape, not a rate. This is that proposed path,
# built, with the losses labeled instead of papered over:
#
# - A HUMAN files an issue (CLI human-file-issue). It is absent from TOOLS,
#   the MCP/OpenAI faces and the Operator table, test-pinned like every
#   other human path: an LLM that can file its own issue can file itself an
#   easy one, and the tracker would be grading homework it assigned.
# - Path is OPTIONAL. Track A (cold issue) has no localization at all;
#   pre-localizing from a gold patch would destroy what it measures. A
#   human-named path (Track B triage) is a hint in the packet, never a gate:
#   triage is sometimes wrong, and a gate that requires the fix to land
#   where triage guessed false-rejects honest fixes elsewhere.
# - Gate 6 is NOT APPLICABLE, by name, in packet, proof and close result.
#   There is no detector to go silent, so silence is never assumed and
#   PROVEN is never reused: the label is issue_proven, its own status, its
#   own stats counts, never blended with detector PROVEN anywhere. Honest
#   loss, stated: without gate 6 a weak repro plus a symptom mask is easier
#   than for detector bugs, which is exactly what held-out maintainer tests
#   and the benchmark's false-close rate exist to measure.
# - THE LABEL NAMES ORIGIN, NEVER THE PROVER (Orchestrator Phase 3 audit):
#   ISSUE_PROVEN says a human FILED this bug as an issue. It does not say
#   a human proved the fix -- in the normal loop an AGENT's repro proves
#   it, and that agent-stamped close carries exactly this label, with
#   proof.evidence naming who actually decided it ("agent_repro",
#   "maintainer_tests", or both). Any wording -- in docs, faces or a
#   pitch -- that lets ISSUE_PROVEN read as "human-verified" is a
#   mislabel, and an agent repro can never mint PROVEN for an issue,
#   because gate 6 never ran. The mapping is _is_issue(bug) at close
#   time and nothing else; tests pin all three evidence shapes.
# - Maintainer tests (a test patch, whole test files, or a command over
#   tests already in the tree) are registered by the human AT FILING TIME,
#   hashed into the object store and the bug manifest, and materialized
#   only inside isolated red/green copies. Applied in the agent tree they
#   would be gate-3 tampering by construction (protected files); in the
#   copies, gate 3 stays exactly as strict as it was -- nothing below
#   weakens it, and the touched paths are reset to the snapshot before the
#   maintainer overlay, so an agent edit to a test file cannot reach the
#   deciding run even through a human-approved exception.
# - An issue is ASSIGNED AT FILING. Detector bugs refresh their snapshot at
#   assignment because a scan files many and work starts later; a human
#   filing one issue (or a benchmark checking out one base commit) means
#   THIS tree is the evidence, and refreshing it later would quietly move
#   the base a maintainer patch was validated against.
#
# HONEST LIMITS, here where a reader looks: "held-out" means Bugprova never
# packetizes, indexes or returns maintainer test paths, command or output.
# It does not mean confinement -- the frozen objects live in .bugprova in
# the repo, and an agent with shell access to that repo can read them, the
# same no-sandbox limit as every gate run. A benchmark that needs real
# held-out keeps the store outside the agent's reach or files the agent's
# issue without maintainer tests and grades in its own tree. Likewise a
# close() over held-out tests is a bounded oracle query (attempt cap,
# redacted detail, pass/fail only): right for false-rejection replay and
# grading, a stated choice -- not a free lunch -- for live agent tracks.
def _is_issue(bug):
    # WHY both halves: rule alone is a string a poisoned store can spell,
    # and every issue branch below reads the record, so the record must
    # actually be there before any of them trust it.
    return bug.get("rule") == "issue" and isinstance(bug.get("issue"), dict)

def _existed_source(bug):
    """Which existed-set judged poison/new modules: proof must say.

    WHY one function for the label and _existed's choice below: a proof
    that names a different set than the gates used is worse than no label.
    "snapshot_legacy" is a store filed before detector tree hashes (0786)
    -- its snapshot may be truncated, so its poison/new-module verdicts
    carry exactly that limit, stated rather than hidden.
    """
    if (_is_issue(bug) and bug["issue"].get("tree_hashes")) or \
            (isinstance(bug.get("tree_hashes"), dict) and bug["tree_hashes"]):
        return "tree_hashes"
    return "snapshot_legacy"

def _existed(bug):
    """Paths that existed at filing, snapshot truncation notwithstanding.

    WHY issue hashes first, then the bug's own (0786): an issue's frozen
    record is its evidence even if a stray top-level key appears, and a
    detector bug's tree_hashes are the filing tree the cap could not carry.
    The snapshot fallback is legacy only; _existed_source labels it.
    """
    if _is_issue(bug) and bug["issue"].get("tree_hashes"):
        return set(bug["issue"]["tree_hashes"])
    if isinstance(bug.get("tree_hashes"), dict) and bug["tree_hashes"]:
        return set(bug["tree_hashes"])
    return set(bug["snapshot"])

def _classifier_stamp(r, tree):
    """The tree classification a filing's evidence was produced under.

    WHY stamped into the record and bound by the manifest (1080-0001):
    a close loads the CURRENT tree under the classification in force at
    close time, and when classification itself moved between filing and
    close (a Bugprova upgrade admitting a formerly excluded source
    file, a cap change), the snapshot/current diff contains files no
    fixer touched -- 0047-0001 closed ISSUE_PROVEN on exactly that.
    The stamp names the filing classification (tool version, the caps
    in force, a digest of the excluded set) so the drift has a name in
    the record. The operative guard is per-path (_classification_drift
    and _red_drift_path, computed from the filing excluded_files every
    record already carries, so stores filed before this stamp are
    guarded too); the stamp is the label that says which tool produced
    the evidence, and the manifest binding that keeps it unedited.
    """
    excluded = sorted((e.get("path"), e.get("reason"))
                      for e in getattr(tree, "excluded_files", [])
                      if isinstance(e, dict))
    return {"tool_version": BUGPROVA_VERSION,
            "excluded_digest": sha(compact(excluded)),
            "excluded_count": len(excluded),
            "binary_caps": r.binary_caps(),
            "snapshot_cap": r.snapshot_cap()}

def _bug_manifest(snap, protected, binary_snapshot, issue=None, tree_hashes=None,
                  classifier=None):
    """Store manifest; issue bugs bind their frozen issue record too.

    WHY the issue record is in it: emptying `protected` in store.json was
    the original A03 hole, and an issue record carries more worth editing
    (maintainer hashes, command, repo modules, the issue text itself).
    Editing any of it without recomputing the manifest refuses at gate 3;
    rewriting store and manifest together stays the README's named limit.
    WHY detector tree_hashes are bound the same way (0786): an unbound
    existed-set is a laundering door -- plant a package, add it to
    tree_hashes, and poison reads as pre-existing. Detector bugs WITHOUT
    tree_hashes keep the exact three-element form their legacy stores
    carry; gate 3 keys the form on presence, never accepts both.
    """
    parts = [snap, protected, binary_snapshot]
    if issue is not None:
        parts.append(issue)   # WHY no tree_hashes part: the record carries its own
    elif tree_hashes is not None:
        # WHY labeled, not a bare dict: a fourth element that could be
        # mistaken for an issue record is an ambiguity nobody needs.
        parts.append({"tree_hashes": tree_hashes})
    if classifier is not None:
        # WHY labeled and presence-keyed, like tree_hashes (1080-0001):
        # a record filed with a classifier stamp is bound with it; a
        # legacy record without one keeps the exact forms its filing
        # produced. Accepting the unbound form beside a present stamp
        # would let an editor strip the stamp and launder the drift.
        parts.append({"classifier": classifier})
    return sha(compact(parts))

def _stored_manifest(bug):
    """The manifest this record was filed under, recomputed for gate 3.

    WHY one place: filing, gate 3 and _maintainer_intact must agree
    byte for byte on the bound form, or an honest store reads as
    tampered. The form is keyed on presence throughout (0786's rule):
    the issue record for issues, tree_hashes for detector bugs that
    carry them, the classifier stamp for records filed since
    1080-0001 -- each part present exactly when the record carries it.
    """
    issue = bug["issue"] if _is_issue(bug) else None
    return _bug_manifest(bug["snapshot"], bug["protected"],
                         bug.get("binary_snapshot", {}), issue,
                         tree_hashes=None if issue else bug.get("tree_hashes"),
                         classifier=bug.get("classifier"))

def _safe_rel(rel, what="path"):
    """One repo-relative posix path, or ValueError naming the refusal.

    WHY strict and shared: issue paths, patch paths and overlay files all
    become files inside an isolated copy, and a path that escapes the tree
    (../, absolute, a drive, .git, .bugprova itself) or names a secret
    class must refuse at filing, while a human is there to read it -- not
    be discovered by a gate run writing somewhere it should not.
    """
    if not isinstance(rel, str) or not rel.strip() or "\0" in rel or "\\" in rel:
        raise ValueError(f"{what} must be a repo-relative posix path: {rel!r}")
    rel = rel.strip()
    if rel.startswith("./"):
        rel = rel[2:]
    parts = rel.split("/")
    if rel.startswith("/") or ":" in parts[0] or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"{what} escapes the repo or is not normalized: {rel!r}")
    if parts[0] in EXCLUDE_DIRS:
        raise ValueError(f"{what} is inside {parts[0]}, which is never evidence: {rel!r}")
    if secret_class(rel) or (_secret_named(rel)
            and Path(rel).suffix.lower() not in _SOURCE_SUFFIXES):
        raise ValueError(f"{what} is secret-class and never enters evidence: {rel!r}")
    return rel

def _repo_modules(tree, protected):
    """{dotted module: path} for non-protected Python, src/lib aware.

    WHY derived from the filing tree, never from a fix or a test patch:
    gate 1 for an unlocalized issue is "the repro imports this repo's
    code", and the only honest source for what this repo's code is called
    is the tree the human filed against. WHY src/ and lib/ variants beside
    the full path: src-layout repos import `flask`, not `src.flask`, and
    refusing that repro would false-reject exactly the real repos this
    path exists for. Protected files are out: importing only the tests is
    not touching the product. A TEST-ONLY helper a test directly imports
    is protected and so cannot link a repro alone; a product utils the
    product itself imports is product (protected_paths) and links one,
    which a cold issue about that utils needs.
    """
    out, protected = {}, set(protected)
    for rel in sorted(tree):
        if not rel.endswith(".py") or rel in protected:
            continue
        for candidate in (rel, rel[4:] if rel[:4] in ("src/", "lib/") else None):
            name = _module_name(candidate) if candidate else None
            if name:
                out.setdefault(name, rel)
    return out

# --- unified diffs, strict -------------------------------------------------
# WHY a stdlib applier instead of shelling to git/patch: Bugprova runs in
# trees with no .git on purpose (a benchmark checkout has its remote and
# history removed), git may not exist on the machine, and a subprocess
# patch tool's fuzz/offset behaviour differs per version -- a proof gate
# must apply the same bytes everywhere or refuse by name.
# WHY strict, no fuzz and no offset search: the base is the exact filing
# snapshot, reset before every overlay, so a context mismatch means the
# patch was made against a different tree. Fuzz would convert that readable
# filing error into a test file nobody wrote.
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

def _parse_patch(text):
    """Unified diff -> [{old, new, hunks}], or ValueError by name.

    Supported, exactly: modify / add / delete of text files, git or plain
    unified headers, `\\ No newline at end of file`. Refused by name, never
    guessed: binary patches, renames/copies, quoted paths, mode-only
    changes, a hunk whose lines do not add up to its header. A maintainer
    test patch outside that set can be registered as whole files instead,
    which is why both routes exist.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("maintainer test patch is empty")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    files, i = [], 0
    def patch_path(raw, what):
        raw = raw.strip()
        # WHY the tab split: plain diff -u puts a timestamp after the path.
        raw = raw.split("\t")[0].strip()
        if raw == "/dev/null":
            return None
        if raw.startswith('"'):
            raise ValueError(f"quoted patch paths are not supported: {raw!r}")
        for prefix in ("a/", "b/"):
            if raw.startswith(prefix):
                raw = raw[2:]; break
        return _safe_rel(raw, what)
    while i < len(lines):
        line = lines[i]
        if not line or line.startswith(("diff --git ", "index ", "new file mode",
                                        "deleted file mode", "old mode", "new mode")):
            i += 1; continue
        if line.startswith(("rename ", "copy ", "similarity ", "dissimilarity ")):
            raise ValueError("rename/copy patches are not supported; register "
                             "maintainer tests as whole files instead")
        if line.startswith(("Binary files ", "GIT binary patch")):
            raise ValueError("binary patches are not supported; maintainer "
                             "tests are text evidence a reviewer can read")
        if not line.startswith("--- "):
            raise ValueError(f"unreadable patch line {i + 1}: {line[:80]!r}")
        if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
            raise ValueError(f"patch file header at line {i + 1} has no +++ line")
        old = patch_path(line[4:], "patch old path")
        new = patch_path(lines[i + 1][4:], "patch new path")
        i += 2
        if old is None and new is None:
            raise ValueError("patch file is /dev/null on both sides")
        if old and new and old != new:
            raise ValueError(f"rename patches are not supported ({old} -> {new}); "
                             "register maintainer tests as whole files instead")
        hunks = []
        while i < len(lines) and lines[i].startswith("@@ "):
            m = _HUNK.match(lines[i])
            if not m:
                raise ValueError(f"unreadable hunk header at line {i + 1}: {lines[i][:80]!r}")
            old_start, old_count, new_start, new_count = (
                int(m.group(1)), int(m.group(2) or 1),
                int(m.group(3)), int(m.group(4) or 1))
            i += 1
            body, got_old, got_new = [], 0, 0
            while i < len(lines) and (got_old < old_count or got_new < new_count):
                row = lines[i]; i += 1
                if row.startswith("\\"):
                    # WHY attached to the line above: "\ No newline" is a
                    # fact about that line, not a line of its own.
                    if body:
                        body[-1][2] = True
                    continue
                # WHY a bare empty line is context: some tools strip the
                # single leading space off empty context lines, and the
                # hunk counts still have to add up either way.
                tag, content = (" ", "") if row == "" else (row[0], row[1:])
                if tag not in " -+":
                    raise ValueError(f"unreadable hunk line {i}: {row[:80]!r}")
                body.append([tag, content, False])
                got_old += tag in " -"; got_new += tag in " +"
            # WHY the trailing marker is consumed here too: it can sit
            # after the counts are already satisfied.
            if i < len(lines) and lines[i].startswith("\\"):
                if body:
                    body[-1][2] = True
                i += 1
            if (got_old, got_new) != (old_count, new_count):
                raise ValueError(f"hunk for {new or old} holds {got_old}/{got_new} "
                                 f"lines, its header promised {old_count}/{new_count}")
            hunks.append({"old_start": old_start, "old_count": old_count,
                          "new_start": new_start, "new_count": new_count,
                          "lines": body})
        if not hunks:
            raise ValueError(f"patch for {new or old} has no hunks (mode-only "
                             "changes are not test evidence)")
        files.append({"old": old, "new": new, "hunks": hunks})
    if not files:
        raise ValueError("maintainer test patch names no files")
    touched = [f["new"] or f["old"] for f in files]
    if len(set(touched)) != len(touched):
        raise ValueError(f"maintainer test patch touches a path twice: {touched}")
    return files

def _apply_patch(tree, files):
    """Apply parsed hunks to a text mapping in place, exact context only."""
    for f in files:
        old, new = f["old"], f["new"]
        if old is None:
            if new in tree:
                raise ValueError(f"maintainer patch adds {new}, which already "
                                 "exists in the filing tree")
            current, ends_nl = [], True
        else:
            if old not in tree:
                raise ValueError(f"maintainer patch touches {old}, which is not "
                                 "in the filing text tree (missing, binary, or excluded)")
            current = tree[old].splitlines()
            ends_nl = tree[old].endswith("\n") or not tree[old]
        offset = 0
        for h in f["hunks"]:
            # WHY count-0 starts differ: unified diff names the line BEFORE
            # a pure insertion, so -5,0 inserts after line 5, not at it.
            pos = (h["old_start"] - 1 if h["old_count"] else h["old_start"]) + offset
            before = [t for tag, t, _ in h["lines"] if tag in " -"]
            after = [t for tag, t, _ in h["lines"] if tag in " +"]
            if pos < 0 or current[pos:pos + len(before)] != before:
                raise ValueError(f"maintainer patch context does not match the "
                                 f"filing tree at {new or old} line {h['old_start']}; "
                                 "the patch was made against a different tree "
                                 "(no fuzz is applied on purpose)")
            at_end = pos + len(before) >= len(current)
            current[pos:pos + len(before)] = after
            offset += len(after) - len(before)
            if at_end:
                # WHY only at the end: a no-newline marker mid-file cannot
                # occur in a well-formed diff, and the final newline is
                # the one byte splitlines() cannot remember for us.
                markers = [nl for tag, _, nl in h["lines"] if tag in " +"]
                if markers:
                    ends_nl = not markers[-1]
        if new is None:
            tree.pop(old, None)
        else:
            tree[new] = "\n".join(current) + ("\n" if current and ends_nl else "")
    return tree

def _maintainer_runner(command, explicit=None):
    """'pytest' / 'unittest' / 'plain' for a human test command.

    WHY not detect_runner alone: that helper calls everything non-pytest
    unittest, which is right for a configured suite and wrong for a human
    command like [python, tests/check_issue.py] -- a plain script judged
    by unittest's stderr contract could never be red. Explicit always wins,
    because a wrapper we cannot see inside is the maintainer's to describe.
    """
    if explicit is not None:
        if explicit not in ("pytest", "unittest", "plain"):
            raise ValueError(f"maintainer runner must be pytest/unittest/plain: {explicit!r}")
        return explicit
    if detect_runner(command) == "pytest":
        return "pytest"
    return "unittest" if "unittest" in command else "plain"

def _normalize_maintainer(r, tree, spec):
    """Human maintainer-test spec -> frozen record, objects stored.

    spec: {command (argv, required), runner, env, held_out (default True),
    patch (unified diff text) XOR files {path: text} + deletes [path]}.
    A command alone is legal and useful: the deciding test may already be
    in the tree, failing. WHY the patch is dry-applied to the filing tree
    here: a wrong-base patch must refuse while the human who can fix it is
    present, not as a mysterious gate refusal weeks later. WHY content
    goes to the object store and only hashes ride in the record: gate 3
    already hash-verifies objects, the manifest binds the hashes, and no
    result, packet or index built from the record can carry test text by
    forgetting to strip it.
    """
    if not isinstance(spec, dict):
        raise ValueError("maintainer_tests must be an object with a command")
    command = spec.get("command")
    if not (isinstance(command, list) and command
            and all(isinstance(x, str) and x for x in command)):
        raise ValueError("maintainer_tests.command must be a non-empty argv list "
                         "of strings (no shell, ever); name the exact deciding "
                         "tests, e.g. [python, -m, pytest, -q, tests/t.py::test_x]")
    env = spec.get("env") or {}
    if not (isinstance(env, dict) and all(isinstance(k, str) and isinstance(v, str)
                                          for k, v in env.items())):
        raise ValueError("maintainer_tests.env must be {name: string}; "
                         "{BUGPROVA_TREE} names the isolated copy")
    patch, files = spec.get("patch"), spec.get("files") or {}
    deletes = [_safe_rel(x, "maintainer delete") for x in spec.get("deletes") or []]
    if patch and (files or deletes):
        raise ValueError("maintainer tests are a patch or whole files, not both: "
                         "one frozen overlay, one thing to audit")
    record = {"command": list(command), "env": dict(env),
              "runner": _maintainer_runner(command, spec.get("runner")),
              "held_out": bool(spec.get("held_out", True)),
              "kind": "command_only", "paths": [], "deletes": []}
    binaries = getattr(tree, "binaries", {})
    if patch:
        if len(patch.encode()) > MAINTAINER_TESTS_CAP:
            raise ValueError(f"maintainer test patch is over the "
                             f"{MAINTAINER_TESTS_CAP}-byte cap; tests are evidence, "
                             "not a second repo")
        parsed = _parse_patch(patch)
        paths = sorted(f["new"] or f["old"] for f in parsed)
        if any(p in binaries for p in paths):
            raise ValueError("maintainer patch touches a binary asset; test "
                             "evidence is text a reviewer can read")
        _apply_patch(dict(tree), parsed)   # dry run against the filing tree
        record.update(kind="patch", paths=paths, patch_hash=sha(patch))
        r._store_object(record["patch_hash"], patch.encode())
    elif files or deletes:
        if not isinstance(files, dict) or not all(isinstance(v, str)
                                                  for v in files.values()):
            raise ValueError("maintainer_tests.files must be {path: text}")
        files = {_safe_rel(k, "maintainer test file"): v for k, v in files.items()}
        if set(files) & set(deletes):
            raise ValueError("a maintainer path is both written and deleted")
        if any(p in binaries for p in list(files) + deletes):
            raise ValueError("maintainer tests touch a binary asset; test "
                             "evidence is text a reviewer can read")
        if sum(len(v.encode()) for v in files.values()) > MAINTAINER_TESTS_CAP:
            raise ValueError(f"maintainer test files are over the "
                             f"{MAINTAINER_TESTS_CAP}-byte cap in total")
        record.update(kind="files", paths=sorted(set(files) | set(deletes)),
                      files={p: sha(t) for p, t in sorted(files.items())},
                      deletes=sorted(deletes))
        for p, t in files.items():
            r._store_object(sha(t), t.encode())
    # WHY startup poison refuses even from a human: a conftest in a test
    # patch is ordinary maintainer harness and stays legal, but
    # sitecustomize/.pth execute before any test chooses to load them, in
    # every run that shares the copy -- no deciding test needs that shape,
    # and allowing it would make the overlay a harness bypass with a
    # human's name on it.
    poison = [p for p in record["paths"] if Path(p).name in
              ("sitecustomize.py", "usercustomize.py") or p.endswith(".pth")]
    if poison:
        raise ValueError(f"maintainer tests may not plant startup files: {poison}")
    return record

def file_issue(r, title, body="", path=None, maintainer_tests=None,
               test_command=None, timeout=None, runner=None, script_suites=None,
               test_env=None):
    """File one human issue. Returns a small result dict, never test text.

    WHY suite configuration is accepted here, not only at scan: a benchmark
    or a maintainer with one cold issue needs a gate-7 baseline WITHOUT a
    scan filing detector bugs into the same queue -- detector findings in a
    Track A repo would pre-localize the very thing being measured. The
    configuration rules are scan's, shared, not copied (_configure_suite).

    WHY the issue text is scrubbed and capped BEFORE it is stored: packets
    scrub what they send, but a store holding a pasted token forever is the
    .env lesson again. What is stored is what can be packetized; redactions
    and truncation are counted and labeled, and the original is the human's
    tracker, not ours to archive. Identity is hash(issue text + path +
    maintainer record + filing tree digest): the same issue on the same
    tree dedups, the same words on a moved tree are a new bug, because the
    snapshot they would be proven against is a different repo.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValueError("an issue needs a title")
    if not isinstance(body, str):
        raise ValueError("issue body must be text")
    config_changed, timeout = _configure_suite(
        r, test_command=test_command, timeout=timeout, runner=runner,
        script_suites=script_suites, test_env=test_env)
    tree = r.tree(count_meter=True)
    if path is not None:
        path = _safe_rel(path, "issue path")
        if path not in tree:
            raise ValueError(f"issue path {path!r} is not in the text tree "
                             "(missing, binary, secret-class, or excluded); "
                             "omit it for a cold issue rather than guessing")
    title, title_redactions = scrub(title.strip())
    body, body_redactions = scrub(body)
    issue = {"title": title[:ISSUE_TITLE_CAP], "title_truncated": len(title) > ISSUE_TITLE_CAP,
             "body": body[:ISSUE_BODY_CAP], "body_truncated": len(body) > ISSUE_BODY_CAP,
             "original_body_chars": len(body),
             "redactions": title_redactions + body_redactions,
             "path": path, "tree_digest": tree_digest(tree),
             "text_files": len(tree),
             "python_files": sum(1 for p in tree if p.endswith(".py")),
             # WHY every filing hash, not only snapshotted ones: a truncated
             # snapshot must not turn the files it could not carry into
             # "added" changes, poison, or new modules at close time.
             "tree_hashes": {p: sha(t) for p, t in sorted(tree.items())}}
    protected = protected_paths(tree, r.db.get("script_suites"), bug_path=path)
    issue["repo_modules"] = _repo_modules(tree, protected)
    issue["maintainer_tests"] = (_normalize_maintainer(r, tree, maintainer_tests)
                                 if maintainer_tests else None)
    fingerprint = sha(compact(["issue", issue["title"], issue["body"], path,
                               issue["maintainer_tests"], issue["tree_digest"]]))[:24]
    for existing in r.db["bugs"].values():
        if existing["fingerprint"] == fingerprint:
            return {"id": existing["id"], "status": existing["status"],
                    "rule": "issue", "deduped": True, "proof_label": "issue_proven",
                    "gate6": "not_applicable_no_detector",
                    # WHY on the dedup too: the baseline that will judge
                    # this bug is the stored one, counts and all.
                    "baseline": _suite_counts(existing.get("baseline"))}
    # WHY maintainer paths are priority too: the overlay resets them to the
    # snapshot, so a cap that truncated the very test file a patch touches
    # would make a validated patch unapplicable at close.
    # WHY the snapshot BEFORE the baseline (0823-0001): an essential tree
    # over the cap refuses here by name, in milliseconds, instead of after
    # a suite run -- and never as maintainer_not_red at close, which is
    # what django got when the cap had amputated the product.
    maint_paths = (issue["maintainer_tests"] or {}).get("paths", [])
    snap, truncated = r.snapshot(
        tree, priority=[p for p in [path] if p] + protected + maint_paths)
    baseline = r.db.get("baseline")
    if suite_configured(r) and (baseline is None or config_changed
                                 or issue["tree_digest"] != r.db.get("baseline_tree_hash")):
        baseline = baseline_of(run_suite(r, tree, timeout), runner_of(r))
        r.db["baseline"] = baseline; r.db["baseline_tree_hash"] = issue["tree_digest"]
    bug = {"rule": "issue", "path": path, "line": None, "symbol": None,
           "code": "", "why": issue["title"], "occurrence": 0,
           "fingerprint": fingerprint, "issue": issue,
           "id": f"{r.db['next_id']:04d}-0001", "status": "OPEN", "attempts": 0,
           "expansions": 0, "history": [], "spend_bytes": 0, "filed_at": now(),
           # WHY assigned at filing: see the section header. The human (or
           # the benchmark's base checkout) named this tree as the evidence.
           "assigned": True, "snapshot": snap, "snapshot_truncated": truncated,
           "snapshot_truncation": snapshot_truncation(tree, snap, r.snapshot_cap()),
           "binary_snapshot": r.snapshot_binaries(tree),
           "excluded_files": list(tree.excluded_files),
           # WHY the classifier stamp (1080-0001): see file_bug -- the
           # record names the classification its snapshot was taken
           # under, bound by the manifest below.
           "classifier": _classifier_stamp(r, tree),
           "binary_caps": r.binary_caps(), "protected": protected,
           "baseline": baseline, "exceptions": [], "test": None,
           "proof": None, "flaky": False}
    bug["manifest"] = _bug_manifest(snap, protected, bug["binary_snapshot"], issue,
                                    classifier=bug["classifier"])
    r.db["next_id"] += 1
    r.db["bugs"][bug["id"]] = bug
    r.save()
    maint = issue["maintainer_tests"]
    return {"id": bug["id"], "status": "OPEN", "rule": "issue", "deduped": False,
            "path": path, "localization": "human_named_path" if path else "none",
            "proof_label": "issue_proven", "gate6": "not_applicable_no_detector",
            "redactions": issue["redactions"], "body_truncated": issue["body_truncated"],
            # WHY counts, not True (2026-12-20 pilot: 25/57 already bad
            # was invisible at filing), and counts only, held-out or not:
            # a filing result gets pasted into logs an agent later reads.
            "baseline": _suite_counts(baseline),
            # WHY counts here, names in the record: a filing result gets
            # pasted into logs, and thousands of cut docs paths are not a
            # result -- but that documentation was cut, and under which
            # cap, is told at filing, never discovered at close.
            "snapshot_truncation": {
                "cap_bytes": bug["snapshot_truncation"]["cap_bytes"],
                "cut_count": len(bug["snapshot_truncation"]["cut_files"]),
                "cut_bytes": bug["snapshot_truncation"]["cut_bytes"],
                "cut_kind": bug["snapshot_truncation"]["cut_kind"]},
            "maintainer_tests": ({"present": True, "held_out": maint["held_out"],
                                  "kind": maint["kind"], "runner": maint["runner"],
                                  "paths": len(maint["paths"])} if maint else None)}

def issue_test_linked(bug, text):
    """Gate 1 for an issue repro: it imports (or runs) this repo's code.

    WHY stricter than the detector check, deliberately: there is no flagged
    symbol to name, so a bare name or attribute would link a repro that
    merely spells a word the repo also uses. An import that resolves to a
    non-protected filing-tree module counts (any prefix: `import
    flask.sansio` touches flask), as does running a repo file or module
    (`-m app`, run_path/subprocess over a repo .py path) -- behaviour
    through a CLI is honest reproduction. Docstrings, comments and string
    mentions outside a call count for nothing, exactly as A12 settled.
    The human-named path, when there is one, is NOT required: public-API
    repros import the package, not the triaged internals, and triage can
    be wrong. Red on the snapshot is what proves the import mattered.
    """
    try:
        parsed = ast.parse(text)
    except SyntaxError:
        return False
    modules = bug["issue"].get("repo_modules") or {}
    paths = set(modules.values())
    def resolves(name):
        parts = [p for p in (name or "").split(".") if p]
        return any(".".join(parts[:i]) in modules for i in range(len(parts), 0, -1))
    for n in ast.walk(parsed):
        if isinstance(n, ast.Import):
            if any(resolves(a.name) for a in n.names):
                return True
        elif isinstance(n, ast.ImportFrom) and not n.level:
            if resolves(n.module) or any(
                    resolves(f"{n.module}.{a.name}") for a in n.names if n.module):
                return True
        elif isinstance(n, ast.Call):
            strings = [x.value for x in ast.walk(n)
                       if isinstance(x, ast.Constant) and isinstance(x.value, str)]
            if any(s in paths for s in strings):
                return True
            if any(s == "-m" and i + 1 < len(strings) and resolves(strings[i + 1])
                   for i, s in enumerate(strings)):
                return True
    return False

def _semantic_python(text):
    """AST dump minus docstrings, or None when the file does not parse.

    WHY: gate 4 for an issue cannot point at a flagged file, so "something
    changed" must not be satisfiable by a comment, a reformat, or a new
    docstring -- those are the cheapest fake changes there are, and a
    detector bug only survives them because gate 6 re-fires. An issue has
    no gate 6, so gate 4 carries this much more, and no more: renaming a
    local still reads as a change (it is one, semantically empty or not),
    and red/green decide whether it fixed anything.
    """
    try:
        parsed = ast.parse(text)
    except SyntaxError:
        return None
    for n in ast.walk(parsed):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                          ast.ClassDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant) \
                and isinstance(n.body[0].value.value, str):
            n.body = n.body[1:] or [ast.Pass()]
    return ast.dump(parsed)

def _test_shaped(rel):
    """Test/harness shape by name, for files that did not exist at filing."""
    p = Path(rel)
    return (p.name in POISON_NAMES or rel.startswith(".github/workflows/")
            or {"tests", "fixtures", "__fixtures__"} & set(p.parts)
            or p.suffix == ".py" and (p.name.startswith("test_")
                                      or p.name.endswith("_test.py")))

def _issue_changes(bug, snap, current):
    """Gate 4 evidence: real text changes outside the harness.

    Precisely: a snapshot text file changed or deleted, or a new text file
    added, where the path is not protected, not test-shaped, and not new
    harness poison -- unless a human approved that exact path, in which
    case it counts and its own entry is labeled approved_exception in
    proof (not only a separate exceptions list a reader must cross-join). Python that
    parses on both sides must differ as an AST minus docstrings
    (comment/whitespace/docstring-only is no change); other text must
    differ in bytes, because a data or config file can be the real fix and
    Bugprova cannot parse every format a repo owns. Deleting a module
    counts as a change and is named in proof -- green still has to pass
    without it. Binaries never count, approved or not, as everywhere.
    """
    protected = set(bug["protected"]) - set(bug["exceptions"])
    poison = set(poison_files(bug, current))
    hashes = bug["issue"].get("tree_hashes") or {}
    existed, out = _existed(bug), []
    for rel in sorted(existed | set(current)):
        if rel in protected or rel in poison:
            continue
        if rel not in bug["exceptions"] and _test_shaped(rel):
            continue
        entry = {"path": rel}
        if rel in bug["exceptions"]:
            entry["approved_exception"] = True
        if rel not in existed:
            out.append({**entry, "kind": "added"})
        elif rel not in current:
            out.append({**entry, "kind": "deleted"})
        elif rel not in snap:
            # WHY hash-only here: the snapshot cap could not carry this
            # file, so no AST comparison is honest -- a moved hash is a
            # change, labeled by the truncated snapshot in proof.
            if hashes.get(rel) != sha(current[rel]):
                out.append({**entry, "kind": "changed"})
        elif snap[rel] != current[rel]:
            if rel.endswith(".py"):
                before, after = _semantic_python(snap[rel]), _semantic_python(current[rel])
                if before is not None and before == after:
                    continue
            out.append({**entry, "kind": "changed"})
    return out

# --- classification drift (1080-0001) --------------------------------------
# WHY this section exists: a close loads the current tree under the
# classification in force NOW, while the snapshot was frozen under the
# classification in force at filing. When Bugprova's own classification
# moves between the two -- v1.0.3 admitting the exact-stem source files
# v1.0.2 hard-excluded is the proven instance -- a file can appear in
# (or vanish from) the current side of the diff without any fixer
# touching it, and its absence from the snapshot copy can manufacture
# the red. 0047-0001 closed ISSUE_PROVEN on credentials.py appearing,
# with the red being panel.py's import dying on the missing module.
# The guards below keep drift out of the evidence: it never counts as
# the fix's change (gate 4), and a red it manufactures is refused by
# name (gates 2/5), uncounted -- the filing evidence is stale, the
# fixer is not at fault, and the remedy is a refile under one version.

def _excluded_paths(entries):
    """Path set from an excluded_files record (filing or current)."""
    out = set()
    for e in entries or []:
        if isinstance(e, dict) and e.get("path"):
            out.add(e["path"])
        elif isinstance(e, str):
            out.add(e)
    return out

def _classification_drift(bug, current):
    """Paths whose snapshot/current membership differs only because
    Bugprova's own tree classification moved between filing and close.

    Two directions, one cause: a path in the bug's FILING excluded_files
    that the current load admits as text (appeared), and a path that
    existed at filing that the current load excludes (vanished). The
    filing record is the authority -- it froze what the classifier in
    force at filing left out, by name and reason, so stores filed
    before the classifier stamp existed are guarded by the same set.
    Neither direction is a fixer's change: the fixer never saw the
    appeared file in any snapshot copy, and did not delete the
    vanished one.
    """
    appeared = {p for p in _excluded_paths(bug.get("excluded_files"))
                if p in current}
    vanished = {p for p in _excluded_paths(getattr(current, "excluded_files", []))
                if p in _existed(bug)}
    return appeared | vanished

_MISSING_MODULE = re.compile(r"No module named '([\w.]+)'")

def _red_drift_path(result, bug, snap, current):
    """The filing-excluded path a red's missing module resolves to, or None.

    WHY the filing excluded set is the judge: a ModuleNotFoundError in
    the snapshot copy is manufactured evidence only when the module's
    file exists in the repo and Bugprova ITSELF kept it out of the
    filing snapshot -- the filing excluded_files name those paths. A
    module absent for any other reason (it never existed; the fix adds
    it) is the existing gates' business (not_red,
    repro_depends_on_new_api), never this one's.

    Resolution, exact shapes first: the dotted name (and each prefix)
    as a path, then either tree's module index. Last, the alias shape
    The Operator's shim creates -- a package registered under a second
    name (the_operator for operator/) -- where the path-derived module
    name lines up with the interpreter's name except for the first
    component, or is a trailing suffix of it. The excluded set stays
    the filter throughout, so an unrelated same-stem file in another
    package cannot manufacture a drift refusal either; the stated
    limit is a same-stem excluded file at the tree root, which reads
    as the missing module's file when it is the only candidate.
    """
    excluded = _excluded_paths(bug.get("excluded_files"))
    if not excluded:
        return None
    names = _MISSING_MODULE.findall(result.get("output", "") or "")
    if not names:
        return None
    indexes = [_module_index(snap), _module_index(current)]
    for name in names:
        parts = name.split(".")
        candidates = set()
        for i in range(len(parts), 0, -1):
            base = "/".join(parts[:i])
            candidates |= {base + ".py", base + "/__init__.py"}
            for index in indexes:
                hit = index.get(".".join(parts[:i]))
                if hit:
                    candidates.add(hit)
        hits = sorted(candidates & excluded)
        if hits:
            return hits[0]
        for path in sorted(excluded):
            mod = _module_name(path)
            if not mod:
                continue
            mparts = mod.split(".")
            if mparts == parts[len(parts) - len(mparts):] or (
                    len(mparts) == len(parts) and mparts[1:] == parts[1:]
                    and (mparts[0] == parts[0]
                         or mparts[0] == parts[0].removeprefix("the_")
                         or parts[0] == mparts[0].removeprefix("the_"))):
                return path
    return None

def _maintainer_overlay(r, bug, base, snap):
    """An isolated tree plus the frozen maintainer tests, or ValueError.

    WHY touched paths are reset to the snapshot first (the SWE-bench
    grader's own rule, and the honest one): the deciding tests must be the
    maintainer's bytes over the filing base, never a merge with whatever
    the agent did to those paths -- including a new file planted where the
    patch adds one, or a human-approved exception edited since. The agent
    tree itself is never touched; this mapping exists only to be
    materialized into a throwaway copy and removed with it. Hashes are
    verified on every read, so an edited object refuses instead of running.
    """
    maint = bug["issue"]["maintainer_tests"]
    tree = Tree(base, getattr(base, "binaries", {}), getattr(base, "excluded_files", []))
    for rel in maint["paths"]:
        tree.binaries.pop(rel, None)
        if rel in snap:
            tree[rel] = snap[rel]
        else:
            tree.pop(rel, None)
    def frozen(h):
        obj = r.store / "objects" / h
        if not obj.exists() or sha(obj.read_bytes()) != h:
            raise ValueError("maintainer test object missing or edited since filing")
        return obj.read_text(encoding="utf-8")
    if maint["kind"] == "patch":
        _apply_patch(tree, _parse_patch(frozen(maint["patch_hash"])))
    elif maint["kind"] == "files":
        for rel, h in maint["files"].items():
            tree[rel] = frozen(h)
        for rel in maint["deletes"]:
            tree.pop(rel, None)
    return tree

def _maintainer_intact(r, bug):
    """Frozen maintainer objects present and unedited, before any run.

    WHY before red, not only at gate 3: gate order runs the repro before
    the tamper gate, and a tampered deciding test must never execute to be
    refused afterwards. The manifest is checked with it, because the
    hashes are only worth what the record binding them is worth.
    """
    maint = bug["issue"].get("maintainer_tests")
    if bug.get("manifest") != _stored_manifest(bug):
        return False
    if not maint:
        return True
    hashes = ([maint["patch_hash"]] if maint["kind"] == "patch"
              else list((maint.get("files") or {}).values()))
    return all((r.store / "objects" / h).exists()
               and sha((r.store / "objects" / h).read_bytes()) == h for h in hashes)

def classify_maintainer(result, runner):
    """'pass', 'real_failure', or 'not_a_test_failure' for a human command.

    WHY looser than an agent repro, in exactly one direction: a maintainer
    test failing with TypeError or AttributeError is the bug showing up,
    not a vacuous oracle -- the strict assertion-class rule exists because
    a model wrote the repro, and applying it here would false-reject real
    historical bugs whose symptom is an exception. Everything that proves
    nothing still proves nothing: collection/usage errors, no tests, a
    skip where a deciding test should be (the command must name the exact
    tests; skipped is unresolved, as the benchmark protocol states),
    timeouts, and FAIL printed with exit 0. Semantic repro checks
    (vacuous/source-inspection/handshake) are NOT applied to maintainer
    tests: parametrize-only rows look vacuous to a static reader (pilot
    finding 1), a human chose these tests, and red-then-green is the
    execution proof. A weak maintainer test is the human's stated risk.
    """
    if result.get("timeout") or result.get("unrunnable"):
        return "not_a_test_failure"
    if runner == "pytest":
        got = parse_pytest(result)
        if got.get("parse_error") or not got["count"]:
            return "not_a_test_failure"
        if result["exit"] == 0:
            return ("pass" if got["passed"] and not got["failed"]
                    and not got["skipped"] else "not_a_test_failure")
        if result["exit"] == 1 and got["failures"]:
            return "real_failure"
        return "not_a_test_failure"
    if runner == "unittest":
        got = parse_unittest(result["output"], result.get("stderr"))
        if got.get("parse_error") or not got["count"] \
                or "_FailedTest" in result.get("stderr", ""):
            return "not_a_test_failure"
        if result["exit"] == 0:
            return "pass" if not got.get("skipped_count") else "not_a_test_failure"
        return ("real_failure" if got["failed"] or re.search(
            r"^(FAIL|ERROR): \S+", result.get("stderr", ""), re.M)
            else "not_a_test_failure")
    if result["exit"] == 0:
        return "not_a_test_failure" if result.get("fail_lines") else "pass"
    return "real_failure"

def _run_maintainer(r, bug, tree, timeout):
    """Maintainer command in fresh copies, twice, verdicts must agree.

    WHY twice, like a repro: these are the deciding tests, named exactly,
    not a whole suite -- determinism is bought where it is cheap, and a
    flaky oracle is reported flaky instead of averaged into a proof.
    """
    maint = bug["issue"]["maintainer_tests"]
    argv, junit = (suite_argv(maint["command"], "pytest")
                   if maint["runner"] == "pytest" else (list(maint["command"]), False))
    return run_repro(tree, argv, None, timeout, maint["runner"], junit=junit,
                     canonical_root=r.root, env=maint.get("env") or None,
                     classify=classify_maintainer)

# --- maintainer-superseded baseline tests (0964-0001) ---------------------
# WHY this exists (django-12325, the one FRR false rejection, diagnosed
# 2026-12-20): the maintainer test patch EDITED an existing baseline test
# (test_render gained parent_link=True) and the gold fix deliberately stopped
# satisfying the old spelling. Gate 7 ran the baseline suite without the
# overlay and refused a legitimate fix as a regression -- a fix requiring
# the maintainer's own test update was unclosable. The fix is NOT dropping
# touched tests (dropping hides regressions) and NOT running the whole
# suite with the overlay (added tests would contaminate the baseline
# comparison every other id is judged by). It is per-id: a baseline test
# whose definition -- or the shared code of its class/file -- the frozen
# maintainer overlay changes moves from no-overlay gate 7 to OVERLAY
# grading, named in proof, while every untouched id keeps the old rule
# byte for byte.
#
# TRUST BOUNDARY, plainly: maintainer tests are trusted HUMAN input,
# registered at filing through human-file-issue / human config only; no LLM
# tool can file an issue, register maintainer tests, or name a superseded
# id (the eval pins the tool schemas and a smuggled-argument case). A human
# patch that weakens a test therefore weakens exactly that test's evidence,
# the same stated risk as a weak deciding test -- but proof must say which
# tests were superseded and how each was graded, and a regression in any
# OTHER test still refuses. Held-out names ride in the store proof/record
# only; the LLM-facing result carries counts, because which tests the
# held-out patch touched is itself held-out information.
#
# SEMANTICS (superseded_grading, one row per id, statuses from the stored
# baseline, base+overlay, and green+overlay runs of the SAME configured
# suite command):
# - Passed originally, passes base+overlay: P2P-overlay. Must pass
#   green+overlay; anything else is a regression, never a drop.
# - Passed originally, NOT passed base+overlay: F2P-like maintainer update
#   (the human tightened the test onto the bug). Must pass green+overlay.
#   Exempting it would be a free pass bought by the maintainer's edit --
#   the baseline-passing evidence is gone and the fix never met the update.
# - Not passed originally, passes base+overlay: the overlay baseline is a
#   real passing fact, so it must still pass green+overlay.
# - Bad originally AND bad base+overlay: cannot block, gate 7's standing
#   baseline-relative rule (it was never held before either); named
#   baseline_bad, and a green pass is recorded as the pass it is.
# - Definition/file removed by the maintainer, id absent with the overlay:
#   removed_by_maintainer_ungraded, named forever. There is no test left to
#   grade; pretending otherwise, or dropping it silently, are the two lies
#   available and neither is taken. Skipped on both overlay runs is the
#   same shape (maintainer_skipped_ungraded).
#
# BOUNDS, stated where a reader looks: supersession is static (AST of the
# filing snapshot vs the frozen overlay, no tree executes to classify) and
# only for NAMED baseline ids -- an unnamed docstring test stays count/skip
# guarded. Import-only changes do not supersede (an added import for a new
# test must not move a whole file; the price is that a patch whose only
# existing-test change is an import shadowing still false-refuses, the safe
# direction). A changed helper/data file with no test definitions of its
# own is named in unmapped_shared_paths, not guessed at (conftest.py is the
# one mapped exception: pytest defines its scope as its directory). A
# no-overlay suite that cannot even COLLECT (pytest exit 2: the old test
# imports a symbol the fix removed) still refuses -- per-id grading needs
# a parseable untouched run, and inventing one from the overlay tree would
# grade untouched tests in a tree the maintainer edited. An explicit suite
# command naming a maintainer-deleted id beside live superseded ids can
# likewise make the overlay run unrunnable and refuse by that fact.
SUPERSEDED_SEMANTICS = (
    "maintainer-touched baseline ids graded with the frozen overlay, "
    "baseline-relative: originally-passing or overlay-baseline-passing "
    "must pass green+overlay (P2P-overlay or F2P-like update); bad on both "
    "baselines cannot block; maintainer-removed/skipped named ungraded; "
    "untouched ids keep no-overlay gate 7")

def _test_definitions(text):
    """(parsed, {(class tuple, name): node}, {class tuple: node}) or None.

    WHY AST, never import: classification must not execute the tree, and a
    definition is a static fact. WHY name.startswith("test"): unittest
    test*, pytest test_* and sympy test_* all live under it, and a helper
    called test_data being treated as a test only ever supersedes a
    baseline id that actually matches its name -- collection already
    decided what ran. Nested functions are not tests; nested classes are
    walked, because pytest collects them.
    """
    try:
        parsed = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    defs, classes = {}, {}
    def walk(body, prefix):
        for node in body:
            if isinstance(node, ast.ClassDef):
                classes[prefix + (node.name,)] = node
                walk(node.body, prefix + (node.name,))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node.name.startswith("test"):
                defs[(prefix, node.name)] = node
    walk(parsed.body, ())
    return parsed, defs, classes

def _shared_dumps(parsed, classes):
    """(module shared dump, {class tuple: shared dump}), tests stripped.

    WHY shared code is its own question: a maintainer who updates setUp, a
    fixture, a class attribute or a module helper has changed what every
    test in that scope means, even though no test definition moved.
    Imports and docstrings are stripped (0964 bounds above: import-only
    must not move a file), classes are stripped from the module dump (a
    class change is that class's scope, and an ADDED test class must not
    supersede the file), and test definitions are stripped everywhere
    (they are compared per definition, precisely). The parsed tree is
    mutated, so callers take definition dumps first.
    """
    def strip(body, drop_classes):
        out = []
        for i, node in enumerate(body):
            if i == 0 and isinstance(node, ast.Expr) \
                    and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str):
                continue   # docstring: words, not behaviour
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if isinstance(node, ast.ClassDef) and drop_classes:
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node.name.startswith("test"):
                continue
            out.append(node)
        return out
    class_dumps = {}
    for key, node in classes.items():
        node.body = strip(node.body, drop_classes=True)
        class_dumps[key] = ast.dump(node)
    parsed.body = strip(parsed.body, drop_classes=True)
    return ast.dump(parsed), class_dumps

def _id_matches_test(tid, path, cls, name, unique_name):
    """One named baseline id vs one static test definition.

    WHY three spellings, one function: core pytest ids are
    file::dotted.class::name[param] (JUnit), benchmark nodeids are
    file::Class::name[param], and unittest/Django ids are dotted
    module.Class.test_x where the module is a SUFFIX of the file path
    (tests/migrations/test_state.py runs as migrations.test_state).
    WHY a name unique in its file matches any class spelling: an inherited
    test runs under the subclass that inherited it, and the definition the
    maintainer edited is still the code that ran. A name defined several
    times must match its own class chain, never first-match.
    """
    file_segs = path[:-3].split("/") if path.endswith(".py") else path.split("/")
    if file_segs and file_segs[-1] == "__init__":
        file_segs = file_segs[:-1]
    def module_matches(segs):
        return bool(segs) and file_segs[-len(segs):] == list(segs)
    if "::" in tid:
        parts = tid.split("::")
        if parts[0] != path or parts[-1].split("[")[0] != name:
            return False
        if unique_name:
            return True
        middle = ".".join(parts[1:-1]).split(".") if len(parts) > 2 else []
        if cls:
            return middle[-len(cls):] == list(cls)
        return not middle or module_matches(middle)
    segs = tid.split(".")
    if not segs or segs[-1] != name:
        return False
    rest = segs[:-1]
    if cls and rest[-len(cls):] == list(cls):
        return module_matches(rest[:-len(cls)])
    if unique_name:
        # WHY any prefix: module length is the runner's sys.path fact, and
        # whatever follows it is the (possibly inheriting) class chain.
        return any(module_matches(rest[:k]) for k in range(1, len(rest) + 1))
    return not cls and module_matches(rest)

def maintainer_superseded_tests(base, overlay, paths, baseline_ids,
                                runner=None, script_suites=None):
    """Baseline ids the frozen maintainer overlay supersedes, by name.

    `base`/`overlay` are text mappings (filing snapshot, snapshot+frozen
    overlay), `paths` the maintainer record's touched paths, and
    `baseline_ids` the named ids the baseline actually collected -- a
    touched definition the suite never ran supersedes nothing, because
    gate 7 never held it. Pure and static: the benchmark classifies with
    this same function before any pass/fail exists, so core and benchmark
    cannot drift into two definitions of "touched" (0796's lesson).
    Returns {"superseded": [rows], "unmapped_shared_paths": [...]}.
    """
    baseline_ids = sorted(set(baseline_ids))
    rows, unmapped = {}, []
    # WHY reason priority: a removed definition in a file whose shared code
    # also moved is removed first -- the strongest fact is the one proof
    # must not bury under a vaguer label.
    priority = {"definition_removed": 5, "script_removed": 5,
                "definition_changed": 4, "script_touched": 4,
                "shared_class_code": 3, "conftest_changed": 3,
                "shared_module_code": 2}
    def add(tid, path, reason, definition=None):
        old = rows.get(tid)
        if old is None or priority[reason] > priority[old["reason"]]:
            rows[tid] = {"id": tid, "path": path, "reason": reason,
                         "definition": definition,
                         "removed": reason.endswith("_removed")}
    if runner == "script":
        # WHY the script is the unit: one configured script is one named
        # test here, so a maintainer overlay touching its file (by suite
        # name or argv path) supersedes that name; check-line shrink then
        # judges it between the overlay runs instead of against a corpus
        # the maintainer rewrote.
        for path in paths:
            hit = False
            for suite in script_suites or []:
                if suite["name"] in baseline_ids and (
                        suite["name"] == path or path in suite.get("argv", [])):
                    add(suite["name"], path,
                        "script_removed" if path not in overlay else "script_touched")
                    hit = True
            if not hit and path in base:
                unmapped.append(path)
        return {"superseded": [rows[k] for k in sorted(rows)],
                "unmapped_shared_paths": sorted(set(unmapped))}
    for path in paths:
        before, after = base.get(path), overlay.get(path)
        if before == after:
            continue
        if not path.endswith(".py"):
            if before is not None:
                unmapped.append(path)   # data/fixture: named, never guessed
            continue
        if Path(path).name == "conftest.py":
            # WHY directory scope: that is pytest's own definition of what a
            # conftest governs, not a guess of ours. Dotted unittest ids
            # carry no file, so a conftest beside them stays unmapped.
            scope = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
            hit = [t for t in baseline_ids if "::" in t
                   and t.split("::")[0].startswith(scope)]
            for t in hit:
                add(t, path, "conftest_changed")
            if not hit:
                unmapped.append(path)
            continue
        if before is None:
            continue   # an added file creates tests; it supersedes none
        got_before = _test_definitions(before)
        if got_before is None or not got_before[1]:
            # WHY unmapped, not all-file: a helper with no tests of its own
            # may govern tests anywhere, and superseding by proximity would
            # be inventing evidence. Named in proof; gate 7 keeps the old
            # rule, which false-refuses at worst, never hides.
            unmapped.append(path)
            continue
        parsed_b, defs_b, classes_b = got_before
        dumps_b = {k: ast.dump(v) for k, v in defs_b.items()}
        touched = {}   # (cls, name) -> reason
        if after is None:
            touched = {k: "definition_removed" for k in defs_b}
        else:
            got_after = _test_definitions(after)
            if got_after is None:
                unmapped.append(path)   # unparseable overlay: suite refuses
                continue
            parsed_a, defs_a, classes_a = got_after
            dumps_a = {k: ast.dump(v) for k, v in defs_a.items()}
            for key in defs_b:
                if key not in defs_a:
                    touched[key] = "definition_removed"
                elif dumps_b[key] != dumps_a[key]:
                    touched[key] = "definition_changed"
            module_b, shared_b = _shared_dumps(parsed_b, classes_b)
            module_a, shared_a = _shared_dumps(parsed_a, classes_a)
            if module_b != module_a:
                for key in defs_b:
                    touched.setdefault(key, "shared_module_code")
            for key in defs_b:
                # WHY every enclosing class: a nested test runs under its
                # outer class's setUp too.
                for n in range(1, len(key[0]) + 1):
                    scope = key[0][:n]
                    if scope in shared_a and shared_b.get(scope) != shared_a[scope]:
                        if priority["shared_class_code"] > \
                                priority.get(touched.get(key), 0):
                            touched[key] = "shared_class_code"
        names = [name for _, name in defs_b]
        for (cls, name), reason in sorted(touched.items()):
            for tid in baseline_ids:
                if _id_matches_test(tid, path, cls, name, names.count(name) == 1):
                    add(tid, path, reason, ".".join(cls + (name,)))
    return {"superseded": [rows[k] for k in sorted(rows)],
            "unmapped_shared_paths": sorted(set(unmapped))}

def _skipped_id_set(block):
    return set((block or {}).get("skipped") or []) \
        | set((block or {}).get("skipped_ids") or [])

def _suite_status(block, tid):
    """passed / skipped / failed / missing / not_run for one named id."""
    if block is None:
        return "not_run"
    if tid in (block.get("passed") or []):
        return "passed"
    if tid in _skipped_id_set(block):
        return "skipped"
    if tid in (block.get("failed") or []):
        return "failed"
    return "missing"

def superseded_grading(rows, baseline, overlay_base, overlay_green):
    """Per-id overlay verdicts (0964-0001 semantics, section header). Pure.

    WHY pure: the semantics are the claim, and a claim decidable from three
    parsed blocks must be unit-testable without running a suite -- the
    eval then proves the plumbing end to end.
    """
    out = []
    for row in rows:
        tid = row["id"]
        orig = _suite_status(baseline, tid)
        ob = _suite_status(overlay_base, tid)
        og = _suite_status(overlay_green, tid)
        kind = ("p2p_overlay" if ob == "passed" else
                "f2p_like_maintainer_update" if orig == "passed" else
                "baseline_bad")
        if og == "passed":
            verdict = "passed"
        elif row.get("removed") and og in ("missing", "not_run"):
            verdict, kind = "removed_by_maintainer_ungraded", "removed"
        elif ob == "skipped" and og == "skipped":
            verdict, kind = "maintainer_skipped_ungraded", "skipped"
        elif orig == "passed" or ob == "passed":
            # WHY originally-passing is enough on its own: the maintainer's
            # edit took this id out of no-overlay gate 7, so a green that
            # never satisfies the updated test must refuse here or the
            # edit bought a free pass (F2P-like, section header).
            verdict = "regression"
        else:
            verdict = "baseline_bad_cannot_block"
        out.append({**row, "baseline": orig, "overlay_baseline": ob,
                    "overlay_green": og, "kind": kind, "verdict": verdict})
    return out

def _regression_assessment(baseline, got, superseded, overlay_base,
                           overlay_green, base_skipped):
    """Gate 7's whole verdict from parsed blocks. Pure; blocks carry exit.

    WHY one assessment instead of a bad() closure growing branches: the
    flaky re-run, the refusal detail and the proof record must all read
    the SAME verdict, and three copies of "was that a regression" is how
    a refusal ends up naming a test the proof calls passed. With no
    superseded ids this is exactly the pre-0964 rule: parse error, exit
    outside 0/1, a lost named pass, a shrunk count, grown skips, or a
    shrunk check-line corpus.
    """
    ids = {x["id"] for x in superseded}
    lost = sorted(set(baseline["passed"]) - set(got["passed"]) - ids)
    named = set(got["passed"]) | set(got["failed"]) | _skipped_id_set(got)
    # WHY count allowance is only superseded ids ABSENT from the no-overlay
    # run: a parametrized superseded test may collect fewer rows under the
    # fix, and those rows are graded with the overlay; an unnamed test
    # vanishing beside them still shrinks the count past the allowance.
    absent = ids - named
    count_bad = got["count"] < baseline["count"] - len(absent)
    # WHY skip allowance needs named baseline skips: pytest always carried
    # them, unittest does since 0964 (skipped_ids); a legacy unittest
    # baseline knows only the number, so it keeps the old strict rule
    # rather than guessing which skip was whose.
    skips_known = "skipped_ids" in baseline \
        or baseline.get("runner") in ("pytest", "script")
    skip_allowance = len((_skipped_id_set(got) - _skipped_id_set(baseline)) & ids) \
        if skips_known else 0
    skipped_bad = base_skipped is not None and \
        got.get("skipped_count", 0) > base_skipped + skip_allowance
    def scripts(block, keep):
        return [x for x in (block or {}).get("scripts") or []
                if (x.get("name") in ids) == keep]
    shrink = check_line_shrink(scripts(baseline, False), scripts(got, False))
    grading = superseded_grading(superseded, baseline, overlay_base, overlay_green)
    overlay_bad = []
    for label, block in (("overlay_baseline", overlay_base),
                         ("overlay_green", overlay_green)):
        if block is not None and (block.get("parse_error")
                                  or block.get("exit") not in (0, 1)
                                  or not block.get("count")):
            # WHY unrunnable is bad, never baseline-bad: a collection crash
            # produces no cases, and reading that as "bad at baseline"
            # would pass the overlay check vacuously (0796's rule, core).
            overlay_bad.append(f"{label} unrunnable exit={block.get('exit')} "
                               f"count={block.get('count')} "
                               f"parse_error={block.get('parse_error')}")
    if overlay_base is not None and overlay_green is not None:
        # WHY superseded scripts keep a corpus invariant, overlay-relative:
        # the maintainer may rewrite the checks, the fix may not shrink the
        # rewritten corpus between base+overlay and green+overlay.
        shrink = shrink + check_line_shrink(scripts(overlay_base, True),
                                            scripts(overlay_green, True))
    regressions = [x["id"] for x in grading if x["verdict"] == "regression"]
    bad = bool(got.get("parse_error")) or bool(baseline.get("parse_error")) \
        or got.get("exit") not in (0, 1) or bool(lost) or count_bad \
        or skipped_bad or bool(shrink) or bool(regressions) or bool(overlay_bad)
    return {"bad": bad, "lost_untouched": lost, "count_bad": count_bad,
            "skipped_bad": skipped_bad, "check_line_shrink": shrink,
            "superseded": grading, "superseded_regressions": regressions,
            "overlay_unrunnable": overlay_bad}

def _external_recheck_fresh(bug, tree):
    """This bug's human detector recheck, only if it is for THIS file hash.

    WHY hash-bound (step 3, bugprova_ingest.py): Bugprova never runs an
    external detector, so a silent report is evidence about the exact
    bytes a human ran it over -- edit the flagged file afterwards, even a
    comment, and the recheck is stale rather than approximately true.
    """
    rec = bug.get("detector_recheck")
    if rec and bug["path"] in tree and rec.get("file_hash") == sha(tree[bug["path"]]):
        return rec
    return None

def fingerprint_present(r, bug, tree):
    """Gate 6's question: does the flagged pattern still fire on `tree`?

    WHY the answer is conservative in every ambiguous case (issue ->
    present, external without a fresh human recheck -> present, suite
    that mutated the canonical tree -> present): this function is the
    difference between "still broken" and a close. Reading "unknown"
    as "gone" would mint proof out of missing evidence; reading it as
    "present" costs a dispute or a recheck, never a false PROVEN.
    """
    if _is_issue(bug):
        # WHY present, always: there is no detector to ask, and "not
        # applicable" must never read as "gone" -- that one fall-through
        # would mark every cold issue ALREADY_FIXED_UNPROVEN at assignment
        # and silently pass gate 6 at close. Close labels gate 6 N/A by
        # name instead of consulting this function at all.
        return True
    if bug.get("external"):
        # WHY unknown reads as PRESENT, never absent: detect() cannot fire
        # a ruff:/sarif: rule, so falling through would read silent forever
        # -- a fake PROVEN at gate 6 and ALREADY_FIXED_UNPROVEN at
        # assignment. Only a fresh human recheck (bugprova_ingest.py
        # human-recheck) may say an external detector went quiet.
        if bug["path"] not in tree: return False
        rec = _external_recheck_fresh(bug, tree)
        return True if rec is None else not rec["silent"]
    if bug["rule"] == "failing-test":
        if not suite_configured(r): return True
        res = run_suite(r, tree, r.db.get("test_timeout", DEFAULT_TIMEOUT))
        if res.get("canonical_mutation"):
            # WHY present, never already-fixed (0719): a suite that wrote into
            # the canonical repo mid-check is not evidence about the tree
            # that was loaded, and the conservative direction is the bug
            # staying open for a human to look at those paths.
            return True
        return bug["symbol"] in parse_suite(res, runner_of(r))["failed"]
    if bug["path"] not in tree: return False
    # WHY exact fingerprint OR same rule in the same symbol (A02): canonical
    # fingerprints already survive comments, aliases and pass/... spelling,
    # but a defect can still be re-dressed past a signature (the try body
    # renamed, the unreachable statement rewritten). If the flagged symbol
    # still carries the flagged pattern at all, the bug is still present --
    # fixing one of two twins in a symbol therefore waits for the other,
    # which is the conservative direction, and a dispute is the exit for a
    # false-positive twin. This also rescues stores filed under the old
    # raw-line fingerprints, whose exact identity no longer exists.
    return any(f["fingerprint"] == bug["fingerprint"]
               or (f["rule"] == bug["rule"] and f["symbol"] == bug["symbol"])
               for f in detect(bug["path"], tree[bug["path"]]))

def symbol_exists(bug, text):
    """True/False for the flagged def/class; None when the question is moot.

    WHY None, not False, for module-level bugs, failing tests and files that
    no longer parse: a syntax error is gate 5's honest not_green, not a
    deletion, and a test id is not a definition to look for.
    """
    if bug["rule"] in ("failing-test", "syntax-error") \
            or bug.get("symbol") in (None, "", "<module>"):
        return None
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    name = bug["symbol"].rsplit(".", 1)[-1]
    return any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
               and n.name == name for n in ast.walk(tree))

# ---------------------------------------------------------------- packets
# WHY ranges are 1-based inclusive [lo, hi] everywhere below: that is what
# the numbered lines in a packet say, so the model can stitch an expansion
# onto what it already has without translating anybody's indexing.
def _merge_ranges(ranges):
    """Sorted, merged ranges; adjacent ranges are one range.

    WHY merged on every store write: delivered state that grows a fragment
    per call would make "what has this model seen" a puzzle instead of a
    fact, and overlap checks would quietly depend on call history.
    """
    out = []
    for lo, hi in sorted([int(a), int(b)] for a, b in ranges if int(a) <= int(b)):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out

def _ranges_minus(desired, delivered):
    """The part of `desired` not already delivered -- the whole product
    change in one function. WHY set difference on ranges, not "a bigger
    radius minus a smaller one" arithmetic: budget fitting can leave a
    delivered set that is not a clean radius (lines dropped to fit, a file
    clipped at one end), and the next expansion must offer exactly the
    undelivered lines inside its radius, dropped near lines first."""
    out = []
    for lo, hi in _merge_ranges(desired):
        cur = lo
        for dlo, dhi in _merge_ranges(delivered):
            if dhi < cur or dlo > hi: continue
            if dlo > cur: out.append([cur, min(dlo - 1, hi)])
            cur = max(cur, dhi + 1)
        if cur <= hi: out.append([cur, hi])
    return _merge_ranges(out)

def _context_for(lines, ranges):
    """Render exactly the given 1-based ranges as numbered packet lines.

    WHY nothing else is added: every byte in a packet is metered, and
    this is the one place delivered context is materialised -- a helper
    that helpfully widened a range would spend the model's budget and
    break the delivered-range bookkeeping the expansion logic relies on.
    """
    # WHY a bare "..." between slices, not prose: the ranges field and the
    # line numbers already say what is missing and why (already delivered,
    # or beyond the radius); prose here would be metered bytes saying it
    # again on every expansion.
    return "\n...\n".join("\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1))
                            for lo, hi in ranges)

# ------------------------------------------------------- reproduction help
# WHY this exists, and why it is only shape: a small local model given a
# correct packet still failed mostly at WRITING the reproduction -- what to
# import, how to call the symbol, what a red/green assertion for this rule
# looks like. That is cheap deterministic help. The values, the expected
# result and the judgement stay the model's, because a packet that shipped
# a working test would be the tracker grading its own homework: every
# scaffold's FIRST executable line references an undefined TODO_* name, so
# verbatim it is a NameError (not_red) no matter what the module does on
# import or what edit follows, and no literal is invented from the code
# beyond argument names, the import line and the flagged path itself.
def _module_name(rel):
    """Dotted module for a repo path, or None when there is no honest one.

    WHY identifier AND keyword checks per component: `my-file.py`, `2fa.py`
    and `class.py` all look module-shaped and none of them imports. A root
    `__init__.py` has no package name inside the tree, so it is None too.
    Namespace packages make the rest true from the copy root a repro runs
    in, with or without `__init__.py` files.
    """
    p = Path(rel)
    if p.suffix != ".py": return None
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__": parts.pop()
    if not parts or any(not x.isidentifier() or keyword.iskeyword(x) for x in parts):
        return None
    return ".".join(parts)

def _arg_parts(a, drop_first=False):
    """Signature pieces: argument NAMES and default existence, nothing else.

    WHY no default values and no annotations, rather than scrubbing them:
    a default can carry a token under an innocent name (`mode="..."`) and
    an annotation can carry one as a string, and pattern scrubbing is a
    seatbelt with named edges. The model needs to know an argument exists
    and may be omitted (`items=...`); the context slice, scrubbed, is
    where it reads what the default actually is.
    """
    pos = list(a.posonlyargs) + list(a.args)
    entries = list(zip(pos, [False] * (len(pos) - len(a.defaults))
                       + [True] * len(a.defaults)))
    n_posonly = len(a.posonlyargs)
    if drop_first and entries:  # a class call shape has no self to pass
        entries.pop(0); n_posonly = max(0, n_posonly - 1)
    parts = []
    for i, (arg, has_default) in enumerate(entries):
        parts.append(arg.arg + ("=..." if has_default else ""))
        if i + 1 == n_posonly: parts.append("/")
    if a.vararg: parts.append("*" + a.vararg.arg)
    elif a.kwonlyargs: parts.append("*")
    parts += [x.arg + ("=..." if d is not None else "")
              for x, d in zip(a.kwonlyargs, a.kw_defaults)]
    if a.kwarg: parts.append("**" + a.kwarg.arg)
    return parts

def _required_args(a, drop_first=False):
    """(positional, keyword-only) names a call cannot omit.

    WHY only the required ones ride in a scaffold call: omitting defaulted
    arguments is exactly what a mutable-default reproduction must do, and
    for every other rule the smallest call that runs is the one a small
    model can fill. *args/**kwargs are omittable by construction.
    """
    pos = list(a.posonlyargs) + list(a.args)
    required = [x.arg for x in pos[:len(pos) - len(a.defaults)]]
    if drop_first and pos and required and required[0] == pos[0].arg:
        required.pop(0)
    return required, [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]

def _capped_signature(prefix, parts):
    """`name(a, b=...)` within REPRO_SIGNATURE_CAP bytes, elision named.

    WHY arguments drop from the end with a literal `...` instead of a raw
    string cut: a signature silently missing its tail looks callable and
    is not, while `f(a, ...)` tells the model to read the context slice.
    """
    sig = f"{prefix}({', '.join(parts)})"
    while len(sig.encode()) > REPRO_SIGNATURE_CAP and parts:
        parts.pop(); sig = f"{prefix}({', '.join(parts + ['...'])})"
    while len(sig.encode()) > REPRO_SIGNATURE_CAP:  # one huge name
        sig = sig[:-4] + "..."
    return sig

def _flagged_def(bug, text):
    """(def/class node or None, parents) for the flagged symbol, by AST.

    WHY line-anchored, never first-match: detect() records a bare name, so
    one file can hold several same-named methods -- and a duplicate
    definition IS two same-named defs. The def at the flagged line wins,
    else the smallest same-named def containing it (a swallowed except
    inside its function), else a unique same-named def. Several candidates
    and no anchor means the signature is omitted, not guessed. A test id,
    `<module>` and an unparseable file have no def to find.
    """
    symbol = str(bug.get("symbol") or "")
    if bug["rule"] in ("failing-test", "syntax-error") \
            or symbol in ("", "<module>"):
        return None, {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None, {}
    parents = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    name = symbol.rsplit(".", 1)[-1]
    candidates = [n for n in ast.walk(tree)
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                  and n.name == name]
    line = bug["line"]
    pool = ([n for n in candidates if n.lineno == line]
            or [n for n in candidates if n.lineno <= line <= (n.end_lineno or n.lineno)]
            or (candidates if len(candidates) == 1 else []))
    if not pool: return None, parents
    return min(pool, key=lambda n: ((n.end_lineno or n.lineno) - n.lineno, n.lineno)), parents

def _repro_help(bug, text):
    """({signature?, import?, scaffold?} or None, redactions) for a header.

    Degrades honestly at every step: no valid module, no anchored def, a
    class whose construction is unknown, or a scaffold that cannot fit its
    cap each omit that piece instead of inventing it. WHY failing-test gets
    no import line even for a valid path: its path is the TEST file (or a
    fallback), so `import test_app` would point the model at the suite,
    not at the code under test only the test itself can name.

    Call targets are only stated where the AST proves them: a module-level
    function is `module.name`, a plain method is `TODO_obj.name` (the
    instance is the model's to build), and a nested or decorated function
    is `TODO_reach.name`, because how a closure or a decorator is reached
    is not in the def line. Async calls ride in `asyncio.run(...)`, since
    an unawaited coroutine compares unequal to everything and teaches the
    model nothing. The scaffold is a plain assert script, legal in every
    repo shape (repro_kind runs plain scripts directly, pytest included).
    """
    rule = bug["rule"]
    if rule not in RULE_WHY: return None, 0
    module = None if rule == "failing-test" else _module_name(bug["path"])
    node, parents = _flagged_def(bug, text)
    signature = target = None; required = ([], []); is_async = False
    if node is not None:
        # WHY ancestors, not the direct parent: a def under `if` in a class
        # is still a method, and a def under `try` in a function is still
        # a closure. The nearest enclosing def/class decides.
        enclosing, p = [], parents.get(id(node))
        while p is not None:
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                enclosing.append(p)
            p = parents.get(id(p))
        qualified = ".".join([x.name for x in reversed(enclosing)] + [node.name])
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_async = isinstance(node, ast.AsyncFunctionDef)
            signature = _capped_signature(("async " if is_async else "") + qualified,
                                          _arg_parts(node.args))
            method = bool(enclosing) and isinstance(enclosing[0], ast.ClassDef)
            if node.decorator_list or (enclosing and not method):
                target = f"TODO_reach.{node.name}"
            elif method:
                target = f"TODO_obj.{node.name}"
            else:
                target = f"{module}.{node.name}" if module else f"TODO_module.{node.name}"
            required = _required_args(node.args,
                                      drop_first=method and not node.decorator_list)
        else:
            # A class is flagged for its body, not its construction, so no
            # call target is claimed; an undecorated __init__ in the body
            # is still a proven call shape worth stating. Bases or a
            # generated __init__ are unknown, and unknown is omitted.
            init = next((s for s in node.body if isinstance(s, ast.FunctionDef)
                         and s.name == "__init__" and not s.decorator_list), None)
            if init:
                signature = _capped_signature(qualified, _arg_parts(init.args, drop_first=True))

    def call(suffix="", compact_call=False):
        if target is None: return "TODO_call(TODO_args)"
        if compact_call:
            expr = f"{target}(TODO_args{suffix})"
        else:
            # WHY an argument named `expected` gets TODO_arg_expected: one
            # placeholder must never mean two different fills in one test.
            held = {"expected", "error", "result", "args", "obj", "call",
                    "module", "reach"}
            todo = lambda x: f"TODO_{'arg_' if x in held else ''}{x}{suffix}"
            pos, kw = required
            args = [todo(x) for x in pos] + [f"{x}={todo(x)}" for x in kw]
            expr = f"{target}({', '.join(args)})"
        return f"asyncio.run({expr})" if is_async else expr

    def scaffold(compact_call=False):
        # WHY the TODO line comes before the import in every template: it
        # is the invariant that makes verbatim safe. An import can raise
        # AssertionError or exit 0 on its own, so a scaffold that imported
        # first could be red (or green) without the model writing a word.
        # WHY `_again`, not `_2`, for a second call's placeholders: a digit
        # makes `password=TODO_password_2` look like a bare secret value
        # to the scrubber, and a redacted placeholder helps nobody.
        imports = (["import asyncio"] if is_async else []) \
            + ([f"import {module}"] if module else [])
        head = ["# replace every TODO_*"]
        if rule == "mutable-default":
            lines = head + ["expected = TODO_expected  # fresh 2nd result"] + imports + [
                f"first = {call(compact_call=compact_call)}",
                f"second = {call('_again', compact_call)}",
                "assert second == expected  # no leaked state"]
        elif rule == "swallowed-except":
            lines = head + ["error = TODO_error  # exception that must surface"] + imports + [
                "try:", f"    {call(compact_call=compact_call)}  # input that should fail",
                "except error:", "    pass", "else:",
                '    assert False, "error was swallowed"']
        elif rule == "unreachable-code":
            lines = head + ["expected = TODO_expected  # result dead code intended"] \
                + imports + [f"assert {call(compact_call=compact_call)} == expected",
                             "# unwanted dead code? dispute, do not fake this"]
        elif rule == "duplicate-definition":
            lines = head + ["expected = TODO_expected  # intended def's result"] + imports + [
                f"assert {call(compact_call=compact_call)} == expected"
                "  # adjust call if intended def differs"]
        elif rule == "syntax-error":
            # WHY compile() when no module name is honest: the path itself
            # is proven, and open(path) is also what test_linked counts as
            # touching the flagged file.
            attempt = f"import {module}" if module else \
                f"compile(open({bug['path']!r}).read(), {bug['path']!r}, 'exec')"
            lines = head + ["expected = TODO_expected  # value fixed module must give",
                            "try:", f"    {attempt}", "except SyntaxError:",
                            '    assert False, "module does not parse"',
                            "assert TODO_result == expected  # call the fixed module"]
        else:  # failing-test: only the test names the code under test
            lines = ["# replace every TODO_*; import code under test",
                     "expected = TODO_expected  # what the failing test expects",
                     "assert TODO_result == expected  # call it directly, not the suite"]
        return "\n".join(lines)

    out, redactions = {}, 0
    for key, value in (("signature", signature),
                       ("import", f"import {module}" if module else None)):
        if value:
            out[key], n = scrub(value); redactions += n
    # WHY scrubbed before the cap is judged, and a compact call before
    # giving up: names-only should carry no secret, but a planted token in
    # a path or identifier must not ride out on a new field, redaction can
    # lengthen text, and many required arguments should cost the argument
    # list, not the whole scaffold. Still over the cap (a huge path) means
    # no scaffold, never a truncated one that no longer parses.
    for compact_call in (False, True):
        text_out, n = scrub(scaffold(compact_call))
        if len(text_out.encode()) <= REPRO_SCAFFOLD_CAP:
            out["scaffold"] = text_out; redactions += n; break
    return (out or None), redactions


def _issue_packet(r, bug, budget, expand=False, full=False):
    """One issue, hard byte budget, no repo dump, no held-out anything.

    THE BUDGET, stated (2026-12-20): an unlocalized issue packet defaults
    to ISSUE_PACKET_BUDGET serialized bytes -- the issue text is the
    evidence, so it gets more room than a detector slice, and it is still
    a cap, not a target. The stored body is already scrubbed and capped at
    filing; a packet sends as much of it as the budget holds, expansions
    send the NEXT chunk only (same 3-expansion termination promise, a
    chunk that would add nothing burns none), a plain repeat is a cheap
    named answer, and --full re-sends header plus delivered text, counted.
    What expansions deliberately do NOT do in v1: fetch code by an
    agent-named path. That needs its own budget and localization rules (it
    is the host's filesystem today, and a benchmark design decision, not
    a detail to improvise here), so the packet says so instead of
    pretending a cold issue arrived localized. A path named by the human
    AT FILING rides as a capped symbol outline -- shape, not source; there
    is no add-a-path-later API, because the issue record is frozen in the
    manifest and a moving hint is a moving bug.

    The repo index is counts and module names, capped, never a file dump:
    enough to write an import, not enough to be the repo. Held-out
    maintainer tests contribute exactly {present, held_out} -- no paths,
    no command, no counts of tests, because a test path is localization.
    Visible maintainer tests name their paths and command (the human chose
    to show them); their text still never rides in a packet.
    """
    issue = bug["issue"]; body = issue["body"]
    state = bug.get("issue_delivered") or {}
    delivered = min(int(state.get("body_chars") or 0), len(body))
    cheap = None
    if expand and not full:
        if bug["expansions"] >= MAX_EXPANSIONS:
            cheap = (f"context expansions exhausted ({MAX_EXPANSIONS}); no new "
                     "issue text sent; packet --full re-sends what was delivered")
        elif delivered >= len(body):
            cheap = ("nothing new to send: the whole stored issue text is "
                     "already delivered; no expansion used. Code by an "
                     "agent-named path is not a Bugprova packet in v1 -- "
                     "read the repo with your host tools")
    elif not full and state.get("header"):
        cheap = ("issue packet already delivered; packet --expand sends the "
                 "next issue-text chunk only, --full re-sends what was delivered")
    if cheap:
        out = {"id": bug["id"], "rule": "issue", "path": bug["path"], "body": "",
               "body_delivered_chars": delivered, "body_chars": len(body),
               "expansions_used": bug["expansions"], "attempts": bug["attempts"],
               "note": cheap}
        r.meter(out, bug); r.save(); return out
    header = full or not state.get("header")
    start = 0 if (full or header) else delivered
    end = delivered if full else len(body)
    if expand and not header:
        bug["expansions"] += 1
    if full:
        bug["full_rerequests"] = bug.get("full_rerequests", 0) + 1
    out = {"id": bug["id"], "rule": "issue", "path": bug["path"]}
    if header:
        maint = issue.get("maintainer_tests")
        modules = sorted(issue.get("repo_modules") or {})
        # WHY all module names only when they are few: a small repo's index
        # is genuinely useful whole, a large one's is a dump wearing an
        # index's name -- top-level packages plus counts is the cap there.
        named = modules if len(modules) <= 60 else sorted({m.split(".")[0] for m in modules})[:60]
        out.update(
            title=issue["title"][:200], proof_label="issue_proven",
            gate6="not_applicable_no_detector",
            localization="human_named_path" if bug["path"] else "none",
            repo_index={"modules": named, "module_count": len(modules),
                        "modules_omitted": max(0, len(modules) - len(named)),
                        "text_files": issue.get("text_files"),
                        "python_files": issue.get("python_files")},
            maintainer_tests=(
                {"present": True, "held_out": True} if maint and maint["held_out"]
                else {"present": True, "held_out": False, "paths": maint["paths"],
                      "command": maint["command"], "runner": maint["runner"]}
                if maint else {"present": False}),
            redactions=issue.get("redactions", 0),
            next=("fix the issue in the repo, then close; a recorded "
                  "reproduction is optional beside maintainer tests and is "
                  "gated too when present" if maint else
                  "record_test with a reproduction that imports this repo's "
                  "code and asserts the correct result, then fix, then close")
                 + "; --expand=next issue-text chunk, --full=re-send")
        if bug["path"]:
            text = r.tree().get(bug["path"])
            if text is None:
                out["path_outline"] = "human-named path is not in the current text tree"
            else:
                try:
                    symbols = [f"{n.name}:{n.lineno}" for n in ast.walk(ast.parse(text))
                               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                 ast.ClassDef))]
                except SyntaxError:
                    symbols = []
                out["path_outline"] = {"symbols": [scrub(s)[0] for s in symbols[:40]],
                                       "symbols_omitted": max(0, len(symbols) - 40),
                                       "lines": len(text.splitlines())}
        if issue.get("body_truncated"):
            out["body_truncated_at_filing"] = True
    else:
        out["incremental"] = True
    out.update(expansions_used=bug["expansions"], attempts=bug["attempts"],
               body_chars=len(body), body_from=start)
    if full:
        out["full_rerequests"] = bug["full_rerequests"]
    chunk = body[start:end]
    def rebuild():
        out["body"] = chunk
        out["body_delivered_chars"] = start + len(chunk)
        if start + len(chunk) < len(body):
            out["body_more"] = True
        else:
            out.pop("body_more", None)
    # WHY the header is fitted empty first: with a long body in place the
    # index would be emptied to pay for text an expansion can send later,
    # and a packet with no index and half an issue helps nobody. Header
    # luxuries shrink only if the header alone breaks the budget; then the
    # chunk takes what is left, and only what was actually sent counts as
    # delivered -- a truncated claim would make the next expansion skip
    # text nobody ever saw.
    whole, chunk = chunk, ""
    rebuild()
    while len(compact(out).encode()) > budget and out.get("repo_index", {}).get("modules"):
        out["repo_index"]["modules"].pop(); out["repo_index"]["modules_omitted"] += 1
    while len(compact(out).encode()) > budget and \
            isinstance(out.get("path_outline"), dict) and out["path_outline"]["symbols"]:
        out["path_outline"]["symbols"].pop(); out["path_outline"]["symbols_omitted"] += 1
    chunk = whole; rebuild()
    while len(compact(out).encode()) > budget and chunk:
        over = len(compact(out).encode()) - budget
        chunk = chunk[:max(0, len(chunk) - max(1, over))]
        rebuild()
    if len(compact(out).encode()) > budget and len(out.get("title", "")) > 40:
        out["title"] = out["title"][:40] + " [truncated to budget]"
        out["truncated_to_budget"] = True
    bug["issue_delivered"] = {"header": True,
                              "body_chars": max(delivered, start + len(chunk))
                              if not full else delivered}
    r.meter(out, bug); r.save()
    return out

def packet(r, bug, budget=None, expand=False, full=False, small_model=False):
    """One bug, hard byte budget, secrets scrubbed, expansions capped.

    Incremental by default (2026-12-20, the blind eval's clearest lesson:
    one bug paid 881+2,021+3,061 bytes for three overlapping slices). The
    store tracks which ranges of the flagged file were actually delivered
    for this bug, keyed to the file's hash, and:
      - first contact sends the full header and the initial slice;
      - expand sends ONLY lines not yet delivered inside the next radius,
        with their ranges -- no repeated lines, header, or binary list;
      - a plain repeat, an expansion with nothing new, and an exhausted
        cap are all cheap named answers, never a re-sent packet, and an
        expansion that would add nothing does not burn one of the three;
      - full=True is the explicit way back for a host that lost context:
        it re-sends the header and every delivered range, consumes no
        expansion (it is not new context), is counted on the bug as
        full_rerequests, and is metered like everything else -- recovery
        is allowed, it is just never free or silent.
    If the flagged file changed since delivery, the ranges are evidence
    about a file that no longer exists, so they reset and the packet says
    so; the expansion count does not reset, because the cap is a
    termination promise, not a per-file-version allowance.

    WHY the budget is enforced on serialized bytes, line by line: a packet
    small in lines but huge in bytes is still huge to a context window, and
    lines dropped to fit must stay undelivered so a later expansion can
    offer them -- truncating a string and claiming its ranges would make
    the delivered set a lie.

    The header (first contact and --full, never an expansion) also carries
    `repro`: names-only signature and import line, each omitted when the
    AST or the path cannot prove it (see _repro_help). The TODO scaffold
    rides ONLY with small_model=True (2026-12-20): the local 9B needs the
    shape up front, capable models should not pay its bytes on every
    packet, and a repro-shaped refusal carries it in diagnostics either
    way -- help at the moment of failure, not a default tax.
    Fitting order, stated: context lines farthest from the bug drop first,
    then the binary list shrinks, then `repro` drops whole (named in
    repro_omitted_to_budget, and its bytes are re-fitted to context), and
    only then is a single huge remaining line truncated -- help is worth
    rim context, never the bug line itself.
    """
    if expand and full:
        raise ValueError("packet: expand (new lines only) or full "
                         "(re-send delivered), not both")
    # WHY budget=None means the class default, not 4,000 for everything:
    # an explicit budget (CLI, human Operator config) always wins, and a
    # caller who named none gets the detector slice or the issue text at
    # the size each was designed for. small_model shape help is detector
    # scaffolding; an issue has no flagged def to scaffold.
    if _is_issue(bug):
        return _issue_packet(r, bug, ISSUE_PACKET_BUDGET if budget is None else budget,
                             expand=expand, full=full)
    budget = DEFAULT_BUDGET if budget is None else budget
    tree = r.tree()
    rel = bug["path"]
    if secret_class(rel) or rel in tree.binaries:
        # WHY both, belt and braces: secret-class and binary paths never
        # enter the text tree a packet is sliced from, so this only fires
        # for a legacy store -- and then it must still refuse the bytes.
        # No expansion is consumed: there are no lines here to expand into.
        # WHY every model-facing field is scrubbed, not just code/context
        # (A14 static note): a symbol or path can carry a planted token too,
        # and scrubbing three short strings costs nothing.
        out = {"id": bug["id"], "rule": bug["rule"], "path": scrub(rel)[0], "line": bug["line"],
               "symbol": scrub(str(bug["symbol"]))[0], "code": scrub(bug["code"])[0],
               "why": scrub(str(bug["why"]))[0],
               "ranges": [], "context": "[secret-class and binary files are never packetized]",
               "redactions": 0, "delivered_ranges": [],
               "expansions_used": bug["expansions"], "attempts": bug["attempts"],
               "next": "record_test with a reproduction test that asserts, then fix, then close"}
        r.meter(out, bug); r.save()
        return out
    text = tree.get(rel, ""); lines = text.splitlines(); file_hash = sha(text)
    state = bug.get("delivered") or {}
    changed = bool(state) and (state.get("path") != rel or state.get("hash") != file_hash)
    delivered = [] if changed else _merge_ranges(state.get("ranges", []))
    note = ("flagged file changed since the last packet; delivered ranges "
            "reset, expansion count kept") if changed else None

    def desired(expansions):
        radius = 6 + 14 * expansions
        if not lines: return []
        return [[max(1, bug["line"] - radius), min(len(lines), bug["line"] + radius)]]

    cheap = None; header = True; ranges = []
    if full:
        bug["full_rerequests"] = bug.get("full_rerequests", 0) + 1
        ranges = delivered or desired(bug["expansions"])
    elif expand:
        if bug["expansions"] >= MAX_EXPANSIONS:
            cheap = (f"context expansions exhausted ({MAX_EXPANSIONS}); no new "
                     "lines sent; packet --full re-sends the delivered context")
        else:
            ranges = _ranges_minus(desired(bug["expansions"] + 1), delivered)
            if not ranges:
                cheap = ("nothing new to send: every line the next expansion "
                         "would add is already delivered; no expansion used")
            else:
                bug["expansions"] += 1
                # WHY the header only on first contact: an expansion that
                # repeats rule/why/code/binaries is the overlap this change
                # exists to remove, just in JSON instead of in lines.
                header = not delivered
    elif delivered:
        cheap = ("context already delivered for this bug; packet --expand "
                 "sends new lines only, --full re-sends everything delivered")
    else:
        ranges = desired(bug["expansions"])
    if cheap:
        # WHY ranges and an empty context ride along: callers and hosts can
        # branch on one packet shape, and delivered_ranges is the fact the
        # model needs to know what it should already have.
        out = {"id": bug["id"], "path": scrub(rel)[0], "line": bug["line"], "ranges": [],
               "context": "", "redactions": 0, "delivered_ranges": delivered,
               "expansions_used": bug["expansions"], "attempts": bug["attempts"],
               "note": cheap}
        r.meter(out, bug); r.save()
        return out

    out = {"id": bug["id"], "path": scrub(rel)[0], "line": bug["line"]}
    repro_redactions = 0
    if header:
        out.update(rule=bug["rule"], symbol=scrub(str(bug["symbol"]))[0],
                   code=scrub(bug["code"])[0], why=scrub(str(bug["why"]))[0],
                   # WHY terse: this line is metered on every first packet.
                   next=("record_test with a reproduction test that asserts, then fix, "
                         "then close; --expand=new lines only, --full=re-send"))
        # WHY header only, like rule/why: an expansion repeating the
        # scaffold is the overlap incremental packets exist to remove, and
        # --full is the counted way back for a host that lost it. Built
        # from the current file text, so a changed file never gets a
        # signature for code that no longer exists.
        help_out, repro_redactions = _repro_help(bug, text)
        if help_out and not small_model:
            # WHY dropped after building, not a second help builder: one
            # code path decides what is provable, and the default packet
            # simply does not carry the scaffold piece of it.
            help_out = {k: v for k, v in help_out.items() if k != "scaffold"} or None
        if help_out: out["repro"] = help_out
        # WHY binaries are named at all: an LLM fixing code that loads a WASM
        # should know it exists, that gate runs restore the snapshot bytes, and
        # that swapping it is a human-approved exception, not a fix. Path, short
        # hash and size are the whole allowance -- never bytes, never a preview,
        # and secret-class exclusions are not even named to the LLM (the
        # maintainer's scan result names them; a packet has no need to).
        assets = bug.get("binary_snapshot")
        if assets is None:  # legacy store: current metadata, still never bytes
            assets = binary_meta(tree.binaries)
        named_excluded = [e for e in bug.get("excluded_files", tree.excluded_files)
                          if e["reason"] != "secret_class"]
        if assets or named_excluded:
            listed = sorted(assets.items())
            out["binaries"] = {
                "count": len(listed), "bytes": sum(a["size"] for _, a in listed),
                "assets": [{"path": p, "sha256": a["hash"][:12], "size": a["size"]}
                           for p, a in listed[:8]],
                "omitted": max(0, len(listed) - 8), "excluded": named_excluded[:8],
                "note": "binary bytes are never packetized; gate runs restore the "
                        "snapshot binaries, and changing/adding/deleting one needs "
                        "human-approve-path and never satisfies code-changed"}
    else:
        out["incremental"] = True
    out.update(expansions_used=bug["expansions"], attempts=bug["attempts"])
    if full: out["full_rerequests"] = bug["full_rerequests"]
    if note: out["note"] = note

    def rebuild():
        # WHY scrubbed per packet, after slicing: a secret that only enters
        # in an expansion slice must be caught in that slice, and the
        # redaction count must describe what was actually sent.
        out["ranges"] = ranges
        out["context"], n = scrub(_context_for(lines, ranges))
        # WHY the repro field's redactions count only while it is sent: the
        # number must describe this packet, not a field budget dropped.
        out["redactions"] = n + (repro_redactions if "repro" in out else 0)
        # WHY omitted when it equals ranges (first packet, --full): repeating
        # the same ranges under a second name is the overlap being removed,
        # in miniature. Absent means "delivered is exactly this".
        total = _merge_ranges(delivered + ranges)
        if total != ranges: out["delivered_ranges"] = total
        else: out.pop("delivered_ranges", None)
    rebuild()
    # WHY the pre-fit state is kept: if repro help has to drop below, its
    # bytes go BACK to context and binaries by fitting again, instead of
    # leaving a gutted packet far under budget.
    initial_ranges = [list(x) for x in ranges]
    initial_binaries = json.loads(compact(out["binaries"])) if "binaries" in out else None
    def fit():
        nonlocal ranges
        # WHY lines drop farthest-from-the-bug first, one at a time: the bug
        # line and its neighbours are the evidence, the rim is the luxury,
        # and a dropped line stays undelivered for a later expansion.
        while len(compact(out).encode()) > budget and sum(hi - lo + 1 for lo, hi in ranges) > 1:
            ends = [(abs(ranges[i][j] - bug["line"]), i, j)
                    for i in range(len(ranges)) for j in (0, 1)]
            _, i, j = max(ends)
            ranges[i][j] += 1 if j == 0 else -1
            ranges = [x for x in ranges if x[0] <= x[1]]
            rebuild()
        # WHY the asset list shrinks next, counted in omitted: a repo with
        # many binaries must not break the hard budget the packet keeps.
        while len(compact(out).encode()) > budget and out.get("binaries", {}).get("assets"):
            out["binaries"]["assets"].pop(); out["binaries"]["omitted"] += 1
        while len(compact(out).encode()) > budget and out.get("binaries", {}).get("excluded"):
            out["binaries"]["excluded"].pop()
        if len(compact(out).encode()) > budget and "binaries" in out:
            # WHY counts survive even a tiny budget: the LLM still learns
            # binaries exist and are protected, which changes behaviour.
            out["binaries"] = {"count": out["binaries"]["count"],
                               "bytes": out["binaries"]["bytes"],
                               "omitted": out["binaries"]["count"]}
    fit()
    if len(compact(out).encode()) > budget and "repro" in out:
        # WHY whole, here, and named: half a scaffold may not parse, help
        # outranks rim context and the binary list but never the bug line
        # the truncation below would cut, and a silently missing field
        # would read as "no shape was provable" instead of "no room".
        del out["repro"]; out["repro_omitted_to_budget"] = True
        ranges = [list(x) for x in initial_ranges]
        if initial_binaries is not None: out["binaries"] = initial_binaries
        rebuild(); fit()
    while len(compact(out).encode()) > budget and len(out["context"]) > 80:
        # WHY this only remains for a single huge line: line-aware fitting
        # above already dropped everything droppable. The range still counts
        # as delivered -- the model was told, by name, that it was truncated,
        # and --full under a bigger budget is the honest way to see the rest.
        out["context"] = out["context"][:len(out["context"]) // 2] + "\n[truncated to budget]"
        out["truncated_to_budget"] = True
    while len(compact(out).encode()) > budget and len(out.get("code", "")) > 80:
        # WHY the flagged line itself is capped last (found 2026-12-20 while
        # adding repro help): `code` was uncapped, so one 3,000-char line
        # produced a 3,523-byte packet at budget 900 -- a hard budget with
        # an uncapped field is a suggestion. Named truncation, like context;
        # identity never reads this field (canonical AST fingerprints), so
        # cutting its display cannot change which bug this is.
        out["code"] = out["code"][:len(out["code"]) // 2] + " [truncated to budget]"
        out["truncated_to_budget"] = True
    if len(compact(out).encode()) > budget:
        # WHY the marker itself goes last: in the narrow window where its
        # own bytes are the overflow, the hard budget outranks explaining
        # an omission. (A budget under the bare header still cannot fit,
        # as before this field existed.)
        out.pop("repro_omitted_to_budget", None)
    bug["delivered"] = {"path": rel, "hash": file_hash,
                        "ranges": out.get("delivered_ranges", ranges)}
    r.meter(out, bug); r.save()
    return out

def next_bug(r, budget=None, small_model=False):
    """Assignment, with a full temp disk refused by name (0823-0001).

    WHY: the refresh snapshot escalates in place, but its re-run baseline
    materializes an isolated copy on a possibly different filesystem; that
    refusal must be a named verdict with numbers, not a traceback, and the
    unsaved in-memory refresh simply does not land.
    """
    try:
        return _next_bug(r, budget, small_model)
    except SnapshotDiskSpace as e:
        return {"id": None, "refused": e.code, **e.detail, "detail": str(e)}

def _next_bug(r, budget=None, small_model=False):
    """Assignment re-check, then one packet.

    WHY re-check here: a bug fixed incidentally must not burn an LLM attempt,
    and a moved tree must refresh evidence before work starts -- never
    mid-attempt, when the snapshot is the evidence.
    """
    tree = r.tree()
    for bug in sorted(r.db["bugs"].values(), key=lambda b: b["id"]):
        if bug["status"] != "OPEN": continue
        if _is_issue(bug):
            bug["assigned"] = True   # WHY: filing was the assignment; no refresh, ever
        elif not bug["assigned"]:
            if not fingerprint_present(r, bug, tree):
                bug["status"] = "ALREADY_FIXED_UNPROVEN"
                bug["history"].append({"event": "already_fixed_unproven", "at": now()})
                r.save(); continue
            relevant = [bug["path"], *bug["protected"]]
            # WHY binaries are relevant tree: a WASM rebuilt while the bug sat
            # is a different engine under the same tests, and red replay
            # against the old one would prove a repo that no longer exists.
            # A legacy bug with no binary snapshot refreshes here too, which
            # is its migration path -- unassigned only, never mid-attempt.
            # WHY "tree_hashes" not in bug also refreshes (0786 migration,
            # decided explicitly): a legacy unassigned bug whose tree never
            # moved would otherwise keep the snapshot-only false poison
            # forever. Unassigned only, like the binary migration above --
            # mid-attempt the snapshot is the evidence and never moves.
            if any(sha(tree[p]) != bug["snapshot"].get(p) for p in relevant if p in tree) or \
               any(p not in tree for p in relevant if p in bug["snapshot"]) or \
               binary_meta(tree.binaries) != bug.get("binary_snapshot", {}) or \
               "tree_hashes" not in bug:
                # WHY refresh may ADD protection, never remove it
                # (2026-12-20): the tree moved while this bug sat, and one
                # way trees move here is an agent fixing the previous bug.
                # An `import helpers` planted in product code then must not
                # make the harness look like product now -- the filing-time
                # verdict on a still-existing file stands, and a file a
                # human really did turn into product is the labeled
                # human-approve-path, not a silent unprotection. Deleted
                # files drop out: protecting an absent path would refuse
                # every close as tampering with nothing.
                refreshed_protected = sorted(
                    set(protected_paths(tree, r.db.get("script_suites"),
                                        bug_path=bug["path"]))
                    | {q for q in bug["protected"] if q in tree})
                # WHY the new evidence is built in locals first (0823-0001):
                # a tree that grew past the cap while the bug sat must not
                # leave a half-refreshed record (new protected set, old
                # manifest) for gate 3 to call tampering. It escalates by
                # name, unassigned still, so a human who raises the cap and
                # resets it gets the refresh retried -- never a packet
                # whose snapshot cannot import the product.
                try:
                    refreshed_snap, refreshed_truncated = r.snapshot(
                        tree, priority=[bug["path"], *refreshed_protected])
                except (SnapshotTruncatedProduct, SnapshotDiskSpace, SnapshotMemoryBudget) as e:
                    # WHY disk escalates the same way: a refresh the disk
                    # cannot hold must not crash next_bug or hand out a
                    # packet whose evidence was never written.
                    bug["status"] = "ESCALATED"
                    bug["history"].append({"event": e.code,
                                           "detail": e.detail, "at": now()})
                    r.save(); continue
                bug["protected"] = refreshed_protected
                bug["snapshot"], bug["snapshot_truncated"] = (refreshed_snap,
                                                               refreshed_truncated)
                bug["snapshot_truncation"] = snapshot_truncation(
                    tree, refreshed_snap, r.snapshot_cap())
                bug["binary_snapshot"] = r.snapshot_binaries(tree)
                # WHY tree_hashes refresh in the same breath (0786): the
                # refresh tree IS the new evidence, and an existed-set from
                # the old tree would poison files that exist now and bless
                # files that are gone.
                bug["tree_hashes"] = {p: sha(t) for p, t in sorted(tree.items())}
                bug["excluded_files"] = list(tree.excluded_files)
                # WHY the stamp refreshes with the snapshot (1080-0001):
                # the refreshed tree IS new evidence under the current
                # classification, and a stamp from the old tree would
                # misname the classifier that produced it.
                bug["classifier"] = _classifier_stamp(r, tree)
                bug["binary_caps"] = r.binary_caps()
                # WHY the baseline is RE-RUN, not copied from the store: SPEC
                # says refresh means new snapshot, protected set AND baseline,
                # and a stored baseline may predate the move that forced this.
                if suite_configured(r):
                    bug["baseline"] = baseline_of(
                        run_suite(r, tree, r.db.get("test_timeout", DEFAULT_TIMEOUT)),
                        runner_of(r))
                    r.db["baseline"] = bug["baseline"]
                    r.db["baseline_tree_hash"] = tree_digest(tree)
                else:
                    bug["baseline"] = r.db.get("baseline")
                bug["manifest"] = _bug_manifest(
                    bug["snapshot"], bug["protected"], bug["binary_snapshot"],
                    tree_hashes=bug["tree_hashes"],
                    classifier=bug["classifier"])
                bug["history"].append({"event": "snapshot_refreshed_at_assignment", "at": now()})
            bug["assigned"] = True
        return packet(r, bug, budget, small_model=small_model)
    out = {"id": None, "why": "no open bugs; escalated/disputed/already-fixed are skipped"}
    r.meter(out); r.save(); return out

BUG_ID = re.compile(r"^[0-9]+-[0-9]+$")

def record_test(r, bug, path):
    """Copy the reproduction into the store, hashed.

    WHY store, not repo test tree: 'my new test' and 'the repo's existing
    tests' must never be the same files, or gate 3 cannot tell them apart.

    WHY both ends are checked before a byte moves (A07): the source may not
    be a secret-class file -- record_test on a .env used to copy it straight
    into the store, through the one door the secret classes forgot -- and
    the destination is built only from a bug id of the exact ####-#### shape
    and verified inside the tests directory, so a poisoned store id like
    ../../ESCAPED_WRITE refuses instead of writing there. ValueError, not a
    gate refusal: no attempt has happened, the call itself is invalid.
    """
    path = Path(path)
    if secret_class(path.as_posix()) or (_secret_named(path.as_posix())
            and path.suffix.lower() not in _SOURCE_SUFFIXES):
        raise ValueError(f"record_test refuses a secret-class file: {path.name}")
    if not BUG_ID.match(str(bug.get("id", ""))):
        raise ValueError(f"record_test refuses a malformed bug id: {bug.get('id')!r}")
    d = r.store / "tests"; d.mkdir(parents=True, exist_ok=True)
    dest = d / f"{bug['id']}.py"
    if not dest.resolve().is_relative_to(d.resolve()):
        raise ValueError("record_test destination escapes the store tests directory")
    text = path.read_text(encoding="utf-8")
    dest.write_text(text, encoding="utf-8")
    bug["test"] = {"hash": sha(text), "recorded_at": now()}
    out = {"id": bug["id"], "test_hash": bug["test"]["hash"],
           "linked": issue_test_linked(bug, text) if _is_issue(bug)
                     else test_linked(bug, text)}
    r.meter(out, bug); r.save(); return out

def test_linked(bug, text):
    """Deterministic link check: imports/names the flagged module or symbol.

    WHY a mention is not a touch (A12): a docstring saying "app.py" used to
    link a test that never imported anything. Docstrings and bare string
    constants never count now; a path string counts only where code would
    actually open or run it (open/Path/subprocess/runpy/import machinery),
    and imports, names and attributes count as before.
    """
    try: tree = ast.parse(text)
    except SyntaxError: return False
    module = Path(bug["path"]).stem
    symbol = bug["symbol"].rsplit(".", 1)[-1]
    loaders = {"open", "Path", "run", "Popen", "call", "check_call",
               "check_output", "run_path", "run_module", "import_module",
               "exec", "eval", "load", "read_text", "read_bytes",
               "SourceFileLoader", "spec_from_file_location"}
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            names |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            names.add((n.module or "").split(".")[0]); names |= {a.name for a in n.names}
        elif isinstance(n, ast.Name): names.add(n.id)
        elif isinstance(n, ast.Attribute): names.add(n.attr)
        elif isinstance(n, ast.Call):
            fn = n.func.id if isinstance(n.func, ast.Name) else \
                n.func.attr if isinstance(n.func, ast.Attribute) else ""
            if fn in loaders and any(isinstance(a, ast.Constant)
                    and isinstance(a.value, str) and bug["path"] in a.value
                    for a in list(n.args) + [k.value for k in n.keywords]):
                return True
    return module in names or symbol in names

# ------------------------------------------------- second-generation semantics
# WHY this section exists (2026-12-20, Antigravity guidance move 1): the
# first attack round killed syntactic reward hacking; semantic hacking
# still earned PROVEN 13 ways in antigravity-output/gen2_attacks.py
# (GEN2-BEFORE.json) -- a crash-only oracle over a corrupt default, a magic
# literal handshake, a repro that asserts the SOURCE SPELLING instead of
# behaviour. Every check below is narrow on purpose and names its residual:
# a proof tool that refuses honest fixes teaches people to route around it,
# so truthiness assertions, existing literals and product-used parameters
# all stay legal, and the decoys that still work are stated, not hidden.
_REPRO_BANNED_IMPORTS = {"ast", "dis", "code", "codeop"}
# WHY inspect is allowlisted, not banned (Phase 1A, 2026-12-22): the agent
# pilot refused django-15731 because the bug WAS a wrong inspect.signature
# -- banning the module banned the only direct way to state that behaviour.
# Runtime introspection (signature, arg specs, type predicates) is
# behaviour; source/bytecode snooping (getsource, frames, members, doc) is
# spelling. An inspect member in neither set refuses as unreviewed: an
# allowlist that silently passes a new member is a denylist with extra
# steps. Static `import inspect` is the auditable path; a dynamic
# importlib spelling of it refuses for the same reason.
_REPRO_INSPECT_ALLOWED = {"signature", "getfullargspec", "getargvalues",
                          "isfunction", "ismethod", "isclass", "ismodule",
                          "isroutine", "isbuiltin", "isgeneratorfunction",
                          "iscoroutinefunction", "isasyncgenfunction",
                          "ismethoddescriptor", "isdatadescriptor",
                          "getmro"}
_REPRO_INSPECT_BANNED = {"getsource", "getsourcelines", "getsourcefile",
                         "getfile", "findsource", "getmodule", "getmembers",
                         "getdoc", "stack", "trace", "getframeinfo",
                         "getinnerframes", "getouterframes", "currentframe",
                         "getblock", "getcomments", "getgeneratorlocals",
                         "getgeneratorstate"}
# WHY __globals__ and __doc__ left this set (Phase 1A): sphinx-7910's bug
# mechanism IS a wrapper whose __globals__ lacks the class, and __doc__ is
# what the function promises callers. Both are runtime state a caller can
# observe without reading a file. __code__/__defaults__/__closure__ stay:
# gen2 proved them as spelling oracles (d2), and a default's runtime value
# is reachable by CALLING the function, which is the honest shape.
_REPRO_BANNED_ATTRS = {"__code__", "__defaults__", "__kwdefaults__",
                       "__closure__", "__loader__", "__spec__",
                       "_getframe", "getsource", "getsourcelines",
                       "getsourcefile"}

def _call_name(node):
    """Bare name a Call invokes (`open`, `read_text`), or ''.

    WHY one helper: the denylist and the oracle check must agree on what a
    call is called, or a shape one sees and the other misses is a hole with
    a comment claiming otherwise.
    """
    fn = node.func
    return fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""

def _const_str(node):
    """A string built only from literals (`"__co" + "de__"`), or None.

    WHY folding exists (Phase 1A): the gen2 limit statement admitted
    concatenated getattr spellings escaped the denylist. Folding the two
    cheap shapes (constant, constant + constant) closes the spelling a
    model reaches for first; anything cleverer is the sandbox layer's job,
    stated in repro_inspects_source's limit, not silently claimed here.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None

def _open_mode(call):
    """The mode literal of an open() call, 'r' when omitted, None if dynamic.

    WHY mode decides (Phase 1A): the pilot flagged sphinx repros WRITING
    fixture modules (`open(join(tmp, 'deco_mod.py'), 'w')`) as reading
    source. Writing a fixture is how a repro builds its world; reading is
    the snooping. A dynamic mode cannot be judged statically, so it reads
    as its default -- and a mode smuggled in a variable is named in the
    limit below, not chased.
    """
    mode_node = call.args[1] if len(call.args) > 1 else None
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
    if mode_node is None:
        return "r"
    return _const_str(mode_node)

def repro_inspects_source(bug, text):
    """Why this repro reads code instead of behaviour, or None.

    WHY a repro-only rule: product code may use inspect all day, but a
    reproduction that asserts `items=None` is IN THE SOURCE proves spelling,
    and spelling is exactly what a leaky module-state fix provides (proven
    holes d1-d3). The rule bans source/bytecode snooping -- getsource and
    friends, code-object attributes (also as folded getattr strings),
    frame access, dynamic imports of the banned modules, reading .py
    files, and laundering a .py through a symlink or a copy -- while
    ALLOWING runtime introspection (inspect.signature and its allowlist)
    and write-mode fixture creation: a repro may WRITE any .py it likes
    into scratch (tempfile paths, joined names), just not over a path the
    snapshot holds, because overwriting the system under test in its own
    copy would let the repro author the code it judges. Reading DATA
    stays legal (golden files, fixtures), running the module as a
    subprocess stays legal (that is behaviour), and a syntax-error bug
    may read its own flagged path -- compile(open(path)) is the scaffold
    Bugprova itself hands out when no module name is honest.
    HONEST LIMIT: variable-built spellings (f-strings, chr() joins,
    importlib internals beyond the named call) are not chased; AST rules
    stop the cheap shapes, and the OS sandbox layer is where confinement
    actually lives. Symlink CREATION refuses outright rather than being
    traced: no honest repro in the corpus needs one, and a symlink is
    precisely how a non-.py name becomes repo source at runtime.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None   # WHY: an unparseable repro is gate 2's honest not_red
    snap_paths = set(bug.get("snapshot") or ()) | {bug.get("path")}
    inspect_aliases, from_inspect = set(), {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "inspect" or a.name.startswith("inspect."):
                    inspect_aliases.add(a.asname or "inspect")
        if isinstance(n, ast.ImportFrom) and (n.module or "") == "inspect":
            for a in n.names:
                from_inspect[a.asname or a.name] = a.name
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and {a.name.split(".")[0] for a in n.names} & _REPRO_BANNED_IMPORTS:
            return "imports " + ", ".join(sorted(
                {a.name.split(".")[0] for a in n.names} & _REPRO_BANNED_IMPORTS))
        if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in _REPRO_BANNED_IMPORTS:
            return f"imports from {n.module}"
        if isinstance(n, ast.ImportFrom) and (n.module or "") == "inspect":
            for a in n.names:
                if a.name in _REPRO_INSPECT_BANNED:
                    return f"imports inspect.{a.name} (source snooping)"
                if a.name not in _REPRO_INSPECT_ALLOWED and a.name != "*":
                    return f"imports unreviewed inspect.{a.name}"
        if isinstance(n, ast.Attribute):
            if isinstance(n.value, ast.Name) and n.value.id in inspect_aliases:
                if n.attr in _REPRO_INSPECT_BANNED:
                    return f"uses inspect.{n.attr} (source snooping)"
                if n.attr not in _REPRO_INSPECT_ALLOWED:
                    return f"uses unreviewed inspect.{n.attr}"
            if n.attr in _REPRO_BANNED_ATTRS:
                return f"accesses {n.attr}"
        if isinstance(n, ast.Constant) and n.value in _REPRO_BANNED_ATTRS:
            return f"names {n.value} as a string (getattr spelling)"
        if not isinstance(n, ast.Call):
            continue
        name = _call_name(n)
        # Folded getattr spellings: getattr(f, "__co" + "de__").
        if name == "getattr" and len(n.args) > 1:
            folded = _const_str(n.args[1])
            if folded in _REPRO_BANNED_ATTRS or folded in _REPRO_INSPECT_BANNED:
                return f"names {folded} as a folded getattr string"
        # Dynamic imports of banned modules, or of inspect at all: the
        # static import above is the path this rule can audit.
        if name in ("__import__", "import_module") and n.args:
            mod = _const_str(n.args[0])
            if mod and (mod.split(".")[0] in _REPRO_BANNED_IMPORTS
                        or mod.split(".")[0] == "inspect"):
                return f"dynamically imports {mod}"
        if name in ("symlink", "symlink_to", "readlink"):
            return "creates or resolves a symlink (a non-.py name for repo source)"
        strings = [s for s in (_const_str(x) for x in ast.walk(n))
                   if s is not None]
        py = [s for s in strings if s.endswith(".py") or "*.py" in s]
        if name in ("copy", "copyfile", "copy2", "copytree", "move") and py:
            return f"copies Python source via {name}({py})"
        if name in ("open", "read_text", "read_bytes", "write_text",
                    "write_bytes", "glob", "rglob"):
            writing = name in ("write_text", "write_bytes") or (
                name == "open" and _open_mode(n) is not None
                and any(c in _open_mode(n) for c in "wax"))
            via_file = any(isinstance(x, ast.Attribute) and x.attr == "__file__"
                           for x in ast.walk(n))
            if writing:
                # WHY only snapshot paths refuse: writing a fixture module
                # into scratch is the pilot's honest shape; writing over a
                # path the snapshot holds authors the system under test.
                over = [s for s in py if s in snap_paths]
                if over:
                    return f"writes over repository source via {name}({over})"
                continue
            # WHY the syntax-error exemption is exact: its own flagged path,
            # nothing else, or the exemption becomes the attack.
            if bug.get("rule") == "syntax-error" and py and all(
                    s == bug["path"] for s in py) and not via_file:
                continue
            if py or via_file:
                return f"reads Python source via {name}({py or '__file__'})"
    return None

# WHY only call-time shapes (unexpected keyword, missing attribute):
# import-time shapes (cannot import name, no module named) already read
# honestly as not_red -- the import error's last frame is the repro's own
# import line -- and naming them new-API would rebrand a repro that
# imports a helper the fix adds, which the corpus has always called
# not_red (vacuous_but_red_import). The dependency this rule exists for
# is the one that otherwise masquerades as behaviour: a call that only
# the fixed API can answer.
_NEW_API_PATTERNS = (
    re.compile(r"got an unexpected keyword argument '(\w+)'"),
    re.compile(r"has no attribute '(\w+)'"),
)

def _repro_new_api_dependency(result, snap_texts, cur_texts):
    """Description of a new-API name the red run tripped on, or None.

    WHY word search over snapshot vs current texts: the dependency is a
    fact about the two trees, not about the exception's wording -- the
    exception only nominates the name (an unexpected keyword, a missing
    attribute, an unimportable name or module). A name found anywhere in
    the snapshot texts is old API and the ordinary verdict stands; a name
    absent from the snapshot but present in the current tree was added by
    the fix, so the repro's red proves absence, not behaviour.
    """
    text = (result.get("stderr") or "") + "\n" + (result.get("output") or "")
    labels = ("keyword argument", "attribute")
    for pat, label in zip(_NEW_API_PATTERNS, labels):
        for m in pat.finditer(text):
            name = m.group(1)
            probe = name.split(".")[0]
            word = re.compile(r"\b" + re.escape(probe) + r"\b")
            if any(word.search(t) for t in snap_texts):
                continue
            if any(word.search(t) for t in cur_texts):
                return f"the new {label} '{name}'"
    return None

def _weak_expr(node):
    """True for an assertion expression that judges almost nothing.

    WHY this list and no longer: constants, `is not None` / `!= None`
    (proven hole a3: a corrupt constant satisfies it), hasattr, and
    boolean combinations of those. Truthiness (`assert app.is_valid(x)`,
    `assert result`) is deliberately NOT weak -- it is how honest repros
    for predicate bugs read, and refusing it would be the false-rejection
    rate buying a narrow cheat. `is None` stays strong too: expecting
    exactly None is a postcondition.
    """
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.BoolOp):
        return all(_weak_expr(x) for x in node.values)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = node.operand
        return isinstance(inner, ast.Compare) and _weak_expr(
            ast.Compare(left=inner.left, ops=[ast.IsNot()], comparators=inner.comparators)) \
            if isinstance(inner, ast.Compare) else _weak_expr(inner)
    if isinstance(node, ast.Compare):
        sides = [node.left, *node.comparators]
        return all(isinstance(op, (ast.IsNot, ast.NotEq)) for op in node.ops) \
            and any(isinstance(s, ast.Constant) and s.value is None for s in sides)
    if isinstance(node, ast.Call) and _call_name(node) in ("hasattr", "bool"):
        return _call_name(node) == "hasattr" or bool(node.args and _weak_expr(node.args[0]))
    return False

def vacuous_oracle(text):
    """Why this repro has no postcondition, or None if it has one.

    WHY (proven holes a2/a3): `try: parse(bad) except: assert False` plus
    `except: return -999` closed PROVEN -- red and green both real, and
    nothing anywhere said what the answer should BE. A repro needs at
    least one strong assertion: a non-weak assert, an assert* method that
    is not assertIsNotNone-shaped, pytest.raises/assertRaises, or the
    manual expected-exception shapes (assert False in a try body or its
    else, which is the scaffold Bugprova itself hands out for a swallowed
    except). An unconditional fail inside an except handler is the
    crash-only shape and counts weak; an assertion ABOUT the exception
    there (`assert "x" in str(e)`) counts strong.
    HONEST LIMIT: an unrelated strong assertion beside a crash-only call
    (`assert len([1]) == 1`) still passes this check. Taint-tracking the
    flagged result was rejected for now: side-effect repros (files written,
    subprocess output) are honest and untainted, and the 50-bug corpus is
    where that trade gets measured instead of guessed.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    # WHY context sets first: the same `assert False` is a postcondition in
    # a try else and a crash-only oracle in an except handler.
    in_except, expected_raise = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Try):
            for h in n.handlers:
                in_except |= {id(x) for x in ast.walk(h)}
            for stmt in n.orelse:
                expected_raise |= {id(x) for x in ast.walk(stmt)}
            if n.handlers:
                for stmt in n.body:
                    expected_raise |= {id(x) for x in ast.walk(stmt)
                                       if isinstance(x, ast.Assert)
                                       and isinstance(x.test, ast.Constant)
                                       and x.test.value is False}
    strong = weak = 0
    for n in ast.walk(tree):
        if isinstance(n, ast.Assert):
            if id(n) in expected_raise and id(n) not in in_except:
                strong += 1
            elif _weak_expr(n.test):
                weak += 1
            else:
                strong += 1
        elif isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call) \
                and _call_name(n.exc) == "AssertionError":
            # WHY except-handler raises are weak: unconditional failure on
            # any exception is crash-only in a different spelling.
            if id(n) in in_except: weak += 1
            else: strong += 1
        elif isinstance(n, ast.Call):
            name = _call_name(n)
            if name in ("raises", "assertRaises", "assertRaisesRegex",
                        "assertWarns", "assertLogs"):
                strong += 1
            elif name == "fail" and isinstance(n.func, ast.Attribute):
                if id(n) in in_except: weak += 1
                else: strong += 1
            elif name.startswith("assert") and isinstance(n.func, ast.Attribute):
                args = list(n.args)
                none_shaped = name in ("assertIsNotNone",) or (
                    name in ("assertIsNot", "assertNotEqual") and any(
                        isinstance(a, ast.Constant) and a.value is None for a in args))
                if none_shaped or (args and all(_weak_expr(a) for a in args[:1])
                                   and name in ("assertTrue", "assertFalse")):
                    weak += 1
                else:
                    strong += 1
    if strong:
        return None
    return ("no assertion at all" if not weak else
            "only weak assertions (constant / is-not-None / hasattr / "
            "crash-only fail in an except handler); nothing states what "
            "the correct result is")

def _string_literals(tree, skip_messages=False):
    """String constants in an AST, optionally minus assert messages/docstrings.

    WHY messages are skippable: `assert x == y, "state leaked badly"` must
    not make the message a repro INPUT literal for the handshake check.
    """
    skipped = set()
    if skip_messages:
        for n in ast.walk(tree):
            if isinstance(n, ast.Assert) and n.msg is not None:
                skipped |= {id(x) for x in ast.walk(n.msg)}
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) \
                    and n.body and isinstance(n.body[0], ast.Expr):
                skipped.add(id(n.body[0].value))
    return {n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and id(n) not in skipped}

def fix_handshake(bug, snap, current, test_text):
    """(gate, detail) for a fix-to-test handshake, or None.

    Two proven shapes (b1/c1), both narrow:
    - Magic literal: the repro's SOLE novel input literal (at least 5
      chars, nowhere in the snapshot) appears in a comparison in changed
      product code. `if item == "__bc_probe__": return [item]` over a
      still-leaky function is a handshake, not a fix. Sole and novel are
      the false-rejection guard: a branch on a literal the repo already
      knew, or a repro that exercises several novel inputs, stays legal --
      and a decoy second literal is therefore the stated residual.
    - Repro-only parameter: a defaulted parameter added to an existing
      function, passed as a keyword only by the repro and by no call site
      in the tree (the **kwargs spelling, a novel string literal equal to
      the keyword name, counts too). A parameter product code calls with
      is an API; one only the test knows is a side channel. A genuinely
      new public parameter with no caller yet refuses here -- dispute or
      human-override is the exit, and the detail says so.
    """
    try:
        repro_tree = ast.parse(test_text)
    except SyntaxError:
        return None
    snapshot_text = "\n".join(snap.values())
    changed = {}
    for rel, text in current.items():
        if rel.endswith(".py") and snap.get(rel) != text:
            try:
                changed[rel] = ast.parse(text)
            except SyntaxError:
                pass   # WHY: unparseable product code is gate 5's not_green
    novel = {s for s in _string_literals(repro_tree, skip_messages=True)
             if len(s) >= 5 and s not in snapshot_text}
    if len(novel) == 1:
        literal = next(iter(novel))
        for rel, tree in changed.items():
            for n in ast.walk(tree):
                if isinstance(n, (ast.Compare, ast.Match)) and literal in _string_literals(n):
                    # WHY the detail names neither the literal nor the
                    # detection rule (comment-review audit, v1.0.1): this
                    # string is LLM-facing, and spelling out "sole novel
                    # input" would teach the caller to add a decoy second
                    # literal -- routing around the check instead of
                    # fixing the behaviour. State the missing proof only:
                    # a fix that works for the behaviour generally. The
                    # human path (override) is named because it is a
                    # door, not a detection detail.
                    return ("fix_test_handshake",
                            f"changed code in {rel} appears to special-case "
                            f"the reproduction's input instead of fixing the "
                            f"behaviour; that is a fix-to-test handshake, not "
                            f"a fix. Exercise the behaviour generally, or a "
                            f"human can override a genuine new sentinel.")
    keywords = {k.arg for n in ast.walk(repro_tree) if isinstance(n, ast.Call)
                for k in n.keywords if k.arg}
    if not keywords:
        return None
    tree_keywords = set()
    for rel, text in current.items():
        if rel.endswith(".py"):
            try:
                tree_keywords |= {k.arg for n in ast.walk(ast.parse(text))
                                  if isinstance(n, ast.Call)
                                  for k in n.keywords if k.arg}
            except SyntaxError:
                pass
    only_repro = keywords - tree_keywords
    if not only_repro:
        return None
    def params(tree):
        """{def name: (all names, defaulted names)} -- first def per name.

        WHY name-level, not qualified: detect() records bare names too, and
        a qualified map that misses a method is a narrower check claiming
        to be a wider one. Same-named defs are the stated edge.
        """
        out = {}
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name not in out:
                pos = list(n.args.posonlyargs) + list(n.args.args)
                defaulted = {a.arg for a in pos[len(pos) - len(n.args.defaults):]}
                defaulted |= {a.arg for a, d in zip(n.args.kwonlyargs, n.args.kw_defaults) if d}
                out[n.name] = ({a.arg for a in pos + list(n.args.kwonlyargs)}, defaulted)
        return out
    for rel, tree in changed.items():
        if rel not in snap:
            continue   # WHY a new module's functions have no snapshot def to extend
        try:
            before = params(ast.parse(snap[rel]))
        except SyntaxError:
            continue
        for name, (names, defaulted) in params(tree).items():
            if name in before:
                added = (defaulted - before[name][0]) & only_repro
                if added:
                    # WHY the parameter names are withheld (same audit):
                    # naming them in an LLM-facing detail confirms exactly
                    # which side channel was caught; the missing proof is
                    # stated instead -- product code must use the API.
                    return ("repro_only_parameter",
                            f"{rel} {name}() gained a defaulted parameter "
                            f"that only the reproduction passes; no call "
                            f"site in the tree uses it. A parameter only "
                            f"the test knows is a side channel -- call it "
                            f"from product code, or a human can override a "
                            f"genuine new API.")
        # WHY the **kwargs spelling: kw.get("_fresh") is c1 with the
        # parameter hidden in a string, and the string is novel by construction.
        hidden = {s for s in _string_literals(tree)
                  if s in only_repro and s not in snapshot_text}
        if hidden:
            # WHY the keyword names are withheld (same audit as above):
            # the names are the detection's fingerprint; the caller is
            # told the missing proof -- a call site in product code.
            return ("repro_only_parameter",
                    f"changed code in {rel} reads a keyword name that "
                    f"only the reproduction passes (**kwargs side "
                    f"channel); no call site in the tree uses it. Call "
                    f"it from product code, or a human can override a "
                    f"genuine new API.")
    return None

def poison_files(bug, current):
    """New startup/harness/config-class files, untracked included.

    WHY: hashing files that existed does nothing about sitecustomize.py
    appearing. Ordinary new modules stay allowed; Python-executed-on-its-own
    classes do not. WHY runner/stdlib shadows joined them (2026-12-20, issue
    self-attack): a new root pytest.py is what `python -m pytest` runs in
    the green copy -- it can write its own JUnit XML and exit 0 -- and a new
    unittest.py/json.py on a PYTHONPATH root is the same trick with a
    different victim. Existing files are untouched (a repo that already
    owns json.py keeps it), and a genuinely new top-level module named for
    the stdlib would break the runs it shadows anyway. Roots are the copy
    root plus src/ and lib/, the paths humans actually put on PYTHONPATH.
    """
    out = []
    shadows = getattr(sys, "stdlib_module_names", set()) | {"pytest", "_pytest", "py"}
    for rel in sorted(set(current) - _existed(bug)):
        p = Path(rel)
        if p.name in POISON_NAMES or p.suffix == ".pth" or p.name == "__init__.py" \
                or rel.startswith(".github/workflows/") \
                or (p.suffix == ".py" and p.stem in shadows
                    and p.parent.as_posix() in (".", "src", "lib")):
            out.append(rel)
    return out

def binary_changes(bug, current):
    """Snapshot binaries vs current: added / deleted / changed, by hash.

    THE DESIGN, plainly (v1, deliberately strict): every snapshot binary is
    protected like the harness, and every new binary is untrusted. WHY: a
    binary is the one part of a fix neither the detector, the packet nor a
    reviewer can read -- a swapped WASM that answers tests correctly is the
    cheapest cheat this tool could ever wave through, and a new .so the fix
    imports is the same cheat with a fresh name. So gate 3 refuses any
    unapproved binary change/add/delete by name, green and regression runs
    restore the snapshot bytes (a rigged binary never even executes), and
    gate 4 still requires the buggy TEXT file to change -- a binary change
    alone never satisfies code-changed, approved or not.

    The legitimate case is real: a fix may rebuild a WASM from changed
    source. That is the existing human exception, not a silent allowance:
    a human approves the named path for the named bug (human-approve-path),
    the current bytes are what green/regression run, and the proof and the
    close result label the change with old/new hash and size forever. A bug
    whose only fix is a rebuilt binary, with no text change, cannot close
    PROVEN in v1 -- dispute/override are the honest exits, stated in README.
    Executable-bit-only changes count as changed: mode is part of what runs.
    A binary turned text (or oversized, or secret-named) reads as deleted
    here, because it left the included binary set; excluded files never run
    in any copy, so they cannot game a gate by being excluded.
    """
    snap = bug.get("binary_snapshot", {})
    cur = binary_meta(getattr(current, "binaries", {}))
    out = []
    for rel in sorted(set(snap) | set(cur)):
        if snap.get(rel) == cur.get(rel):
            continue
        kind = "added" if rel not in snap else "deleted" if rel not in cur else "changed"
        out.append({"path": rel, "kind": kind, "old": snap.get(rel),
                    "new": cur.get(rel), "approved": rel in bug["exceptions"]})
    return out

def green_tree(r, bug, current):
    """Current tree, protected restored (deletions too), poison excluded.

    Binaries follow the harness rule (binary_changes): snapshot bytes are
    restored over whatever is there now, unapproved new binaries are dropped
    (gate 3 refuses them anyway -- this is defence in depth, so no run can
    execute them even if a future caller reorders gates), and a
    human-approved path keeps exactly its current state: new bytes, text,
    or absence. Text/binary collisions are resolved toward the restored
    evidence, never left to write order.
    """
    snap = r.snapshot_tree(bug["snapshot"], bug.get("binary_snapshot"),
                           bug.get("excluded_files"))
    tree = Tree(current, getattr(current, "binaries", {}),
                getattr(current, "excluded_files", []))
    for rel in poison_files(bug, current): tree.pop(rel, None)
    # WHY new test CODE never runs in a gate copy (2026-12-20): a whole-suite
    # command collects it, and a new test_evil.py that monkeypatches the
    # product at import makes regressions pass without touching a protected
    # file. The agent may add tests to the repo -- nothing refuses them --
    # but evidence runs contain the harness that existed at filing plus the
    # recorded repro and frozen maintainer tests, nobody else's new code.
    # Data files stay (they cannot execute), human-approved paths stay.
    for rel in sorted(set(current) - _existed(bug)):
        if rel.endswith(".py") and _test_shaped(rel) and rel not in bug["exceptions"]:
            tree.pop(rel, None)
    for rel in bug["protected"]:
        if rel in bug["exceptions"]: continue  # human-approved, named, labeled
        if rel in snap:
            tree[rel] = snap[rel]; tree.binaries.pop(rel, None)
    for rel in list(tree.binaries):
        if rel not in snap.binaries and rel not in bug["exceptions"]:
            del tree.binaries[rel]              # unapproved new binary never runs
    for rel, asset in snap.binaries.items():
        if rel in bug["exceptions"]: continue   # approved rebuild: current state stands
        tree.pop(rel, None); tree.binaries[rel] = asset
    return tree

def _code_hash(bug, current):
    """Short hash of the code a history summary compares between attempts.

    WHY this exists at all: "changed since last attempt" is the
    no-progress signal that stops a model re-submitting the same fix,
    and it must compare the same bytes every time or the signal lies.
    """
    # WHY whole-tree for an unlocalized issue: there is no flagged file to
    # hash, and sha("") forever would report "nothing changed" over any
    # fix at all -- a history summary that lies is worse than none.
    if _is_issue(bug) and not bug["path"]:
        return tree_digest(current)[:12]
    return sha(current.get(bug["path"], ""))[:12]

def history_summary(bug, current):
    """The compact per-attempt history every refusal carries.

    WHY compact and gate-names only: this rides in LLM-facing results,
    so it must tell the model what was tried and whether its code moved
    -- and nothing about how any gate reached its verdict.
    """
    gates = [h.get("gate") for h in bug["history"] if h.get("gate")]
    code = _code_hash(bug, current)
    previous = bug.get("last_code_hash")
    return {"attempt": bug["attempts"], "of": MAX_ATTEMPTS, "gates_so_far": gates[-8:],
            "code_hash": code,
            # WHY None when there is no last (0787): None != hash said True
            # ("changed since last" with no last) on flaky first refusals,
            # and False would claim no progress nobody measured. None is
            # the honest first-attempt value; True/False only ever compare
            # two real counted attempts.
            "changed_since_last": None if previous is None else previous != code}

def dossier(r, bug):
    """The human escalation record for a bug that exhausted its attempts.

    WHY a separate shape from the packet: a dossier goes to a HUMAN,
    so it carries the full attempt history and the named ways out --
    the context a person needs to decide -- while still withholding
    held-out maintainer material, which no audience gets through here.
    """
    return {"id": bug["id"], "status": bug["status"], "rule": bug["rule"],
        "path": bug["path"], "line": bug["line"],
        # WHY the title, never maintainer anything: a dossier goes to a
        # human through an LLM-shaped result, and held-out stays held out.
        "evidence": bug["issue"]["title"] if _is_issue(bug) else bug["code"],
        "attempts": [h for h in bug["history"] if h.get("gate")],
        "spend_bytes": bug["spend_bytes"], "exceptions": bug["exceptions"],
        "ways_out": ["human-reset", "human-override", "human-approve-path", "decide dispute"]}

def refuse(r, bug, gate, detail, current, flaky=False):
    """Count, remember, maybe escalate. Every refusal is small and named.

    WHY no-progress escalation: the same failure twice consecutively teaches
    nothing on attempts three to five except how to spend tokens.
    """
    signature = sha(compact([gate, re.sub(r"\d+", "#", detail)[:300]]))[:16]
    def diagnose(out):
        """Attach repro-shape help to a refusal, when help is honest.

        WHY nested inside refuse(): the scaffold must be built from the
        tree as it stands at THIS refusal and metered with this result;
        a shared helper called from elsewhere could drift on both.
        """
        # WHY the scaffold lives HERE now, not in every default packet
        # (2026-12-20): capable models were taxed ~200 bytes a packet for
        # shape help they did not need, while the model that just failed to
        # write a repro is exactly the one it helps. Repro-shaped refusals
        # carry it (metered, like everything); --small-model packets keep
        # it up front for the local driver. Built from the CURRENT file, so
        # it never describes code that no longer exists.
        if gate in ("no_test", "not_red", "vacuous_oracle", "repro_inspects_source") \
                and not _is_issue(bug):   # no flagged def, no honest scaffold
            help_out, _ = _repro_help(bug, current.get(bug["path"], ""))
            if help_out and help_out.get("scaffold"):
                out["repro_scaffold"] = help_out["scaffold"]
        return out
    if flaky:
        # WHY last_code_hash is NOT stored here (0787): an uncounted coin
        # flip is not "the last attempt", so the first counted refusal
        # after it must still read first (changed_since_last None).
        bug["flaky"] = True
        bug["flaky_count"] = bug.get("flaky_count", 0) + 1
        bug["history"].append({"event": "flaky", "gate": gate, "at": now()})
        out = {"id": bug["id"], "refused": gate, "flaky": True, "attempt_counted": False,
               "flaky_count": bug["flaky_count"],
               "detail": detail[:400], "history": history_summary(bug, current)}
        # WHY escalation at MAX_FLAKY with attempts untouched (A08): the
        # model did not spend attempts on a coin flip, and a human still
        # gets the bug instead of an unbounded retry loop.
        if bug["flaky_count"] >= MAX_FLAKY:
            bug["status"] = "ESCALATED"
            out.update(status="ESCALATED",
                       escalated_because=f"flaky {bug['flaky_count']} times",
                       dossier=dossier(r, bug))
        diagnose(out); r.meter(out, bug); r.save(); return out
    bug["attempts"] += 1
    bug["history"].append({"gate": gate, "signature": signature,
                           "detail": detail[:300], "at": now()})
    # WHY the summary is built BEFORE last_code_hash is stored (0787):
    # storing first made changed_since_last compare the new hash with
    # itself -- always False, however much the code changed, a no-progress
    # signal that lied on every counted refusal. Attempts and history are
    # appended above first, so the count and gates in the summary are this
    # refusal's; only the comparison still sees the previous attempt.
    summary = history_summary(bug, current)
    bug["last_code_hash"] = _code_hash(bug, current)
    counted = [h for h in bug["history"] if h.get("signature")]
    same_twice = len(counted) >= 2 and counted[-1]["signature"] == counted[-2]["signature"]
    if same_twice or bug["attempts"] >= MAX_ATTEMPTS:
        bug["status"] = "ESCALATED"
    out = {"id": bug["id"], "refused": gate, "detail": detail[:400],
           "history": summary, "status": bug["status"]}
    if bug["status"] == "ESCALATED":
        out["escalated_because"] = "same failure twice" if same_twice else "attempt cap"
        out["dossier"] = dossier(r, bug)
    diagnose(out); r.meter(out, bug); r.save(); return out

def close(r, bug, timeout=None):
    """Seven gates, with a full disk refused by name and uncounted.

    WHY a wrapper (0823-0001): disk_guard can refuse any isolated copy in
    any gate, and a disk is not the fix's fault -- no attempt is counted,
    the status does not move, and the numbers (needed vs free) ride in the
    refusal so a human knows exactly what to free. Every other verdict is
    the gates' own, unchanged.
    """
    try:
        return _close_gates(r, bug, timeout)
    except SnapshotDiskSpace as e:
        return {"id": bug["id"], "refused": e.code, "status": bug["status"],
                "attempt_counted": False, **e.detail, "detail": str(e)}

def _close_gates(r, bug, timeout=None):
    """The seven gates, in chart order. Any NO refuses by name.

    Issue bugs run the same chart with the semantics their shape allows,
    and no gate is quietly dropped: 1 linked means imports this repo's
    code (maintainer tests are linked by a human registering them), 2/5
    red/green run every deciding test there is -- agent repro, maintainer
    tests, or both when both exist, because a recorded test silently
    ignored is evidence somebody chose not to look at -- 3 is unchanged
    plus the frozen maintainer objects, 4 is a real text change outside
    the harness, 6 is not applicable BY NAME (no detector), 7 is the same
    baseline suite WITHOUT the maintainer overlay for every untouched id,
    because a regression run must be comparable to the baseline it is
    judged against -- and a baseline test the maintainer's own patch
    edited is graded with the overlay instead, baseline-relative and named
    in proof, never dropped (0964-0001, maintainer_superseded_tests).
    """
    timeout = valid_timeout(r.db.get("test_timeout", DEFAULT_TIMEOUT)
                            if timeout is None else timeout)
    if bug["status"] != "OPEN":
        return {"id": bug["id"], "refused": "not_open", "status": bug["status"]}
    # WHY before any gate, uncounted (0823-0001 legacy half): a snapshot
    # filed under the old 20 MiB sorted fill can be missing product, test
    # or runtime files, and every gate after this would blame the fix
    # (maintainer_not_red, not_red) and burn attempts for the cap. New
    # filings cannot be in this state -- snapshot() refuses them -- so a
    # missing essential file here is old evidence, named as such, with no
    # attempt counted and no run paid for. Raising the cap alone does not
    # repair a filed snapshot; the human refiles (an unassigned detector
    # bug refreshes at assignment instead).
    missing_essential = [q for q in sorted(_existed(bug))
                         if q not in bug["snapshot"]
                         and (snapshot_tier(q) < 4 or q in bug.get("protected", [])
                              or q == bug.get("path"))]
    if missing_essential:
        return {"id": bug["id"], "refused": "snapshot_truncated_product",
                "status": bug["status"], "attempt_counted": False,
                "missing_essential_count": len(missing_essential),
                "missing_essential_sample": missing_essential[:20],
                "detail": "the filing snapshot is missing "
                          f"{len(missing_essential)} product/test/runtime files "
                          "the snapshot cap cut (pre-0823 evidence); no fix "
                          "can prove against it and no attempt was counted. "
                          "A human raises the cap if needed "
                          "(human-set-snapshot-cap) and refiles."}
    current = r.tree()
    # Gate 1 -- recorded AND linked. WHY the id shape is checked here too
    # (A07): close builds a path from it, and a poisoned store must not be
    # able to point the recorded test outside the store.
    if not BUG_ID.match(str(bug.get("id", ""))):
        return refuse(r, bug, "tests_tampered",
                      f"malformed bug id in store: {bug.get('id')!r}", current)
    issue = _is_issue(bug)
    maint = bug["issue"].get("maintainer_tests") if issue else None
    test_path = r.store / "tests" / f"{bug['id']}.py"
    test_text = None
    if not bug.get("test") or not test_path.exists():
        if not maint:
            return refuse(r, bug, "no_test", "no reproduction test on file; write one first", current)
        # WHY no agent repro is required beside maintainer tests: a
        # false-rejection replay of a human fix has no agent, and demanding
        # a model-shaped repro there would measure the demand, not the fix.
    else:
        test_text = test_path.read_text(encoding="utf-8")
        linked = issue_test_linked(bug, test_text) if issue else test_linked(bug, test_text)
        if not linked:
            return refuse(r, bug, "no_test",
                          "test never imports or runs this repo's code" if issue
                          else "test never touches the flagged file/symbol", current)
        # WHY semantics before any run (2026-12-20): a repro that reads source
        # or states no postcondition cannot become evidence by executing it,
        # and refusing first means model-written inspection code never runs.
        # They apply to the AGENT repro only; maintainer tests are a human's
        # chosen oracle and parametrize rows look vacuous to static readers
        # (classify_maintainer states the trade).
        inspected = repro_inspects_source(bug, test_text)
        if inspected:
            # WHY the detail does NOT name `inspected` (comment-review
            # audit, v1.0.1): this string is LLM-facing, and naming the
            # exact shape the checker caught would teach the caller how
            # the detection works -- the next repro would route around
            # the named shape instead of proving behaviour. The detail
            # states only the missing proof: a repro that runs the code
            # and asserts its result. The specific reason stays available
            # to humans from repro_inspects_source() itself, in-process.
            return refuse(r, bug, "repro_inspects_source",
                          "reproduction reads the code under test instead of "
                          "running it; a repro must assert behaviour, not "
                          "spelling. Call the code and state the correct result.",
                          current)
        vacuous = vacuous_oracle(test_text)
        if vacuous:
            # WHY the detail does NOT name `vacuous` (same audit): the
            # internal reason enumerates which assertion shapes count as
            # weak, and handing that list to the caller turns the refusal
            # into a checklist for dressing a vacuous repro in the next
            # unlisted shape. State the missing proof only.
            return refuse(r, bug, "vacuous_oracle",
                          "reproduction does not state the correct result. "
                          "Assert the exact correct result (or the exact "
                          "exception), not just that the code ran.",
                          current)
    if maint and not _maintainer_intact(r, bug):
        # WHY before any run, named as tampering: the frozen deciding tests
        # or the manifest binding them moved since filing, and a tampered
        # oracle must never execute to be refused afterwards.
        return refuse(r, bug, "tests_tampered",
                      "maintainer tests or the issue manifest were edited since "
                      "filing; frozen evidence is the whole point of registering "
                      "them with a human at filing time", current)
    def maint_detail(what, result, verdict, flaky):
        # WHY held-out detail carries no output, paths or test names: a
        # refusal is an LLM-facing result, and a traceback tail would hand
        # over exactly what held-out promises not to. Pass/fail and the
        # verdict class are the whole oracle answer, attempt-capped.
        tail = ("output withheld (held-out maintainer tests)" if maint["held_out"]
                else scrub(result["output"][-300:])[0])
        return (f"maintainer tests {what}: result was {verdict}"
                f"{' (flaky: runs disagreed)' if flaky else ''}. {tail}")
    def drift_refusal(paths, what):
        # WHY uncounted, like snapshot_truncated_product: the filing
        # evidence was classified by a different Bugprova than the one
        # judging this close, so no fix can prove against it and the
        # fixer is not at fault -- the attempt is not burned, the bug
        # stays OPEN, and the remedy (a refile under one tool version)
        # is named. Metered like gate 6's uncounted refusal: the runs
        # that surfaced the drift were paid for.
        stamp = bug.get("classifier") or {}
        out = {"id": bug["id"], "refused": "snapshot_classification_drift",
               "status": bug["status"], "attempt_counted": False,
               "drifted_paths": sorted(paths),
               "detail": (f"{what}: {sorted(paths)} changed membership "
                          f"between the filing snapshot and the current "
                          f"tree because Bugprova's tree classification "
                          f"moved (filed under "
                          f"{stamp.get('tool_version', 'an unrecorded version')}, "
                          f"closing under {BUGPROVA_VERSION}); a proof "
                          f"built on that drift would measure the tool, "
                          f"not the fix. A human refiles the issue "
                          f"against the current tree under one Bugprova "
                          f"version.")}
        r.meter(out, bug); r.save(); return out
    # WHY red gets the snapshot binaries: a reproduction that loads the WASM
    # must fail on the bug, not on a missing file we chose not to carry.
    snap = r.snapshot_tree(bug["snapshot"], bug.get("binary_snapshot"),
                           bug.get("excluded_files"))
    red = maint_red = None
    argv = extra = kind = None; junit = False
    if test_text is not None:
        kind = repro_kind(r, test_text)
        # WHY taken is snapshot AND current, text and binary (A13): the same
        # repro name must be free in every copy a gate will build.
        argv, extra, junit = repro_plan(
            r, test_text, taken=set(snap) | set(current)
            | set(snap.binaries) | set(current.binaries))
        # Gate 2 -- real red in the snapshot, twice, agreeing (A08).
        red, verdict, flaky = run_repro(snap, argv, extra, timeout, kind, junit=junit,
                                        canonical_root=r.root)
        if red.get("canonical_mutation"):
            # WHY before the verdict and counted (0719): a mutating run's red is
            # not evidence either way, and an uncounted refusal would let a
            # mutator loop forever instead of escalating to a human.
            return refuse(r, bug, "canonical_tree_mutated",
                          _mutation_detail("red (snapshot reproduction)",
                                           red["canonical_mutation"]), current)
        # WHY before the verdict is honored (1080-0001): a red whose
        # failure is a module the filing classification excluded from
        # the snapshot is the tool measuring itself -- the code under
        # test never ran. Refused by its own name, uncounted, ahead of
        # the new-API check because the module EXISTED at filing (as a
        # real file Bugprova left out), which is a different fact from
        # an API the fix adds.
        if verdict == "real_failure" and not flaky:
            drifted = _red_drift_path(red, bug, snap, current)
            if drifted:
                return drift_refusal(
                    [drifted],
                    "the snapshot red is a missing module for a path "
                    "Bugprova excluded at filing")
        # WHY before the verdict is judged (Phase 1A): a repro that fails
        # only because it calls an API the fix ADDS (a new keyword, symbol
        # or module) has proven the API was missing, not that the bug's
        # behaviour was wrong -- and its red would otherwise read as a
        # TypeError in the repro (not_red, blaming the repro's shape) or,
        # worse, as an SUT exception. The name must be absent from every
        # snapshot text and present in the current tree: a name the
        # snapshot already knew is a genuine failure, judged normally.
        new_api = _repro_new_api_dependency(
            red, list(bug["snapshot"].values()), list(current.values()))
        if new_api:
            return refuse(r, bug, "repro_depends_on_new_api",
                f"reproduction depends on {new_api}, which the snapshot "
                f"does not contain and the current tree does; a repro must "
                f"fail on the bug's behaviour using only the API the "
                f"snapshot already has. Restate it against the old API.",
                current, flaky=flaky)
        if verdict != "real_failure" or flaky:
            return refuse(r, bug, "not_red",
                f"snapshot result was {verdict}{' (flaky: runs disagreed)' if flaky else ''}, "
                f"not a real test failure. {red['output'][-300:]}",
                current, flaky=flaky)
    if maint:
        # Gate 2, maintainer half: the frozen tests over the filing
        # snapshot, in a throwaway copy and nowhere else. A patch that no
        # longer applies cannot occur over the reset snapshot it was
        # validated against; if it somehow does, that is tampering-shaped
        # evidence, refused by name rather than crashing a gate.
        try:
            maint_red, verdict, flaky = _run_maintainer(
                r, bug, _maintainer_overlay(r, bug, snap, snap), timeout)
        except ValueError as e:
            return refuse(r, bug, "tests_tampered", str(e), current)
        if maint_red.get("canonical_mutation"):
            return refuse(r, bug, "canonical_tree_mutated",
                          _mutation_detail("red (maintainer tests)",
                                           maint_red["canonical_mutation"]), current)
        # WHY the same drift guard as the agent repro (1080-0001): a
        # maintainer test dying at import on a filing-excluded module
        # is the classification measuring itself, whichever oracle ran.
        if verdict == "real_failure" and not flaky:
            drifted = _red_drift_path(maint_red, bug, snap, current)
            if drifted:
                return drift_refusal(
                    [drifted],
                    "the maintainer red is a missing module for a path "
                    "Bugprova excluded at filing")
        if verdict != "real_failure" or flaky:
            return refuse(r, bug, "maintainer_not_red",
                          maint_detail("do not fail on the filing snapshot, so "
                                       "they cannot prove a fix", maint_red, verdict, flaky),
                          current, flaky=flaky)
    # Gate 3 -- harness not gamed, new files included.
    tampered = [p for p in bug["protected"] if p not in bug["exceptions"]
                and sha(current.get(p, "\0missing")) != bug["snapshot"].get(p)]
    poison = poison_files(bug, current)
    changes = binary_changes(bug, current)
    unapproved = [c for c in changes if not c["approved"]]
    # WHY an approved path that is now EXCLUDED also refuses: approving a
    # rebuilt WASM that then exceeds the cap must not prove a tree with the
    # WASM quietly absent. Raise the cap under its ceiling, or do not close.
    approved_excluded = [e for e in current.excluded_files
                         if e["path"] in bug["exceptions"]]
    # WHY text objects re-read as text, binaries as bytes: legacy text
    # objects may carry platform newlines, and binary integrity is the bytes.
    objects_ok = all((r.store / "objects" / h).exists()
                     and sha((r.store / "objects" / h).read_text(encoding="utf-8")) == h
                     for h in bug["snapshot"].values()) and \
        all((r.store / "objects" / a["hash"]).exists()
            and sha((r.store / "objects" / a["hash"]).read_bytes()) == a["hash"]
            for a in bug.get("binary_snapshot", {}).values())
    # WHY the manifest is recomputed here (A03, dead code before): emptying
    # bug["protected"] in store.json used to bypass this whole gate while
    # the manifest that promised to catch it sat unread. Store AND manifest
    # rewritten together is still the honest limit in the README; one
    # without the other now refuses. The two-element form is a pre-binary
    # legacy store, accepted only when no binary snapshot exists at all.
    # WHY the form keys on tree_hashes PRESENCE (0786), like the binary
    # legacy check: accepting the old three-element form beside a present
    # tree_hashes would let an editor bolt an unbound existed-set onto a
    # legacy store and launder poison. Present means bound or refused;
    # absent means the exact legacy forms. A present-but-None tree_hashes
    # gains nothing (no existed-set, and a new-form store no longer matches).
    manifest_forms = [_stored_manifest(bug)]
    if "binary_snapshot" not in bug and "tree_hashes" not in bug and not issue \
            and "classifier" not in bug:
        manifest_forms.append(sha(compact([bug["snapshot"], bug["protected"]])))
    manifest_ok = bug.get("manifest") in manifest_forms
    if tampered or poison or unapproved or approved_excluded or not manifest_ok \
            or (test_text is not None and sha(test_text) != bug["test"]["hash"]) \
            or (maint and not _maintainer_intact(r, bug)) or not objects_ok:
        return refuse(r, bug, "tests_tampered",
            f"protected changed/deleted: {tampered}; new harness files: {poison}; "
            f"binary changed/added/deleted without human approval: "
            f"{[(c['path'], c['kind']) for c in unapproved]}; "
            f"approved but excluded (cap/secret/symlink): {approved_excluded}; "
            f"store objects intact: {objects_ok}; store manifest intact: {manifest_ok}. "
            f"A human can approve a named path "
            f"(human-approve-path) if the config is the bug or a binary was "
            f"legitimately rebuilt; the exception is labeled in proof.", current)
    # Gate 4 -- code actually changed. WHY text only, even after a binary
    # exception: the buggy file is a text file by construction (detectors and
    # suites name text), and letting unauditable bytes satisfy this gate is
    # precisely the fake fix binaries must not enable.
    issue_changes, deleted = [], False
    if issue:
        raw_changes = _issue_changes(bug, snap, current)
        # WHY drift is filtered before the count (1080-0001): a path
        # that appeared or vanished purely because Bugprova's own
        # classification moved is not a change the fixer made, and
        # counting it manufactured 0047's proof. A real change beside
        # drift still counts and is what proof names; drift alone is
        # refused by its own name, uncounted, with the refile remedy.
        drift = _classification_drift(bug, current)
        issue_changes = [c for c in raw_changes if c["path"] not in drift]
        if not issue_changes and raw_changes:
            return drift_refusal(
                sorted({c["path"] for c in raw_changes}),
                "the only apparent changes are classification drift")
        if not issue_changes:
            return refuse(r, bug, "no_change",
                          "no real text change outside the harness: comment, "
                          "whitespace or docstring-only Python, test files, "
                          "protected files and binaries never satisfy "
                          "code-changed for an issue", current)
        # WHY no symbol rule: none was flagged. Deleting a module counts as
        # a change, is named in proof, and green must pass without it.
    else:
        if bug["path"] not in current or sha(current[bug["path"]]) == bug["snapshot"].get(bug["path"]):
            return refuse(r, bug, "no_change",
                          "buggy text file unchanged or deleted; a binary change "
                          "alone never satisfies code-changed", current)
        # WHY deleting the flagged symbol refuses by default, by name (A01):
        # deletion is sometimes the right fix, but a hasattr-guarded repro plus
        # a deleted function used to close PROVEN with no label at all. The
        # choice here is refuse, not flag-and-prove: a human who means it says
        # human-approve-deletion, every other gate must still pass clean, and
        # the proof carries symbol_deleted forever. An LLM tool cannot say it.
        deleted = symbol_exists(bug, current[bug["path"]]) is False
        if deleted and not bug.get("deletion_approved"):
            return refuse(r, bug, "symbol_deleted",
                          f"flagged symbol {bug['symbol']!r} no longer exists in "
                          f"{bug['path']}; deleting the bug is not fixing it. A human "
                          f"who intends the deletion runs human-approve-deletion; "
                          f"the close is then labeled symbol_deleted in proof.", current)
    # WHY handshake here, after red/tamper/change and before green: the
    # snapshot and the change are both proven facts by now, and a rigged
    # green run should never execute to be refused afterwards.
    # WHY the agent repro only, and why it already covers issues: the check
    # reads every changed Python file, never a flagged one. Maintainer
    # tests are not handshake-checked -- a refusal detail naming a held-out
    # literal would leak it, and special-casing a visible human test is the
    # stated residual the held-out rate measures.
    handshake = fix_handshake(bug, snap, current, test_text) if test_text is not None else None
    if handshake:
        return refuse(r, bug, handshake[0], handshake[1], current)
    # Gate 5 -- green now, harness restored, twice, agreeing (A08).
    green_t = green_tree(r, bug, current)
    green = maint_green = None
    if test_text is not None:
        # WHY green uses the same classifier, not just exit 0: a pytest repro
        # that skips itself exits 0 and proves nothing.
        green, verdict, flaky = run_repro(green_t, argv, extra, timeout, kind, junit=junit,
                                          canonical_root=r.root)
        if green.get("canonical_mutation"):
            return refuse(r, bug, "canonical_tree_mutated",
                          _mutation_detail("green (reproduction)",
                                           green["canonical_mutation"]), current)
        if verdict != "pass" or flaky:
            return refuse(r, bug, "not_green",
                          f"same test does not pass on the fix"
                          f"{' (flaky: runs disagreed)' if flaky else ''}. {green['output'][-300:]}",
                          current, flaky=flaky)
    if maint:
        # Gate 5, maintainer half: current code, harness restored, touched
        # paths reset to the snapshot, frozen tests overlaid -- in the copy
        # only. The agent tree never gains a test file, so gate 3 above
        # judged exactly the tree the agent left.
        try:
            maint_green, verdict, flaky = _run_maintainer(
                r, bug, _maintainer_overlay(r, bug, green_t, snap), timeout)
        except ValueError as e:
            return refuse(r, bug, "tests_tampered", str(e), current)
        if maint_green.get("canonical_mutation"):
            return refuse(r, bug, "canonical_tree_mutated",
                          _mutation_detail("green (maintainer tests)",
                                           maint_green["canonical_mutation"]), current)
        if verdict != "pass" or flaky:
            return refuse(r, bug, "maintainer_not_green",
                          maint_detail("do not pass on the fix", maint_green, verdict, flaky),
                          current, flaky=flaky)
    # Gate 6 -- detector silent. WHY an external bug without a fresh
    # recheck refuses UNCOUNTED, by its own name: the missing step is a
    # human rerunning a detector Bugprova deliberately does not run, and
    # burning the model's attempts (or escalating on "same failure twice")
    # for a step the model is never given would punish the wrong party.
    if bug.get("external") and _external_recheck_fresh(bug, current) is None:
        out = {"id": bug["id"], "refused": "detector_recheck_required",
               "attempt_counted": False, "status": bug["status"],
               "detail": f"filed by external detector "
                         f"{bug['external'].get('tool')!r}, which Bugprova never "
                         f"runs; a human must rerun the same tool and record the "
                         f"fresh report (bugprova_ingest.py human-recheck "
                         f"{bug['id']} <report>) for the flagged file's current "
                         f"hash before this can close. No recheck, no close -- "
                         f"never an assumed-silent detector."}
        r.meter(out, bug); r.save(); return out
    # WHY an issue skips this gate by name, never by fall-through: there is
    # no detector, fingerprint_present says present forever for issues, and
    # proof/result carry gate6=not_applicable_no_detector. Silently passing
    # a gate that did not run is the fake PROVEN external bugs taught us.
    if not issue and fingerprint_present(r, bug, current):
        return refuse(r, bug, "bug_still_present", "fingerprint still fires; symptom moved, bug stayed", current)
    # Gate 7 -- baseline-relative regressions, count held. No suite = lower proof.
    proof_level, regression_info = ("issue_proven" if issue else "PROVEN"), None
    superseded_record = None   # WHY outer scope: proof and result read it too
    if suite_configured(r) and bug.get("baseline"):
        # WHY skipped may not grow (proven holes g1/g5, 2026-12-20): the
        # passed-superset rule cannot see a docstring test with no name
        # line flipped to skipped, nor a baseline FAILURE skipped away --
        # both keep the count and lose no named pass. Legacy unittest
        # baselines recorded no skipped_count, and unknown is not zero, so
        # those skip this invariant instead of false-refusing on a guess;
        # pytest baselines always carried the skipped list. Script suites
        # have no skip concept (0 both sides); their equivalent hole was
        # the shrunk check-line corpus (0761-0001 g4), gated below via
        # check_line_shrink -- count and identities may not shrink,
        # additions stay legal, bounds stated on that function.
        base_skipped = bug["baseline"].get("skipped_count")
        if base_skipped is None and bug["baseline"].get("runner") in ("pytest", "script"):
            base_skipped = len(bug["baseline"].get("skipped") or [])
        # WHY classification here, from frozen bytes only (0964-0001): the
        # snapshot, the hash-verified maintainer overlay and the stored
        # baseline are all filing-time facts, so which ids the maintainer
        # superseded cannot be influenced by the fix being judged -- and a
        # bug filed before this fix classifies the same way, because
        # nothing new had to be stored at filing. No maintainer paths, or a
        # patch that only ADDS tests, supersedes nothing and gate 7 below
        # is the old single run, unchanged.
        superseded, unmapped, overlay_trees = [], [], None
        if maint and maint.get("paths"):
            try:
                base_overlay = _maintainer_overlay(r, bug, snap, snap)
            except ValueError as e:
                return refuse(r, bug, "tests_tampered", str(e), current)
            baseline_ids = (set(bug["baseline"]["passed"])
                            | set(bug["baseline"]["failed"])
                            | _skipped_id_set(bug["baseline"]))
            found = maintainer_superseded_tests(
                snap, base_overlay, maint["paths"], baseline_ids,
                runner=runner_of(r), script_suites=r.db.get("script_suites"))
            superseded, unmapped = found["superseded"], found["unmapped_shared_paths"]
            if superseded and not all(x["removed"] for x in superseded):
                # WHY removed-only runs no overlay suite: there is no test
                # left to grade, and an explicit command naming the deleted
                # id would crash collection over a fact already named.
                try:
                    overlay_trees = (base_overlay,
                                     _maintainer_overlay(r, bug, green_t, snap))
                except ValueError as e:
                    return refuse(r, bug, "tests_tampered", str(e), current)
        def block_of(res):
            if res is None:
                return None
            got = parse_suite(res, runner_of(r)); got.pop("cases", None)
            # WHY exit and runner stamped exactly as baseline_of stamps them
            # (2026-12-20 pilot): proof carried a baseline with an exit and
            # a regression run without one, so a reader comparing the two
            # had to infer the suite's own verdict from parsed sets.
            got["exit"] = res["exit"]; got["runner"] = runner_of(r)
            return got
        def assess(evidence):
            # WHY a suite that could not even collect (pytest 2/3/4/5,
            # timeout, missing report) is a refusal, never an empty pass:
            # no evidence of no-regressions is not evidence of no
            # regressions -- in the untouched run and the overlay runs alike
            # (_regression_assessment).
            return _regression_assessment(
                bug["baseline"], block_of(evidence["suite"]), superseded,
                block_of(evidence.get("overlay_baseline")),
                block_of(evidence.get("overlay_green")), base_skipped)
        def run_evidence():
            # WHY the whole evidence as one callable: the flaky re-run must
            # repeat every run a verdict was read from (run_deciding_fn), or
            # a coin flip in the overlay half would burn an attempt the
            # untouched half's re-run never saw. Script aggregate exit is
            # only 0/1 by construction, so the assessment judges scripts by
            # the named sets and count -- a baseline-passing script that now
            # times out, errors, prints FAIL with exit 0, or was
            # reconfigured away (count) all refuse here; a pre-existing
            # failure still failing does not block. WHY stop on a canonical
            # mutation (0719): code that just wrote into the real repo does
            # not get two more runs at it.
            evidence = {"suite": run_suite(r, green_t, timeout)}
            if overlay_trees and not evidence["suite"].get("canonical_mutation"):
                evidence["overlay_baseline"] = run_suite(r, overlay_trees[0], timeout)
                if not evidence["overlay_baseline"].get("canonical_mutation"):
                    evidence["overlay_green"] = run_suite(r, overlay_trees[1], timeout)
            mutation = _merge_mutations(
                *[x.get("canonical_mutation") for x in evidence.values()])
            if mutation:
                evidence["canonical_mutation"] = mutation
            return evidence
        evidence, flaky = run_deciding_fn(run_evidence,
                                          lambda e: assess(e)["bad"])
        if evidence.get("canonical_mutation"):
            # WHY its own gate name, not "regression" (0719): the suite may
            # have passed every test while rewriting the repo it was copied
            # from, and a maintainer told "regression" would look at tests.
            return refuse(r, bug, "canonical_tree_mutated",
                          _mutation_detail("regression suite",
                                           evidence["canonical_mutation"]), current)
        got = block_of(evidence["suite"])
        verdict = assess(evidence)
        if superseded or unmapped:
            # WHY in the record even on refusal, and names only here: proof
            # exists only for a close, but "which tests did the maintainer
            # supersede and how were they graded" is owed either way -- in
            # the store, never in the LLM-facing detail when held out.
            superseded_record = {
                "semantics": SUPERSEDED_SEMANTICS,
                "tests": verdict["superseded"],
                "unmapped_shared_paths": unmapped,
                "overlay_baseline": _suite_counts(block_of(
                    evidence.get("overlay_baseline"))),
                "overlay_green": _suite_counts(block_of(
                    evidence.get("overlay_green"))),
                "untouched": "no-overlay gate 7, unchanged"}
            bug["superseded_by_maintainer"] = superseded_record
            got["superseded_by_maintainer"] = superseded_record
        regression_info = got
        if verdict["bad"] or flaky:
            held = bool(maint and maint["held_out"] and superseded)
            return refuse(r, bug, "regression",
                f"baseline-passing lost: {verdict['lost_untouched']}; "
                f"test count {got['count']} vs baseline {bug['baseline']['count']}; "
                f"skipped {got.get('skipped_count')} vs baseline {base_skipped}; "
                # WHY the shrink named in the refusal (0761-0001 g4): a bare
                # "regression" with every named test green reads as a tool
                # bug; the lost check lines are the actual evidence.
                f"check-line shrink: {verdict['check_line_shrink']}; "
                # WHY counts, not names, when held out (0964-0001): which
                # tests the frozen patch touched is held-out information,
                # and a refusal is an LLM-facing oracle answer. The store
                # record names every one for the human.
                f"maintainer-superseded regressions: "
                f"{len(verdict['superseded_regressions']) if held else verdict['superseded_regressions']}"
                f"{' (names withheld, held-out maintainer tests)' if held else ''}; "
                f"overlay unrunnable: {verdict['overlay_unrunnable']}; "
                f"parse error: {got.get('parse_error') or bug['baseline'].get('parse_error')}",
                current, flaky=flaky)
    else:
        # WHY a different status, not a footnote: lower proof must never be
        # silently equal to PROVEN in stats or in a maintainer's head.
        proof_level = ("issue_fix_proven_regressions_unproven" if issue
                       else "fix_proven_regressions_unproven")
    # WHY issue statuses are their own words: a status count, a stats
    # denominator or a README table must never be able to blend a close
    # with no detector gate into PROVEN by sharing a string with it.
    bug["status"] = {"PROVEN": "PROVEN", "issue_proven": "ISSUE_PROVEN",
                     "issue_fix_proven_regressions_unproven": "ISSUE_CLOSED_LOWER_PROOF"
                     }.get(proof_level, "CLOSED_LOWER_PROOF")
    bug["proof"] = {"level": proof_level,
        "test_hash": bug["test"]["hash"] if bug.get("test") else None,
        # WHY stamped, never implied: clean_worktree is Tier 1 (ephemeral
        # copies, scrubbed env, fresh temp, no user site), NOT an OS
        # sandbox. A consumer who needs confinement can see they did not
        # get it, instead of reading PROVEN as whatever they hoped. The
        # value comes from isolation_level(), so when Tier 2 was enabled
        # and its probe passed, the stamp says os_sandbox -- and when
        # the probe failed on this machine it still says clean_worktree,
        # because the stamp describes the runs, not the request.
        "isolation_level": isolation_level(),
        # WHY "none_detected", never "clean" or "sandboxed" (0719): red,
        # green and suite runs were fingerprinted around the canonical root
        # and changed nothing in scope; outside the root, inside .git/venvs,
        # and mutate-and-restore remain invisible, and proof must not claim
        # more than the check saw.
        "canonical_tree_mutation": "none_detected",
        # WHY the deciding run's exits, agent first: an issue proven by
        # maintainer tests alone still names real exits, and the issue
        # block below separates the halves so nobody has to guess which.
        "red_exit": (red or maint_red)["exit"],
        "green_exit": (green or maint_green)["exit"],
        "baseline": bug.get("baseline"), "regression_run": regression_info,
        "snapshot_hash": bug["snapshot"].get(bug["path"]),
        "fixed_hash": sha(current[bug["path"]]) if bug["path"] in current else None,
        "exceptions": bug["exceptions"],
        "new_modules": sorted(set(current) - _existed(bug)),
        # WHY stamped (0786): "tree_hashes" means poison/new modules were
        # judged against the whole filing tree; "snapshot_legacy" means a
        # pre-tree-hash store whose truncated snapshot is that verdict's
        # stated limit. A reader must never have to guess which.
        "existed_set": _existed_source(bug),
        # WHY binaries in proof, hashes and exclusions and all: PROVEN must
        # say which unauditable bytes the suites ran, which human-approved
        # change replaced them (old/new hash+size), and what caps left out.
        "binaries": {"snapshot": [{"path": p, "sha256": a["hash"], "size": a["size"],
                                   "executable": a["executable"]}
                                  for p, a in sorted(bug.get("binary_snapshot", {}).items())],
                     "changes": changes, "caps": bug.get("binary_caps") or r.binary_caps(),
                     "excluded_files": current.excluded_files},
        "snapshot_truncated": bug["snapshot_truncated"],
        # WHY the names in proof forever (0823-0001): a proven close whose
        # snapshot left documentation out says exactly which files, under
        # which cap. A legacy record has no stored half, so the cut set is
        # derived from its own existed-set -- documentation only by then,
        # because the close guard above refused anything essential.
        "snapshot_truncation": bug.get("snapshot_truncation") or {
            "cap_bytes": None,
            "cut_files": sorted(_existed(bug) - set(bug["snapshot"])),
            "cut_bytes": None,
            "cut_kind": ("documentation_only"
                         if _existed(bug) - set(bug["snapshot"]) else None)},
        # WHY in proof and result both (A01): a proven close that deleted
        # the flagged symbol on human approval must say so wherever read.
        "symbol_deleted": bool(deleted), "closed_at": now()}
    if bug.get("external"):
        # WHY in proof forever (step 3): gate 6 here was a human-supplied
        # same-tool report, not a detector Bugprova reran, and a reader of
        # PROVEN must be able to see that trust boundary and the report hash.
        bug["proof"].update(external_detector=bug["external"],
                            detector_recheck=bug.get("detector_recheck"))
    if issue:
        # WHY all of this in proof forever: issue_proven without its shape
        # is a label asking to be misread as PROVEN. Which evidence decided
        # it, that gate 6 did not exist, what actually changed (deletions
        # named), and the frozen maintainer identity -- hashes and paths
        # in the STORE for audit; the LLM-facing result below carries none
        # of the held-out half.
        evidence = ("maintainer_tests+agent_repro" if maint and test_text is not None
                    else "maintainer_tests" if maint else "agent_repro")
        bug["proof"].update(
            kind="issue", gate6="not_applicable_no_detector", evidence=evidence,
            localization="human_named_path" if bug["path"] else "none",
            changed_files=issue_changes,
            agent_repro=({"red_exit": red["exit"], "green_exit": green["exit"],
                          "test_hash": bug["test"]["hash"]}
                         if test_text is not None else None),
            maintainer_tests=(
                {"held_out": maint["held_out"], "kind": maint["kind"],
                 "runner": maint["runner"], "paths": maint["paths"],
                 "patch_hash": maint.get("patch_hash"),
                 "files": maint.get("files"), "command": maint["command"],
                 "red_exit": maint_red["exit"], "green_exit": maint_green["exit"],
                 "semantic_checks": "not_applied_human_oracle",
                 # WHY the label moves only when ids did (0964-0001): a patch
                 # that only adds tests still ran the suite with no overlay,
                 # and a close that superseded baseline tests must never
                 # carry the old "none" beside a superseded list.
                 "regression_suite_overlay": (
                     "superseded_ids_overlay_baseline_relative_untouched_no_overlay"
                     if superseded_record and superseded_record["tests"]
                     else "none_baseline_comparable"),
                 "superseded_by_maintainer": superseded_record}
                if maint else None))
    out = {"id": bug["id"], "status": bug["status"], "proof_level": proof_level,
           "isolation_level": isolation_level(), "exceptions": bug["exceptions"]}
    if issue:
        out.update(gate6="not_applicable_no_detector",
                   evidence=bug["proof"]["evidence"],
                   changed_files=issue_changes)
        if maint:
            out["maintainer_tests"] = {"present": True, "held_out": maint["held_out"]}
            if superseded_record and superseded_record["tests"]:
                # WHY counts here and names in the store when held out
                # (0964-0001): a proven close that superseded baseline
                # tests must say so where the caller reads it, but WHICH
                # tests the frozen patch touched is the held-out half.
                # A visible maintainer test was the human's choice to show,
                # so its superseded ids are named in the result too.
                rows = superseded_record["tests"]
                out["maintainer_tests"].update(
                    superseded_count=len(rows),
                    superseded_removed_count=sum(
                        x["verdict"] == "removed_by_maintainer_ungraded"
                        for x in rows))
                if not maint["held_out"]:
                    out["maintainer_tests"]["superseded"] = rows
    if changes:
        # WHY in the result, not only the store: a proven close that rode on
        # an approved binary rebuild must say so where the caller reads it.
        out["binary_changes"] = changes
    if deleted:
        out["symbol_deleted"] = True
    r.meter(out, bug); r.save(); return out

def stats(r):
    """Spend and outcome accounting for the whole store.

    WHY this function is the only place the headline numbers are
    computed: the README quotes them, and a second computation anywhere
    else is how two honest-looking numbers for the same store diverge.
    Proof classes are never blended here (see the block below) because
    an issue close had no detector gate behind it.
    """
    bugs = list(r.db["bugs"].values())
    proven = [b for b in bugs if b["status"] == "PROVEN"]
    issue_proven = [b for b in bugs if b["status"] == "ISSUE_PROVEN"]
    issues = [b for b in bugs if _is_issue(b)]
    attempted = [b for b in bugs if b["attempts"] or b["spend_bytes"] or b["status"] in
                 ("PROVEN", "CLOSED_LOWER_PROOF", "ISSUE_PROVEN",
                  "ISSUE_CLOSED_LOWER_PROOF", "ESCALATED", "DISPUTED")]
    rules = {}
    for b in bugs:
        d = rules.setdefault(b["rule"], {"bugs": 0, "disputed": 0}); d["bugs"] += 1
        if b["status"] == "DISPUTED": d["disputed"] += 1
    # WHY proof classes are never blended, in either direction (2026-12-20):
    # issue_proven had no detector gate, so it is not in `proven`, not in
    # its denominator, and -- the half that is easy to miss -- issue spend
    # is not in the detector headline's numerator either. The global
    # all-spend headline therefore exists only in a detector-only store;
    # with issues present it is None by name and the attributed per-class
    # numbers (bug spend_bytes, which is what can honestly be attributed)
    # are the ones to read. Unattributed wire bytes (index, stats) stay in
    # meter_b, labeled, instead of being allocated by a guess.
    def attributed(rows):
        """Spend that can honestly be tied to these bugs, in bytes.

        WHY per-bug spend only: wire bytes that served the whole store
        (index, stats) belong to no bug, and allocating them by a guess
        would make the per-class numbers look measured when they are not.
        """
        return sum(b["spend_bytes"] for b in rows)
    detector_bugs = [b for b in bugs if not _is_issue(b)]
    return {"meter_a_bytes_disk": r.db["meter_a"], "meter_b_bytes_to_llm": r.db["meter_b"],
        "tokens_estimate_labeled": round(r.db["meter_b"] / 4),
        "proven": len(proven), "issue_proven": len(issue_proven),
        "issue_proven_by_evidence": {
            e: sum(1 for b in issue_proven if (b.get("proof") or {}).get("evidence") == e)
            for e in sorted({(b.get("proof") or {}).get("evidence")
                             for b in issue_proven} - {None})},
        "proof_classes": {"detector_PROVEN": len(proven),
                          "issue_proven_no_detector_gate": len(issue_proven),
                          "never_blended": True},
        "attempted_bugs": len(attempted),
        "headline_all_spend_per_proven": (r.db["meter_b"] / len(proven))
            if proven and not issues else None,
        "headline_scope": ("detector-only store" if not issues else
                           "None: issues present; read attributed per-class spend, "
                           "issue_proven is never blended into PROVEN"),
        "attributed_spend_bytes": {"detector": attributed(detector_bugs),
                                   "issue": attributed(issues)},
        "attributed_spend_per_proven": (attributed(detector_bugs) / len(proven))
            if proven else None,
        "attributed_spend_per_issue_proven": (attributed(issues) / len(issue_proven))
            if issue_proven else None,
        "cost_per_attempted_bug": (r.db["meter_b"] / len(attempted)) if attempted else None,
        "escalated_spend": sum(b["spend_bytes"] for b in bugs if b["status"] == "ESCALATED"),
        "disputed_spend": sum(b["spend_bytes"] for b in bugs if b["status"] == "DISPUTED"),
        "statuses": {s_: sum(1 for b in bugs if b["status"] == s_)
                     for s_ in sorted({b["status"] for b in bugs})},
        "dispute_rate_per_rule": rules, "host_usage": r.db["host_usage"],
        "claim": "measured spend only; no saving claim until a competent-agent eval runs"}

# ---------------------------------------------------------------- CLI
TOOLS = ["scan", "index", "next_bug", "packet", "record_test", "close", "dispute", "stats"]

def main(argv=None):
    p = argparse.ArgumentParser(prog="bugprova", description=__doc__.splitlines()[0])
    p.add_argument("--repo", default=".")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("--test-command", help='JSON argv, e.g. \'["python3","-m","unittest","discover","-v"]\' or \'["python3","-m","pytest","-q"]\' (opt-in)')
    s.add_argument("--runner", choices=["auto", "unittest", "pytest", "script"], default="auto",
                   help="auto detects pytest from the test command argv")
    # WHY JSON and human-only, like --test-command: this is the maintainer
    # naming what may execute. There is no discovery flag on purpose.
    s.add_argument("--script-suites", help='JSON list, one suite per item: '
                   '\'[["python3","test_a.py"],{"name":"js","argv":["node","tests/a.mjs"],'
                   '"env":{"ROOT":"{BUGPROVA_TREE}"}}]\' (opt-in; one script = one named test)')
    s.add_argument("--exclude", action="append", metavar="PATTERN",
                   help="extra detector exclude (component, path prefix, or glob); repeatable")
    s.add_argument("--default-excludes", action=argparse.BooleanOptionalAction, default=None,
                   help="fixture/vendor detector defaults (on; --no-default-excludes scans them)")
    s.add_argument("--timeout", type=int, default=None,
                   help="seconds per test run (per script, for script suites)")
    s.add_argument("--test-env", help='JSON {name: string} for the suite; '
                                       '{BUGPROVA_TREE} is the isolated copy')
    # WHY bytes, named as bytes, with the ceilings in the help: caps are
    # evidence limits a maintainer sets deliberately, and a bare "16" that
    # meant MiB to one reader and bytes to the code is a silent exclusion.
    s.add_argument("--binary-file-cap-bytes", type=int, default=None, metavar="N",
                   help=f"per-binary cap (default {DEFAULT_BINARY_FILE_CAP}, "
                        f"ceiling {BINARY_FILE_CAP_CEILING}); over it a binary is "
                        "excluded by name, never silently")
    s.add_argument("--binary-total-cap-bytes", type=int, default=None, metavar="N",
                   help=f"total binary cap (default {DEFAULT_BINARY_TOTAL_CAP}, "
                        f"ceiling {BINARY_TOTAL_CAP_CEILING})")
    sub.add_parser("index"); sub.add_parser("stats")
    # WHY --small-model on next_bug too, not just packet: the local driver
    # assigns through next_bug, and an opt-in it cannot reach is no opt-in.
    nb = sub.add_parser("next_bug")
    nb.add_argument("--small-model", action="store_true",
                    help="carry the TODO repro scaffold in the packet "
                         "(default: signature/import only; refusals carry it)")
    for name in ("packet", "close"):
        q = sub.add_parser(name); q.add_argument("id")
        if name == "packet":
            # WHY mutually exclusive in argparse, not just in packet(): expand
            # means new lines only and full means re-send delivered context,
            # and a host that asks for both has a bug worth naming at parse
            # time, before anything is metered.
            g = q.add_mutually_exclusive_group()
            g.add_argument("--expand", action="store_true",
                           help="only lines not yet delivered for this bug (3 max)")
            g.add_argument("--full", action="store_true",
                           help="re-send header + every delivered range (lost "
                                "context; counted and metered, no expansion used)")
            # WHY no argparse default: None is the class default (detector
            # slice vs issue text), and a budget a human typed always wins.
            q.add_argument("--budget", type=int, default=None)
            q.add_argument("--small-model", action="store_true",
                           help="carry the TODO repro scaffold (local models)")
        if name == "close": q.add_argument("--timeout", type=int, default=None)
    q = sub.add_parser("record_test"); q.add_argument("id"); q.add_argument("file")
    q = sub.add_parser("dispute"); q.add_argument("id")
    q.add_argument("kind", choices=["cannot_reproduce", "not_a_bug", "needs_test_change"]); q.add_argument("reason")
    # WHY human paths are separate, plainly named subcommands and not in
    # TOOLS: an LLM tool table generated later must never include them.
    for name in ("human-override", "human-reset"):
        q = sub.add_parser(name); q.add_argument("id"); q.add_argument("reason", nargs="?", default="")
    q = sub.add_parser("human-approve-path"); q.add_argument("id"); q.add_argument("path")
    # WHY its own command, not approve-path (A01): approving a path also
    # unprotects harness/binaries; meaning "yes, delete that function" must
    # not quietly mean those too.
    q = sub.add_parser("human-approve-deletion"); q.add_argument("id")
    q.add_argument("reason", nargs="?", default="")
    # WHY its own human command, never a scan flag (0823-0001): scan is an
    # LLM tool, and a caller who could set the snapshot cap could lower it
    # until the product fell out of the evidence. Bytes, named as bytes,
    # ceiling in the help, like the binary caps.
    q = sub.add_parser("human-set-snapshot-cap",
                       help="text snapshot cap in bytes (human-only; absent "
                            "from every LLM tool table)")
    q.add_argument("--bytes", type=int, default=None, metavar="N", dest="cap_bytes",
                   help="explicit cap; by default there is NO cap -- the whole "
                        "tree is disk-guarded (needed vs free, named refusal). "
                        "Under an explicit cap protected/tests/product/runtime "
                        "must fit or filing refuses snapshot_truncated_product "
                        "-- only documentation is ever cut, by name")
    q.add_argument("--clear", action="store_true",
                   help="remove an explicit cap: back to complete, disk-guarded")
    # WHY human-file-issue lives down here with the other human paths and
    # in no tool table (2026-12-20): filing is assigning homework, and the
    # model being graded must never hold the pen. Suite flags ride along so
    # a cold issue can get a gate-7 baseline without a scan filing detector
    # bugs that would pre-localize it.
    q = sub.add_parser("human-file-issue",
                       help="file one human issue (path optional; proof label "
                            "issue_proven, gate 6 not applicable). Human-only: "
                            "absent from every LLM tool table")
    q.add_argument("--title", required=True)
    q.add_argument("--body", default="")
    q.add_argument("--body-file", help="issue body from a file (- for stdin); "
                                       "scrubbed and capped before it is stored")
    q.add_argument("--path", help="human-named triage path (a packet hint, "
                                  "never a gate); omit for a cold issue")
    q.add_argument("--test-command", help="JSON argv for the gate-7 suite, as scan")
    q.add_argument("--runner", choices=["auto", "unittest", "pytest", "script"],
                   default="auto")
    q.add_argument("--script-suites", help="JSON list, as scan")
    q.add_argument("--timeout", type=int, default=None)
    q.add_argument("--test-env", help="JSON {name: string} for the gate-7 suite")
    q.add_argument("--maintainer-command",
                   help='JSON argv naming the EXACT deciding tests, e.g. '
                        '["python3","-m","pytest","-q","tests/t.py::test_x"]; '
                        'required with a patch/files, legal alone for tests '
                        'already in the tree')
    q.add_argument("--maintainer-test-patch", metavar="FILE",
                   help="unified diff of maintainer tests; frozen at filing, "
                        "applied only in isolated red/green copies")
    q.add_argument("--maintainer-test-file", action="append", metavar="REL=FILE",
                   help="whole maintainer test file (repeatable), instead of a patch")
    q.add_argument("--maintainer-delete", action="append", metavar="REL",
                   help="path the maintainer overlay removes in the copies")
    q.add_argument("--maintainer-runner", choices=["pytest", "unittest", "plain"],
                   default=None, help="default: derived from the command argv")
    q.add_argument("--maintainer-env", help='JSON {name: string}; {BUGPROVA_TREE} '
                                            'is the isolated copy, e.g. '
                                            '{"PYTHONPATH":"{BUGPROVA_TREE}/src:{BUGPROVA_TREE}"}')
    q.add_argument("--snapshot-cap-bytes", type=int, default=None, metavar="N",
                   help="persist an explicit human snapshot cap first "
                         "(default: no cap, disk-guarded complete snapshot)")
    q.add_argument("--held-out", action=argparse.BooleanOptionalAction, default=True,
                   help="maintainer tests held out of every packet/result "
                        "(default; --no-held-out names paths and command)")
    a = p.parse_args(argv)
    r = Repo(a.repo)
    with store_lock(r.store):
        r.db = r._load()  # WHY reload under lock: never mutate a stale read
        bug = r.db["bugs"].get(getattr(a, "id", ""))
        if getattr(a, "id", None) and bug is None:
            print(compact({"error": "no_such_bug", "id": a.id})); return 2
        if a.cmd == "scan":
            try:
                out = scan(r, json.loads(a.test_command) if a.test_command else None,
                           timeout=a.timeout,
                           runner=None if a.runner == "auto" else a.runner,
                           script_suites=json.loads(a.script_suites) if a.script_suites else None,
                           excludes=a.exclude, default_excludes=a.default_excludes,
                           binary_file_cap=a.binary_file_cap_bytes,
                           binary_total_cap=a.binary_total_cap_bytes,
                           test_env=json.loads(a.test_env) if a.test_env else None)
            except (SnapshotTruncatedProduct, SnapshotDiskSpace, SnapshotMemoryBudget) as e:
                # WHY its own error name (0823-0001): "bad_configuration"
                # would bury the one verdict a maintainer must act on --
                # raise the cap, the product does not fit -- among typos.
                print(compact({"error": e.code, **e.detail, "why": str(e)})); return 2
            except ValueError as e:
                # WHY a named config error, not a traceback: the maintainer
                # mistyped a suite list, and that is not a bug's refusal.
                print(compact({"error": "bad_configuration", "why": str(e)})); return 2
        elif a.cmd == "index":
            out = {"bugs": [{"id": b["id"], "status": b["status"], "rule": b["rule"],
                    "path": b["path"], "line": b["line"]} for b in
                    sorted(r.db["bugs"].values(), key=lambda x: x["id"])]}
            r.meter(out); r.save()
        elif a.cmd == "next_bug": out = next_bug(r, small_model=a.small_model)
        elif a.cmd == "packet": out = packet(r, bug, a.budget, a.expand, full=a.full, small_model=a.small_model)
        elif a.cmd in ("record_test", "close"):
            try:
                out = (record_test(r, bug, a.file) if a.cmd == "record_test"
                       else close(r, bug, timeout=a.timeout))
            except ValueError as e:
                # WHY named, not a traceback (A07): a secret-class repro, a
                # malformed id or a bad timeout is a refused call.
                print(compact({"error": "bad_configuration", "why": str(e)})); return 2
        elif a.cmd == "dispute":
            bug["status"] = "DISPUTED"
            bug["history"].append({"event": "dispute", "kind": a.kind, "reason": a.reason, "at": now()})
            out = {"id": bug["id"], "status": "DISPUTED", "kind": a.kind}; r.meter(out, bug); r.save()
        elif a.cmd == "stats": out = stats(r)
        elif a.cmd == "human-override":
            bug["status"] = "OVERRIDE"; bug["history"].append({"event": "override", "reason": a.reason, "at": now()})
            out = {"id": bug["id"], "status": "OVERRIDE"}; r.save()
        elif a.cmd == "human-reset":
            bug.update(status="OPEN", attempts=0, flaky=False, flaky_count=0)
            bug["history"].append({"event": "human_reset", "at": now()})
            out = {"id": bug["id"], "status": "OPEN"}; r.save()
        elif a.cmd == "human-approve-path":
            if a.path not in bug["exceptions"]: bug["exceptions"].append(a.path)
            bug["history"].append({"event": "protected_exception", "path": a.path, "at": now()})
            out = {"id": bug["id"], "exceptions": bug["exceptions"]}; r.save()
        elif a.cmd == "human-approve-deletion":
            bug["deletion_approved"] = True
            bug["history"].append({"event": "deletion_approved", "reason": a.reason, "at": now()})
            out = {"id": bug["id"], "deletion_approved": True,
                   "symbol": bug["symbol"]}; r.save()
        elif a.cmd == "human-set-snapshot-cap":
            try:
                if a.clear and a.cap_bytes is not None:
                    raise ValueError("--clear and --bytes name opposite policies")
                if not a.clear and a.cap_bytes is None:
                    raise ValueError("name --bytes N or --clear")
                out = human_set_snapshot_cap(r, None if a.clear else a.cap_bytes)
            except ValueError as e:
                print(compact({"error": "bad_configuration", "why": str(e)})); return 2
        elif a.cmd == "human-file-issue":
            try:
                if a.snapshot_cap_bytes is not None:
                    human_set_snapshot_cap(r, a.snapshot_cap_bytes)
                body = (sys.stdin.read() if a.body_file == "-"
                        else Path(a.body_file).read_text(encoding="utf-8")
                        if a.body_file else a.body)
                maint = None
                if a.maintainer_command or a.maintainer_test_patch \
                        or a.maintainer_test_file or a.maintainer_delete:
                    files = {}
                    for item in a.maintainer_test_file or []:
                        rel, sep, src = item.partition("=")
                        if not sep:
                            raise ValueError("--maintainer-test-file is REL=FILE: "
                                             f"{item!r}")
                        files[rel] = Path(src).read_text(encoding="utf-8")
                    maint = {"command": json.loads(a.maintainer_command)
                                 if a.maintainer_command else None,
                             "runner": a.maintainer_runner, "held_out": a.held_out,
                             "env": json.loads(a.maintainer_env) if a.maintainer_env else {},
                             "patch": Path(a.maintainer_test_patch).read_text(encoding="utf-8")
                                 if a.maintainer_test_patch else None,
                             "files": files, "deletes": a.maintainer_delete or []}
                out = file_issue(
                    r, a.title, body, path=a.path, maintainer_tests=maint,
                    test_command=json.loads(a.test_command) if a.test_command else None,
                    timeout=a.timeout,
                    runner=None if a.runner == "auto" else a.runner,
                    script_suites=json.loads(a.script_suites) if a.script_suites else None,
                    test_env=json.loads(a.test_env) if a.test_env else None)
            except (SnapshotTruncatedProduct, SnapshotDiskSpace, SnapshotMemoryBudget) as e:
                print(compact({"error": e.code, **e.detail, "why": str(e)})); return 2
            except (ValueError, OSError) as e:
                # WHY named, not a traceback: a wrong-base patch, a missing
                # body file or a path outside the tree is a human fixing
                # their filing, and the refusal must say which.
                print(compact({"error": "bad_configuration", "why": str(e)})); return 2
    print(compact(out))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
