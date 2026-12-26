# Wiring Bugprova into The Operator (when the tree settles)

1. Copy `bugprova_operator.py` to `operator/bugprova_operator.py` and
   `test_bugprova_operator_offline.py` to `operator/tests/` (adjust its
   import to `from the_operator import bugprova_operator as bo`).
   Do NOT copy bugprova.py: set `BUGPROVA_CORE` (or config `"core"`) to the
   single core, so gates cannot drift. If a fleet install must vendor it,
   pin the SHA-256 in HASHES.txt and treat a mismatch as a stop.
2. In `operator/panel.py`, after TOOLS/_dispatch are defined, failure-tolerant
   like free_seats (a missing Bugprova must not take down five working seats):

   ```python
   try:
       from the_operator import bugprova_operator as _bugprova
       _bugprova.register(sys.modules[__name__])
       BUGPROVA_IMPORT_ERROR = None
   except Exception as _bc_exc:
       BUGPROVA_IMPORT_ERROR = f"{type(_bc_exc).__name__}: {_bc_exc}"
   ```

3. Human config (example beside this file), pointed at by
   `BUGPROVA_OPERATOR_CONFIG`. Repos are named by the human; no repo is
   configured by default, so existing behavior is unchanged until one is.
4. Re-run: port tests, `operator/tests/test_offline.py`, manifest/HASHES
   re-pin per Operator process, then fleet sync per Samuel's rules.
   Live canary (driver -> packet -> one seat -> fix -> gates) only on
   Samuel's go, panel triage rules applying.
