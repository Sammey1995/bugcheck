#!/usr/bin/env python3
"""Separate debug runner (standing rule: logging lives outside the tool).

WHY separate: bugprova.py's stdout is a metered machine interface; debug
noise in it would corrupt JSON and inflate spend. This runner invokes the
CLI, timestamps each call, and appends to a log file the LLM never sees.
Usage: debug_runner.py LOGFILE -- <bugprova args...>
"""
import subprocess, sys, time
from pathlib import Path

def main():
    log, rest = Path(sys.argv[1]), sys.argv[3:] if sys.argv[2:3] == ["--"] else sys.argv[2:]
    tool = Path(__file__).parent / "bugprova.py"
    started = time.time()
    p = subprocess.run([sys.executable, str(tool), *rest], capture_output=True, text=True)
    with log.open("a") as fh:
        fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
                 f"args={rest} exit={p.returncode} secs={time.time()-started:.3f}\n"
                 f"stdout={p.stdout.strip()}\nstderr={p.stderr.strip()}\n---\n")
    sys.stdout.write(p.stdout); sys.stderr.write(p.stderr)
    return p.returncode

if __name__ == "__main__":
    raise SystemExit(main())
