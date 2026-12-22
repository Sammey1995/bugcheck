"""Build glue for the BugCheck distributions (Phase 3, 2026-12-22).

WHY this file exists at all, when pyproject.toml carries the metadata:
the Operator adapter's source of truth is operator-port/bugcheck_operator.py
-- that directory is its home, beside WIRING.md and its offline tests,
and the adapter's own loader contract is written against it. The wheel,
however, must ship it as the importable top-level module
`bugcheck_operator`, beside the core modules it loads by sibling path.
setuptools' py-modules cannot name a module outside the project root, so
this custom build step copies the adapter into the build tree. The copy
is a build artifact, regenerated on every build; the file in
operator-port/ is the only source, and the contract tests
(tests/test_contracts.py) pin the shipped module's tool table to the
source's, so a stale build can never masquerade as current.
"""
import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class build_py_with_operator(build_py):
    """build_py plus the Operator adapter as a top-level module.

    WHY copyfile in run(), after super(): build_lib is populated by the
    normal step first; dropping the adapter in afterwards puts it in the
    wheel (and in an editable/regular install's module set) without a
    second maintained copy in the source tree.
    """

    def run(self):
        super().run()
        src = Path(__file__).parent / "operator-port" / "bugcheck_operator.py"
        dst = Path(self.build_lib) / "bugcheck_operator.py"
        shutil.copyfile(src, dst)


setup(cmdclass={"build_py": build_py_with_operator})
