"""
Security tests — command injection prevention.

1. Scan every .py file under backend/ (excluding the test suite itself)
   and assert that no production source file calls subprocess with the
   shell keyword argument set to True.

2. Verify that the base adapter uses asyncio.create_subprocess_exec
   (arg arrays) rather than create_subprocess_shell.

3. Confirm that adapter _build_arguments methods return plain lists.

4. Confirm that shell metacharacters in a user-supplied target are
   passed verbatim as array elements (not shell-interpreted).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest


# Root of the backend package — two levels up from this file
BACKEND_ROOT = Path(__file__).resolve().parents[2]  # …/backend

# Exclude the test tree itself; we only care about production code.
_TESTS_DIR = BACKEND_ROOT / "tests"


def _production_py_files(root: Path) -> list[Path]:
    return sorted(
        p for p in root.rglob("*.py")
        if not str(p).startswith(str(_TESTS_DIR))
    )


# ---------------------------------------------------------------------------
# 1. Static source scan — no shell=True in production code
# ---------------------------------------------------------------------------

class TestNoShellTrue:
    """No production .py file under backend/ may pass shell=True to subprocess."""

    # Matches the keyword argument in a call: shell = True
    # Excludes pure-comment lines and docstring lines (lines within triple-quoted strings).
    _PATTERN = re.compile(r"\bshell\s*=\s*True\b")

    def _offending_lines(self, path: Path) -> list[int]:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        # Build a set of line numbers that are inside string literals
        # (docstrings, inline strings) so we don't flag comments in docs.
        string_lines: set[int] = set()
        try:
            import ast as _ast
            tree = _ast.parse(source)
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Constant) and isinstance(node.value, str):
                    if hasattr(node, "lineno") and hasattr(node, "end_lineno"):
                        for ln in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                            string_lines.add(ln)
        except SyntaxError:
            pass  # unparseable files — fall through to line-based check only

        return [
            lineno
            for lineno, line in enumerate(source.splitlines(), start=1)
            if lineno not in string_lines
            and not line.lstrip().startswith("#")
            and self._PATTERN.search(line)
        ]

    def test_no_shell_true_in_production_code(self):
        files = _production_py_files(BACKEND_ROOT)
        assert files, "Expected to find Python files under backend/"

        violations: dict[str, list[int]] = {}
        for path in files:
            lines = self._offending_lines(path)
            if lines:
                violations[str(path.relative_to(BACKEND_ROOT))] = lines

        assert not violations, (
            "shell=True found in production code:\n"
            + "\n".join(f"  {f}: lines {ls}" for f, ls in violations.items())
        )


# ---------------------------------------------------------------------------
# 2. Subprocess calls use arg arrays, not shell strings
# ---------------------------------------------------------------------------

class TestSubprocessArgArrays:
    """
    Verify that production code uses create_subprocess_exec (arg arrays),
    not create_subprocess_shell.
    """

    _SHELL_CALL = re.compile(r"\bcreate_subprocess_shell\b")

    def test_no_create_subprocess_shell_in_production(self):
        files = _production_py_files(BACKEND_ROOT)
        violations: dict[str, list[int]] = {}

        for path in files:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            offending = [
                lineno
                for lineno, line in enumerate(source.splitlines(), start=1)
                if not line.lstrip().startswith("#") and self._SHELL_CALL.search(line)
            ]
            if offending:
                violations[str(path.relative_to(BACKEND_ROOT))] = offending

        assert not violations, (
            "create_subprocess_shell found in production code "
            "(use create_subprocess_exec instead):\n"
            + "\n".join(f"  {f}: lines {ls}" for f, ls in violations.items())
        )


# ---------------------------------------------------------------------------
# 3. Adapter _build_arguments returns plain list of strings
# ---------------------------------------------------------------------------

class TestBaseAdapterArgContract:
    """Each adapter's _build_arguments must return a list[str]."""

    def test_nmap_adapter_builds_list(self):
        from backend.integrations.nmap_adapter import NmapAdapter

        adapter = NmapAdapter(executable_override="nmap")
        args = adapter._build_arguments("example.com", {})
        assert isinstance(args, list), "_build_arguments must return a list"
        assert len(args) >= 2, "List must have at least executable + target"
        for arg in args:
            assert isinstance(arg, str), f"All args must be strings, got {type(arg)}"

    def test_subfinder_adapter_builds_list(self):
        from backend.integrations.subfinder_adapter import SubfinderAdapter

        adapter = SubfinderAdapter(executable_override="subfinder")
        args = adapter._build_arguments("example.com", {})
        assert isinstance(args, list)
        for arg in args:
            assert isinstance(arg, str)

    def test_httpx_adapter_builds_list(self):
        from backend.integrations.httpx_adapter import HttpxAdapter

        adapter = HttpxAdapter(executable_override="httpx")
        args = adapter._build_arguments("https://example.com", {})
        assert isinstance(args, list)
        for arg in args:
            assert isinstance(arg, str)

    def test_katana_adapter_builds_list(self):
        from backend.integrations.katana_adapter import KatanaAdapter

        adapter = KatanaAdapter(executable_override="katana")
        args = adapter._build_arguments("https://example.com", {})
        assert isinstance(args, list)
        for arg in args:
            assert isinstance(arg, str)


# ---------------------------------------------------------------------------
# 4. Shell metacharacters in user input appear verbatim in the arg array
# ---------------------------------------------------------------------------

class TestShellMetacharactersPassedVerbatim:
    """
    When a user-controlled value contains shell metacharacters the adapter
    must include them verbatim in the argument array.  Because the exec
    variant is used (no shell), these characters are never interpreted.
    """

    _SHELL_METACHARACTERS = [";", "&&", "|", "`", ">", "<"]

    def test_nmap_target_with_metacharacters_is_literal(self):
        from backend.integrations.nmap_adapter import NmapAdapter

        for meta in self._SHELL_METACHARACTERS:
            crafted = f"example.com{meta}id"
            adapter = NmapAdapter(executable_override="nmap")
            args = adapter._build_arguments(crafted, {})
            # The crafted string must appear as a single element in the array
            assert crafted in args, (
                f"Metachar '{meta}' should be in args verbatim; got: {args}"
            )
