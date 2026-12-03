"""Import guard for plugins (ARCHITECTURE §7.5): checks the source *before* it is imported.

This is a safety net against accidents, **not** a security boundary: plugins run in the same
Python process and could work around any static check. It keeps the simulation closed by
rejecting modules that do real network I/O, start processes or call native code.
"""

import ast
from dataclasses import dataclass
from pathlib import Path

BANNED_MODULES = (
    "asyncio",
    "ctypes",
    "http",
    "httpx",
    "multiprocessing",
    "requests",
    "scapy",
    "socket",
    "socketserver",
    "ssl",
    "subprocess",
    "urllib",
)
# os functions that start processes (``os.system``, ``os.popen``, the exec* and spawn* families)
BANNED_OS_CALLS = frozenset(
    ["system", "popen", "fork", "forkpty"]
    + [f"exec{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")]
    + [f"spawn{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")]
)
_DYNAMIC_IMPORTS = frozenset({"__import__", "import_module"})


@dataclass(slots=True, frozen=True)
class Violation:
    file: str
    line: int
    reason: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: {self.reason}"


class GuardError(Exception):
    """A plugin failed the import guard; ``violations`` lists every finding."""

    def __init__(self, violations: list[Violation]) -> None:
        super().__init__("; ".join(str(v) for v in violations))
        self.violations = violations


def banned_module(name: str) -> str | None:
    """The banned module ``name`` belongs to (``"urllib"`` for ``"urllib.request"``), if any."""
    for banned in BANNED_MODULES:
        if name == banned or name.startswith(banned + "."):
            return banned
    return None


def check_source(source: str, filename: str = "<plugin>") -> list[Violation]:
    """All guard violations in ``source``. A syntax error is reported as a violation too."""
    try:
        tree = ast.parse(source, filename)
    except SyntaxError as exc:
        return [Violation(filename, exc.lineno or 0, f"syntax error: {exc.msg}")]
    checker = _Checker(filename)
    checker.visit(tree)
    return checker.violations


def check_file(path: Path) -> None:
    """Raise :class:`GuardError` if the file at ``path`` violates the guard."""
    violations = check_source(path.read_text(encoding="utf-8"), str(path))
    if violations:
        raise GuardError(violations)


class _Checker(ast.NodeVisitor):
    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.violations: list[Violation] = []

    def _flag(self, node: ast.AST, reason: str) -> None:
        self.violations.append(Violation(self.filename, getattr(node, "lineno", 0), reason))

    def _module(self, node: ast.AST, name: str) -> None:
        if banned_module(name) is not None:
            self._flag(node, f"import of {name!r} is not allowed (network I/O, processes or native code)")

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._module(node, alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module is not None:
            self._module(node, node.module)
            for alias in node.names:
                if node.module == "os" and alias.name in BANNED_OS_CALLS:
                    self._flag(node, f"'os.{alias.name}' is not allowed (starts processes)")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr in BANNED_OS_CALLS:
            self._flag(node, f"'os.{node.attr}' is not allowed (starts processes)")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = (
            func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        )
        if name in _DYNAMIC_IMPORTS:
            arg = node.args[0] if node.args else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                self._module(node, arg.value)
            else:
                self._flag(node, f"{name}() needs a literal module name, so the guard can check it")
        self.generic_visit(node)
