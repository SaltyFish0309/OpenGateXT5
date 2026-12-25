"""Deterministic static lint, style, and safety gate for the opengate toolchain.

Enforces zero inline hash comments, mandatory docstrings, full type annotations,
bounded function length and branching complexity, clean imports, and read-only
firmware safety using Python's standard tokenize and ast modules.
"""

from __future__ import annotations

import ast
import io
import sys
import tokenize
from dataclasses import dataclass
from pathlib import Path

MAX_LINE_LENGTH = 100
MAX_FUNCTION_LINES = 70
MAX_FUNCTION_BRANCHES = 12
MAX_FUNCTION_ARGS = 7
FORBIDDEN_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
WRITE_MODES = frozenset(
    {"w", "wb", "wt", "a", "ab", "at", "x", "xb", "xt", "r+", "rb+", "w+", "wb+"}
)
WRITE_METHODS = frozenset({"write_bytes", "write_text", "unlink", "rmdir"})
BRANCH_NODE_TYPES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.IfExp,
    ast.Match,
    ast.comprehension,
)


@dataclass(frozen=True)
class LintViolation:
    """Single deterministic lint rule failure."""

    path: Path
    line: int
    code: str
    message: str

    def format_line(self) -> str:
        """Render the violation in standard file:line:code message format."""
        return f"{self.path}:{self.line}: [{self.code}] {self.message}"


def check_no_hash_comments(path: Path, source: str) -> list[LintViolation]:
    """Reject every inline hash comment token while permitting docstrings."""
    violations: list[LintViolation] = []
    reader = io.StringIO(source).readline
    for token in tokenize.generate_tokens(reader):
        if token.type == tokenize.COMMENT:
            violations.append(
                LintViolation(
                    path=path,
                    line=token.start[0],
                    code="NO_HASH_COMMENT",
                    message=(
                        "Inline hash comments are forbidden; "
                        "write self-explaining code or docstrings."
                    ),
                )
            )
    return violations


def check_line_hygiene(path: Path, source: str) -> list[LintViolation]:
    """Enforce maximum line length and zero trailing whitespace."""
    violations: list[LintViolation] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        if line.endswith((" ", "\t")):
            violations.append(
                LintViolation(
                    path=path,
                    line=line_number,
                    code="TRAILING_WHITESPACE",
                    message="Line has trailing whitespace.",
                )
            )
        if len(line) > MAX_LINE_LENGTH:
            violations.append(
                LintViolation(
                    path=path,
                    line=line_number,
                    code="LINE_TOO_LONG",
                    message=f"Line length {len(line)} exceeds maximum {MAX_LINE_LENGTH}.",
                )
            )
    return violations


def _count_branches(node: ast.AST) -> int:
    """Count control-flow decision points inside a function AST."""
    count = 0
    for child in ast.walk(node):
        if isinstance(child, BRANCH_NODE_TYPES):
            count += 1
        elif isinstance(child, ast.BoolOp):
            count += max(0, len(child.values) - 1)
    return count


def _collect_loaded_names(tree: ast.AST) -> set[str]:
    """Collect every identifier referenced anywhere in the module AST."""
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used.add(node.value.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            cleaned = node.value.replace("[", " ").replace("]", " ").replace(",", " ")
            for token in cleaned.split():
                used.add(token.strip())
    return used


def _collect_dunder_all_exports(tree: ast.Module) -> set[str]:
    """Extract string literal names declared inside module-level __all__."""
    exported: set[str] = set()
    for stmt in tree.body:
        if not isinstance(stmt, ast.Assign):
            continue
        targets_all = any(
            isinstance(target, ast.Name) and target.id == "__all__"
            for target in stmt.targets
        )
        if targets_all and isinstance(stmt.value, (ast.List, ast.Tuple)):
            for element in stmt.value.elts:
                if isinstance(element, ast.Constant) and isinstance(element.value, str):
                    exported.add(element.value)
    return exported


def _check_import_node(
    path: Path,
    node: ast.Import | ast.ImportFrom,
    allowed_names: set[str],
) -> list[LintViolation]:
    """Validate one import statement against wildcard and unused-import rules."""
    violations: list[LintViolation] = []
    if isinstance(node, ast.ImportFrom) and node.module == "__future__":
        return violations
    for alias in node.names:
        if alias.name == "*":
            violations.append(
                LintViolation(path, node.lineno, "WILDCARD_IMPORT", "Wildcard import is forbidden.")
            )
            continue
        bound = alias.asname or (
            alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name
        )
        if bound not in allowed_names:
            violations.append(
                LintViolation(path, node.lineno, "UNUSED_IMPORT", f"Unused import '{bound}'.")
            )
    return violations


def _check_imports(path: Path, tree: ast.Module) -> list[LintViolation]:
    """Verify no wildcard imports and no unused imports exist in the module."""
    allowed_names = _collect_loaded_names(tree) | _collect_dunder_all_exports(tree)
    violations: list[LintViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            violations.extend(_check_import_node(path, node, allowed_names))
    return violations


def _extract_checked_parameters(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    is_method: bool,
) -> list[ast.arg]:
    """Return function parameters excluding implicit self or cls on methods."""
    all_args = list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs)
    return [
        arg
        for idx, arg in enumerate(all_args)
        if not (is_method and idx == 0 and arg.arg in {"self", "cls"})
    ]


def _check_parameter_annotations(
    path: Path,
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    checked_args: list[ast.arg],
) -> list[LintViolation]:
    """Verify explicit type annotations on all parameters and return value."""
    violations: list[LintViolation] = []
    for arg in checked_args:
        if arg.annotation is None:
            violations.append(
                LintViolation(
                    path,
                    func.lineno,
                    "MISSING_TYPE_ANNOTATION",
                    f"Parameter '{arg.arg}' of '{func.name}' lacks a type annotation.",
                )
            )
    for extra in (func.args.vararg, func.args.kwarg):
        if extra is not None and extra.annotation is None:
            violations.append(
                LintViolation(
                    path,
                    func.lineno,
                    "MISSING_TYPE_ANNOTATION",
                    f"Variadic parameter '{extra.arg}' of '{func.name}' lacks a type annotation.",
                )
            )
    if func.returns is None:
        violations.append(
            LintViolation(
                path,
                func.lineno,
                "MISSING_TYPE_ANNOTATION",
                f"Function '{func.name}' lacks a return type annotation.",
            )
        )
    return violations


def _check_function_bounds(
    path: Path,
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    checked_args: list[ast.arg],
) -> list[LintViolation]:
    """Verify argument count, mutable defaults, line span, and branch count."""
    violations: list[LintViolation] = []
    if len(checked_args) > MAX_FUNCTION_ARGS and func.name != "__init__":
        violations.append(
            LintViolation(
                path,
                func.lineno,
                "TOO_MANY_ARGS",
                f"Function '{func.name}' has {len(checked_args)} args (max {MAX_FUNCTION_ARGS}).",
            )
        )
    defaults = list(func.args.defaults) + [d for d in func.args.kw_defaults if d is not None]
    for default in defaults:
        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
            violations.append(
                LintViolation(
                    path,
                    func.lineno,
                    "MUTABLE_DEFAULT",
                    f"Function '{func.name}' uses a mutable default argument.",
                )
            )
    span = (func.end_lineno or func.lineno) - func.lineno + 1
    if span > MAX_FUNCTION_LINES:
        violations.append(
            LintViolation(
                path,
                func.lineno,
                "FUNCTION_TOO_LONG",
                f"Function '{func.name}' spans {span} lines (max {MAX_FUNCTION_LINES}).",
            )
        )
    branches = _count_branches(func)
    if branches > MAX_FUNCTION_BRANCHES:
        violations.append(
            LintViolation(
                path,
                func.lineno,
                "TOO_MANY_BRANCHES",
                f"Function '{func.name}' has {branches} branches (max {MAX_FUNCTION_BRANCHES}).",
            )
        )
    return violations


def _check_function_signature_and_body(
    path: Path,
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    is_method: bool,
) -> list[LintViolation]:
    """Run docstring, typing, and complexity checks on one function or method."""
    violations: list[LintViolation] = []
    if ast.get_docstring(func) is None:
        violations.append(
            LintViolation(
                path,
                func.lineno,
                "MISSING_DOCSTRING",
                f"Function '{func.name}' needs a docstring.",
            )
        )
    checked_args = _extract_checked_parameters(func, is_method)
    violations.extend(_check_parameter_annotations(path, func, checked_args))
    violations.extend(_check_function_bounds(path, func, checked_args))
    return violations


def _references_firmware_path(node: ast.AST) -> bool:
    """Detect string literals inside a call expression mentioning the firmware directory."""
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            lowered = child.value.lower()
            if "firmware" in lowered or lowered.endswith(".dat"):
                return True
    return False


def _is_open_write_call(node: ast.Call) -> bool:
    """Return True when an open() call requests a mutating file mode."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
        return False
    mode_nodes = list(node.args[1:2]) + [kw.value for kw in node.keywords if kw.arg == "mode"]
    return any(isinstance(arg, ast.Constant) and arg.value in WRITE_MODES for arg in mode_nodes)


def _check_call_safety(path: Path, node: ast.Call) -> list[LintViolation]:
    """Check one call expression for dynamic execution or firmware write hazards."""
    violations: list[LintViolation] = []
    if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_BUILTINS:
        violations.append(
            LintViolation(
                path,
                node.lineno,
                "DYNAMIC_EXEC",
                f"Call to '{node.func.id}' is forbidden.",
            )
        )
    if _is_open_write_call(node) and _references_firmware_path(node):
        violations.append(
            LintViolation(
                path,
                node.lineno,
                "FIRMWARE_WRITE_RISK",
                "Writing to firmware paths is strictly forbidden.",
            )
        )
    if isinstance(node.func, ast.Attribute) and node.func.attr in WRITE_METHODS:
        if _references_firmware_path(node.func.value):
            violations.append(
                LintViolation(
                    path,
                    node.lineno,
                    "FIRMWARE_WRITE_RISK",
                    "Mutating firmware paths is strictly forbidden.",
                )
            )
    return violations


def _check_safety_rules(path: Path, tree: ast.Module) -> list[LintViolation]:
    """Forbid bare except, dynamic code execution, and write operations targeting firmware."""
    violations: list[LintViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            violations.append(
                LintViolation(path, node.lineno, "BARE_EXCEPT", "Bare except clause is forbidden.")
            )
        elif isinstance(node, ast.Call):
            violations.extend(_check_call_safety(path, node))
    return violations


def check_ast_rules(path: Path, source: str) -> list[LintViolation]:
    """Run all AST-based docstring, typing, complexity, import, and safety rules."""
    tree = ast.parse(source, filename=str(path))
    violations: list[LintViolation] = []
    if ast.get_docstring(tree) is None:
        violations.append(LintViolation(path, 1, "MISSING_DOCSTRING", "Module needs a docstring."))
    violations.extend(_check_imports(path, tree))
    violations.extend(_check_safety_rules(path, tree))
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            if ast.get_docstring(node) is None:
                violations.append(
                    LintViolation(
                        path,
                        node.lineno,
                        "MISSING_DOCSTRING",
                        f"Class '{node.name}' needs a docstring.",
                    )
                )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    violations.extend(
                        _check_function_signature_and_body(path, item, is_method=True)
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            violations.extend(_check_function_signature_and_body(path, node, is_method=False))
    return violations


def lint_file(path: Path) -> list[LintViolation]:
    """Validate a single Python source file against all deterministic gate rules."""
    source = path.read_text(encoding="utf-8")
    violations: list[LintViolation] = []
    violations.extend(check_no_hash_comments(path, source))
    violations.extend(check_line_hygiene(path, source))
    violations.extend(check_ast_rules(path, source))
    return sorted(violations, key=lambda v: (v.line, v.code))


def discover_python_files(roots: list[Path]) -> list[Path]:
    """Return sorted Python files under the requested target directories or files."""
    files: list[Path] = []
    for root in roots:
        if root.is_file() and root.suffix == ".py":
            files.append(root)
        elif root.is_dir():
            for candidate in sorted(root.rglob("*.py")):
                if "__pycache__" not in candidate.parts:
                    files.append(candidate)
    return files


def lint_targets(roots: list[Path]) -> list[LintViolation]:
    """Lint every discovered Python file under roots and return all violations."""
    violations: list[LintViolation] = []
    for file_path in discover_python_files(roots):
        violations.extend(lint_file(file_path))
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code 0 when all checks pass and 1 otherwise."""
    args = sys.argv[1:] if argv is None else argv
    roots = [Path(arg) for arg in args] if args else [Path("opengate"), Path("tests")]
    files = discover_python_files(roots)
    if not files:
        print("No Python files found to lint.")
        return 1
    violations = lint_targets(roots)
    for violation in violations:
        print(violation.format_line())
    if violations:
        print(f"LINT FAILED: {len(violations)} violation(s) across {len(files)} file(s).")
        return 1
    print(f"LINT PASSED: 0 violations across {len(files)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
