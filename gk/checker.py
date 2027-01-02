"""Static taint & capability analyzer for gk.

Runs before execution with zero side effects so teams can gate scripts
in CI/CD (`gk check app.gk` or `gk check --json app.gk`).
"""

from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Set, Tuple
from . import ast_nodes as ast


# Sink function -> (required capability, return taint origin or None)
SINKS: Dict[str, Tuple[str, Optional[str]]] = {
    "exec": ("exec", None),
    "read_file": ("fs", "fs"),
    "http_get": ("net", "net"),
}


@dataclass
class Diagnostic:
    severity: str  # "error" or "warning"
    code: str
    message: str
    line: int
    col: int

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _merge_env(a: Dict[str, Optional[str]], b: Dict[str, Optional[str]]) -> Dict[str, Optional[str]]:
    merged: Dict[str, Optional[str]] = {}
    for key in set(a.keys()) | set(b.keys()):
        merged[key] = a.get(key) or b.get(key)
    return merged


class StaticChecker:
    def __init__(
        self,
        allowed_caps: Optional[Set[str]] = None,
        denied_caps: Optional[Set[str]] = None,
    ):
        self.allowed_caps: Optional[Set[str]] = set(allowed_caps) if allowed_caps is not None else None
        self.denied_caps: Set[str] = set(denied_caps) if denied_caps is not None else set()
        self.declared_caps: Dict[str, ast.CapStmt] = {}
        self.used_caps: Set[str] = set()
        self.functions: Dict[str, ast.FnDecl] = {}
        self.diagnostics: List[Diagnostic] = []
        self._call_stack: Set[Tuple[str, Tuple[bool, ...]]] = set()
        self._seen_diagnostics: Set[Tuple[str, str, str, int, int]] = set()

    def check(self, program: ast.Program) -> List[Diagnostic]:
        self.declared_caps = {}
        self.used_caps = set()
        self.functions = {}
        self.diagnostics = []
        self._call_stack = set()
        self._seen_diagnostics = set()

        # Pass 1: collect top-level capabilities and function declarations
        for stmt in program.statements:
            if isinstance(stmt, ast.CapStmt):
                self.declared_caps.setdefault(stmt.capability, stmt)
            elif isinstance(stmt, ast.FnDecl):
                self.functions[stmt.name] = stmt

        # Pass 2: analyze statements with conservative taint tracking
        env: Dict[str, Optional[str]] = {}
        for stmt in program.statements:
            self._check_stmt(stmt, env, emit=True)

        # Pass 3: warn on unused declared capabilities (least-privilege hygiene)
        for cap, node in self.declared_caps.items():
            if cap not in self.used_caps:
                self.diagnostics.append(
                    Diagnostic(
                        severity="warning",
                        code="UNUSED_CAP",
                        message=f"Declared capability 'cap {cap}' is never used by any sink.",
                        line=node.line,
                        col=node.col,
                    )
                )

        return self.diagnostics

    def _error(self, code: str, message: str, line: int, col: int) -> None:
        diag = Diagnostic("error", code, message, line, col)
        key = (diag.severity, diag.code, diag.message, diag.line, diag.col)
        if key not in self._seen_diagnostics:
            self._seen_diagnostics.add(key)
            self.diagnostics.append(diag)

    def _check_stmt(self, stmt: ast.Node, env: Dict[str, Optional[str]], emit: bool) -> Optional[str]:
        if isinstance(stmt, ast.CapStmt):
            return None

        if isinstance(stmt, ast.FnDecl):
            # Analyze function body with clean parameters in an isolated copy
            fn_env = dict(env)
            for p in stmt.params:
                fn_env[p] = None
            call_key = (stmt.name, tuple(False for _ in stmt.params))
            if call_key in self._call_stack:
                return None
            self._call_stack.add(call_key)
            try:
                self._check_block(stmt.body, fn_env, emit=emit)
            finally:
                self._call_stack.discard(call_key)
            return None

        if isinstance(stmt, ast.LetStmt):
            taint = self._check_expr(stmt.expr, env, emit=emit)
            env[stmt.name] = taint
            return None

        if isinstance(stmt, ast.AssignStmt):
            taint = self._check_expr(stmt.expr, env, emit=emit)
            env[stmt.name] = taint
            return None

        if isinstance(stmt, ast.IndexAssignStmt):
            self._check_expr(stmt.index, env, emit=emit)
            val_taint = self._check_expr(stmt.expr, env, emit=emit)
            if isinstance(stmt.target, ast.Identifier) and val_taint:
                env[stmt.target.name] = env.get(stmt.target.name) or val_taint
            else:
                self._check_expr(stmt.target, env, emit=emit)
            return None

        if isinstance(stmt, ast.PrintStmt):
            self._check_expr(stmt.expr, env, emit=emit)
            return None

        if isinstance(stmt, ast.ReturnStmt):
            if stmt.expr is not None:
                return self._check_expr(stmt.expr, env, emit=emit)
            return None

        if isinstance(stmt, (ast.BreakStmt, ast.ContinueStmt)):
            return None

        if isinstance(stmt, ast.IfStmt):
            self._check_expr(stmt.condition, env, emit=emit)
            then_env = dict(env)
            else_env = dict(env)
            self._check_block(stmt.then_branch, then_env, emit=emit)
            if stmt.else_branch is not None:
                self._check_block(stmt.else_branch, else_env, emit=emit)
            merged = _merge_env(then_env, else_env)
            env.clear()
            env.update(merged)
            return None

        if isinstance(stmt, ast.WhileStmt):
            # Fixed-point style two-pass analysis catches loop-carried taint
            loop_env = dict(env)
            self._check_expr(stmt.condition, loop_env, emit=False)
            self._check_block(stmt.body, loop_env, emit=False)
            merged = _merge_env(env, loop_env)
            self._check_expr(stmt.condition, merged, emit=emit)
            self._check_block(stmt.body, merged, emit=emit)
            env.clear()
            env.update(_merge_env(env, merged))
            return None

        if isinstance(stmt, ast.ForStmt):
            iter_taint = self._check_expr(stmt.iterable, env, emit=emit)
            loop_env = dict(env)
            loop_env[stmt.var_name] = iter_taint
            self._check_block(stmt.body, loop_env, emit=False)
            merged = _merge_env(env, loop_env)
            merged[stmt.var_name] = merged.get(stmt.var_name) or iter_taint
            self._check_block(stmt.body, merged, emit=emit)
            env.clear()
            env.update(merged)
            return None

        if isinstance(stmt, ast.ExprStmt):
            self._check_expr(stmt.expr, env, emit=emit)
            return None

        return None

    def _check_block(self, block: Optional[ast.Block], env: Dict[str, Optional[str]], emit: bool) -> Optional[str]:
        if block is None:
            return None
        ret_taint: Optional[str] = None
        for stmt in block.statements:
            t = self._check_stmt(stmt, env, emit=emit)
            if t:
                ret_taint = ret_taint or t
        return ret_taint

    def _check_expr(self, expr: Optional[ast.Node], env: Dict[str, Optional[str]], emit: bool) -> Optional[str]:
        if expr is None:
            return None

        if isinstance(expr, ast.Literal):
            return None

        if isinstance(expr, ast.Identifier):
            return env.get(expr.name)

        if isinstance(expr, ast.TaintExpr):
            self._check_expr(expr.expr, env, emit=emit)
            return expr.origin or "external"

        if isinstance(expr, ast.SanitizeExpr):
            self._check_expr(expr.expr, env, emit=emit)
            return None

        if isinstance(expr, ast.FfiCallExpr):
            for arg in expr.args:
                self._check_expr(arg, env, emit=emit)
            return f"ffi:{expr.target}"

        if isinstance(expr, ast.ArrayLiteral):
            origin: Optional[str] = None
            for elem in expr.elements:
                origin = origin or self._check_expr(elem, env, emit=emit)
            return origin

        if isinstance(expr, ast.MapLiteral):
            origin = None
            for k, v in expr.entries:
                origin = origin or self._check_expr(k, env, emit=emit)
                origin = origin or self._check_expr(v, env, emit=emit)
            return origin

        if isinstance(expr, ast.IndexExpr):
            target_taint = self._check_expr(expr.target, env, emit=emit)
            self._check_expr(expr.index, env, emit=emit)
            return target_taint

        if isinstance(expr, ast.UnaryOp):
            return self._check_expr(expr.operand, env, emit=emit)

        if isinstance(expr, ast.BinaryOp):
            left = self._check_expr(expr.left, env, emit=emit)
            right = self._check_expr(expr.right, env, emit=emit)
            return left or right

        if isinstance(expr, ast.CallExpr):
            arg_taints = [self._check_expr(a, env, emit=emit) for a in expr.args]

            if expr.name in SINKS:
                req_cap, ret_origin = SINKS[expr.name]
                self.used_caps.add(req_cap)
                if emit and req_cap in self.denied_caps:
                    self._error(
                        "POLICY_DENIED_CAP",
                        f"Capability 'cap {req_cap}' required by '{expr.name}()' is denied by host policy (--deny-cap).",
                        expr.line,
                        expr.col,
                    )
                elif emit and self.allowed_caps is not None and req_cap not in self.allowed_caps:
                    self._error(
                        "POLICY_DENIED_CAP",
                        f"Capability 'cap {req_cap}' required by '{expr.name}()' is denied by host policy (--allow-cap).",
                        expr.line,
                        expr.col,
                    )
                if emit and req_cap not in self.declared_caps:
                    self._error(
                        "MISSING_CAP",
                        f"Missing capability 'cap {req_cap}' required by '{expr.name}()'.",
                        expr.line,
                        expr.col,
                    )
                if emit and arg_taints and arg_taints[0]:
                    self._error(
                        "TAINTED_SINK",
                        f"Tainted data (origin: {arg_taints[0]}) may reach sink '{expr.name}()'. Use sanitize(...) first.",
                        expr.line,
                        expr.col,
                    )
                return ret_origin

            if expr.name in ("is_tainted", "sanitize_path", "sanitize_shell"):
                return None

            if expr.name == "push":
                if len(expr.args) == 2 and isinstance(expr.args[0], ast.Identifier) and arg_taints[1]:
                    env[expr.args[0].name] = env.get(expr.args[0].name) or arg_taints[1]
                return arg_taints[0] if arg_taints else None

            if expr.name == "len" or expr.name == "keys":
                return arg_taints[0] if arg_taints else None

            if expr.name == "range":
                return None

            if expr.name in self.functions:
                fn = self.functions[expr.name]
                call_key = (expr.name, tuple(bool(t) for t in arg_taints))
                if call_key in self._call_stack:
                    return None
                fn_env = dict(env)
                for param, taint in zip(fn.params, arg_taints):
                    fn_env[param] = taint
                self._call_stack.add(call_key)
                try:
                    return self._check_block(fn.body, fn_env, emit=emit)
                finally:
                    self._call_stack.discard(call_key)

            return None

        return None


def check_program(
    program: ast.Program,
    allowed_caps: Optional[Set[str]] = None,
    denied_caps: Optional[Set[str]] = None,
) -> List[Diagnostic]:
    return StaticChecker(allowed_caps=allowed_caps, denied_caps=denied_caps).check(program)


def format_diagnostic(diag: Diagnostic, filepath: str, source_lines: List[str]) -> str:
    header = f"{filepath}:{diag.line}:{diag.col}: {diag.severity} [{diag.code}] {diag.message}"
    if 1 <= diag.line <= len(source_lines):
        src = source_lines[diag.line - 1]
        caret = " " * max(diag.col - 1, 0) + "^"
        return f"{header}\n  | {src}\n  | {caret}"
    return header
