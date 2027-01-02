from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set
from . import ast_nodes as ast
from .ffi_bridge import call_foreign


class GkRuntimeError(RuntimeError):
    def __init__(self, message: str, line: int = 0, col: int = 0):
        super().__init__(message)
        self.line = line
        self.col = col


class SecurityError(GkRuntimeError):
    pass


class _ReturnSignal(Exception):
    def __init__(self, value: "GkValue"):
        self.value = value


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


def format_value(val: Any) -> str:
    if isinstance(val, GkValue):
        return format_value(val.value)
    if isinstance(val, list):
        return "[" + ", ".join(format_value(item) for item in val) + "]"
    if isinstance(val, dict):
        pairs = ", ".join(f"{k}: {format_value(v)}" for k, v in val.items())
        return "{" + pairs + "}"
    return str(val)


@dataclass
class GkValue:
    value: Any
    tainted: bool = False
    origin: Optional[str] = None

    def __str__(self) -> str:
        return format_value(self.value)


class Interpreter:
    def __init__(
        self,
        allowed_caps: Optional[Set[str]] = None,
        denied_caps: Optional[Set[str]] = None,
    ):
        self.globals: Dict[str, GkValue] = {}
        self.functions: Dict[str, ast.FnDecl] = {}
        self.capabilities: Set[str] = set()
        self.allowed_caps: Optional[Set[str]] = set(allowed_caps) if allowed_caps is not None else None
        self.denied_caps: Set[str] = set(denied_caps) if denied_caps is not None else set()
        self.output: List[str] = []

    def run(self, program: ast.Program) -> List[str]:
        self.output = []
        for stmt in program.statements:
            self.exec_stmt(stmt, self.globals)
        return self.output

    def exec_stmt(self, stmt: ast.Node, env: Dict[str, GkValue]) -> None:
        if isinstance(stmt, ast.CapStmt):
            self.capabilities.add(stmt.capability)
            return

        if isinstance(stmt, ast.LetStmt):
            env[stmt.name] = self.eval_expr(stmt.expr, env)
            return

        if isinstance(stmt, ast.AssignStmt):
            val = self.eval_expr(stmt.expr, env)
            if stmt.name in env:
                env[stmt.name] = val
                return
            if stmt.name in self.globals:
                self.globals[stmt.name] = val
                return
            raise GkRuntimeError(
                f"Cannot assign to undefined variable '{stmt.name}' at {stmt.line}:{stmt.col}",
                stmt.line,
                stmt.col,
            )

        if isinstance(stmt, ast.IndexAssignStmt):
            target = self.eval_expr(stmt.target, env)
            idx = self.eval_expr(stmt.index, env)
            val = self.eval_expr(stmt.expr, env)
            if isinstance(target.value, list):
                if not isinstance(idx.value, int):
                    raise GkRuntimeError(
                        f"Array index must be an integer at {stmt.line}:{stmt.col}",
                        stmt.line,
                        stmt.col,
                    )
                if idx.value < 0 or idx.value >= len(target.value):
                    raise GkRuntimeError(
                        f"Array index {idx.value} out of bounds at {stmt.line}:{stmt.col}",
                        stmt.line,
                        stmt.col,
                    )
                target.value[idx.value] = val
                return
            if isinstance(target.value, dict):
                target.value[str(idx.value)] = val
                return
            raise GkRuntimeError(
                f"Cannot index-assign into {type(target.value).__name__} at {stmt.line}:{stmt.col}",
                stmt.line,
                stmt.col,
            )

        if isinstance(stmt, ast.PrintStmt):
            val = self.eval_expr(stmt.expr, env)
            tag = " [tainted]" if val.tainted else ""
            line = f"{format_value(val)}{tag}"
            self.output.append(line)
            return

        if isinstance(stmt, ast.ReturnStmt):
            val = self.eval_expr(stmt.expr, env) if stmt.expr is not None else GkValue(None)
            raise _ReturnSignal(val)

        if isinstance(stmt, ast.BreakStmt):
            raise _BreakSignal()

        if isinstance(stmt, ast.ContinueStmt):
            raise _ContinueSignal()

        if isinstance(stmt, ast.FnDecl):
            self.functions[stmt.name] = stmt
            return

        if isinstance(stmt, ast.IfStmt):
            cond = self.eval_expr(stmt.condition, env)
            if cond.value:
                self.exec_block(stmt.then_branch, env)
            elif stmt.else_branch is not None:
                self.exec_block(stmt.else_branch, env)
            return

        if isinstance(stmt, ast.WhileStmt):
            while self.eval_expr(stmt.condition, env).value:
                try:
                    self.exec_block(stmt.body, env)
                except _BreakSignal:
                    break
                except _ContinueSignal:
                    continue
            return

        if isinstance(stmt, ast.ForStmt):
            iterable = self.eval_expr(stmt.iterable, env)
            if isinstance(iterable.value, list):
                items = iterable.value
            elif isinstance(iterable.value, str):
                items = [
                    GkValue(ch, tainted=iterable.tainted, origin=iterable.origin)
                    for ch in iterable.value
                ]
            elif isinstance(iterable.value, dict):
                items = [
                    GkValue(k, tainted=iterable.tainted, origin=iterable.origin)
                    for k in iterable.value.keys()
                ]
            else:
                raise GkRuntimeError(
                    f"Value of type {type(iterable.value).__name__} is not iterable at {stmt.line}:{stmt.col}",
                    stmt.line,
                    stmt.col,
                )

            for item in items:
                if iterable.tainted and not item.tainted:
                    bound = GkValue(item.value, tainted=True, origin=iterable.origin)
                else:
                    bound = item
                env[stmt.var_name] = bound
                try:
                    self.exec_block(stmt.body, env)
                except _BreakSignal:
                    break
                except _ContinueSignal:
                    continue
            return

        if isinstance(stmt, ast.ExprStmt):
            self.eval_expr(stmt.expr, env)
            return

        raise GkRuntimeError(f"Unsupported statement: {type(stmt).__name__}", stmt.line, stmt.col)

    def exec_block(self, block: ast.Block, env: Dict[str, GkValue]) -> None:
        for stmt in block.statements:
            self.exec_stmt(stmt, env)

    def _require_cap(self, cap: str, sink: str, line: int = 0, col: int = 0) -> None:
        if cap in self.denied_caps:
            raise SecurityError(
                f"Capability '{cap}' denied by host policy (--deny-cap) when calling '{sink}'.",
                line,
                col,
            )
        if self.allowed_caps is not None and cap not in self.allowed_caps:
            raise SecurityError(
                f"Capability '{cap}' denied by host policy (--allow-cap) when calling '{sink}'.",
                line,
                col,
            )
        if cap not in self.capabilities:
            raise SecurityError(
                f"Capability '{cap}' required before calling '{sink}'. Add 'cap {cap}' to grant it.",
                line,
                col,
            )

    def _find_taint(self, val: Any, _seen: Optional[Set[int]] = None) -> Optional[str]:
        if _seen is None:
            _seen = set()
        if id(val) in _seen:
            return None
        if isinstance(val, GkValue):
            _seen.add(id(val))
            if val.tainted:
                return val.origin or "external"
            return self._find_taint(val.value, _seen)
        if isinstance(val, list):
            _seen.add(id(val))
            for item in val:
                origin = self._find_taint(item, _seen)
                if origin is not None:
                    return origin
            return None
        if isinstance(val, dict):
            _seen.add(id(val))
            for k, v in val.items():
                origin = self._find_taint(k, _seen)
                if origin is not None:
                    return origin
                origin = self._find_taint(v, _seen)
                if origin is not None:
                    return origin
            return None
        return None

    def _reject_tainted(self, val: GkValue, sink: str, line: int = 0, col: int = 0) -> None:
        origin = self._find_taint(val)
        if origin is not None:
            raise SecurityError(
                f"Tainted value blocked at sink '{sink}' (origin: {origin}). Use sanitize(...) first.",
                line,
                col,
            )

    def eval_expr(self, expr: ast.Node, env: Dict[str, GkValue]) -> GkValue:
        if isinstance(expr, ast.Literal):
            return GkValue(expr.value, tainted=False)

        if isinstance(expr, ast.Identifier):
            if expr.name in env:
                return env[expr.name]
            if expr.name in self.globals:
                return self.globals[expr.name]
            raise GkRuntimeError(
                f"Undefined variable '{expr.name}' at {expr.line}:{expr.col}",
                expr.line,
                expr.col,
            )

        if isinstance(expr, ast.ArrayLiteral):
            elems = [self.eval_expr(e, env) for e in expr.elements]
            return GkValue(elems, tainted=False)

        if isinstance(expr, ast.MapLiteral):
            mapping: Dict[str, GkValue] = {}
            for k_node, v_node in expr.entries:
                key_val = self.eval_expr(k_node, env)
                val_val = self.eval_expr(v_node, env)
                mapping[str(key_val.value)] = val_val
            return GkValue(mapping, tainted=False)

        if isinstance(expr, ast.IndexExpr):
            target = self.eval_expr(expr.target, env)
            index = self.eval_expr(expr.index, env)
            if isinstance(target.value, list):
                if not isinstance(index.value, int):
                    raise GkRuntimeError(
                        f"Array index must be an integer at {expr.line}:{expr.col}",
                        expr.line,
                        expr.col,
                    )
                if index.value < 0 or index.value >= len(target.value):
                    raise GkRuntimeError(
                        f"Array index {index.value} out of bounds at {expr.line}:{expr.col}",
                        expr.line,
                        expr.col,
                    )
                elem = target.value[index.value]
                if target.tainted and not elem.tainted:
                    return GkValue(elem.value, tainted=True, origin=target.origin)
                return elem
            if isinstance(target.value, dict):
                key = str(index.value)
                if key not in target.value:
                    raise GkRuntimeError(
                        f"Map key {key!r} not found at {expr.line}:{expr.col}",
                        expr.line,
                        expr.col,
                    )
                val = target.value[key]
                if target.tainted and not val.tainted:
                    return GkValue(val.value, tainted=True, origin=target.origin)
                return val
            if isinstance(target.value, str):
                if not isinstance(index.value, int):
                    raise GkRuntimeError(
                        f"String index must be an integer at {expr.line}:{expr.col}",
                        expr.line,
                        expr.col,
                    )
                return GkValue(
                    target.value[index.value],
                    tainted=target.tainted,
                    origin=target.origin,
                )
            raise GkRuntimeError(
                f"Cannot index value of type {type(target.value).__name__} at {expr.line}:{expr.col}",
                expr.line,
                expr.col,
            )

        if isinstance(expr, ast.TaintExpr):
            inner = self.eval_expr(expr.expr, env)
            return GkValue(inner.value, tainted=True, origin=expr.origin)

        if isinstance(expr, ast.SanitizeExpr):
            inner = self.eval_expr(expr.expr, env)
            return GkValue(inner.value, tainted=False, origin=None)

        if isinstance(expr, ast.FfiCallExpr):
            args = [self.eval_expr(a, env).value for a in expr.args]
            result = call_foreign(expr.target, *args)
            return GkValue(result, tainted=True, origin=f"ffi:{expr.target}")

        if isinstance(expr, ast.UnaryOp):
            operand = self.eval_expr(expr.operand, env)
            if expr.op == "-":
                return GkValue(-operand.value, tainted=operand.tainted, origin=operand.origin)
            if expr.op == "!":
                return GkValue(not bool(operand.value), tainted=operand.tainted, origin=operand.origin)
            raise GkRuntimeError(f"Unknown unary operator: {expr.op}", expr.line, expr.col)

        if isinstance(expr, ast.BinaryOp):
            op = expr.op
            if op == "&&":
                left = self.eval_expr(expr.left, env)
                if not bool(left.value):
                    return GkValue(False, tainted=left.tainted, origin=left.origin)
                right = self.eval_expr(expr.right, env)
                tainted = left.tainted or right.tainted
                origin = left.origin if left.tainted else right.origin
                return GkValue(bool(right.value), tainted=tainted, origin=origin)
            if op == "||":
                left = self.eval_expr(expr.left, env)
                if bool(left.value):
                    return GkValue(True, tainted=left.tainted, origin=left.origin)
                right = self.eval_expr(expr.right, env)
                tainted = left.tainted or right.tainted
                origin = left.origin if left.tainted else right.origin
                return GkValue(bool(right.value), tainted=tainted, origin=origin)

            left = self.eval_expr(expr.left, env)
            right = self.eval_expr(expr.right, env)
            tainted = left.tainted or right.tainted
            origin = left.origin if left.tainted else right.origin
            if op == "+":
                if isinstance(left.value, str) or isinstance(right.value, str):
                    return GkValue(
                        f"{format_value(left)}{format_value(right)}",
                        tainted=tainted,
                        origin=origin,
                    )
                return GkValue(left.value + right.value, tainted=tainted, origin=origin)
            if op == "-":
                return GkValue(left.value - right.value, tainted=tainted, origin=origin)
            if op == "*":
                return GkValue(left.value * right.value, tainted=tainted, origin=origin)
            if op == "/":
                return GkValue(left.value / right.value, tainted=tainted, origin=origin)
            if op == "%":
                return GkValue(left.value % right.value, tainted=tainted, origin=origin)
            if op == "==":
                return GkValue(left.value == right.value, tainted=tainted, origin=origin)
            if op == "!=":
                return GkValue(left.value != right.value, tainted=tainted, origin=origin)
            if op == "<":
                return GkValue(left.value < right.value, tainted=tainted, origin=origin)
            if op == ">":
                return GkValue(left.value > right.value, tainted=tainted, origin=origin)
            if op == "<=":
                return GkValue(left.value <= right.value, tainted=tainted, origin=origin)
            if op == ">=":
                return GkValue(left.value >= right.value, tainted=tainted, origin=origin)
            raise GkRuntimeError(f"Unknown operator: {op}", expr.line, expr.col)

        if isinstance(expr, ast.CallExpr):
            args = [self.eval_expr(a, env) for a in expr.args]
            return self.call_function(expr.name, args, expr.line, expr.col)

        raise GkRuntimeError(f"Unsupported expression: {type(expr).__name__}", expr.line, expr.col)

    def call_function(
        self, name: str, args: List[GkValue], line: int = 0, col: int = 0
    ) -> GkValue:
        # Built-in privileged sinks (simulated safely in v0.2)
        if name == "exec":
            self._require_cap("exec", "exec", line, col)
            self._reject_tainted(args[0], "exec", line, col)
            return GkValue(f"[sim:exec] {format_value(args[0])}", tainted=False)

        if name == "read_file":
            self._require_cap("fs", "read_file", line, col)
            self._reject_tainted(args[0], "read_file", line, col)
            return GkValue(f"[sim:read_file] {format_value(args[0])}", tainted=True, origin="fs")

        if name == "http_get":
            self._require_cap("net", "http_get", line, col)
            self._reject_tainted(args[0], "http_get", line, col)
            return GkValue(f"[sim:http_get] {format_value(args[0])}", tainted=True, origin="net")

        if name == "is_tainted":
            return GkValue(self._find_taint(args[0]) is not None, tainted=False)

        if name == "sanitize_path":
            if len(args) != 1:
                raise GkRuntimeError(f"sanitize_path() expects 1 arg, got {len(args)}", line, col)
            raw = str(args[0].value)
            if not raw:
                raise SecurityError("sanitize_path() rejected empty path.", line, col)
            if "\x00" in raw:
                raise SecurityError("sanitize_path() rejected null byte in path.", line, col)
            if "\\" in raw:
                raise SecurityError(
                    f"sanitize_path() rejected backslash in path '{raw}'.", line, col
                )
            if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
                raise SecurityError(
                    f"sanitize_path() rejected absolute path '{raw}'.", line, col
                )
            if any(part == ".." for part in raw.split("/")):
                raise SecurityError(
                    f"sanitize_path() rejected path traversal in '{raw}'.", line, col
                )
            return GkValue(raw, tainted=False, origin=None)

        if name == "sanitize_shell":
            if len(args) != 1:
                raise GkRuntimeError(f"sanitize_shell() expects 1 arg, got {len(args)}", line, col)
            raw = str(args[0].value)
            if not raw:
                raise SecurityError("sanitize_shell() rejected empty shell input.", line, col)
            if "\x00" in raw or "\n" in raw or "\r" in raw:
                raise SecurityError(
                    "sanitize_shell() rejected control character in shell input.", line, col
                )
            forbidden = ";|&`$><(){}\\*?!'\""
            bad = next((ch for ch in raw if ch in forbidden), None)
            if bad is not None:
                raise SecurityError(
                    f"sanitize_shell() rejected shell metacharacter '{bad}' in '{raw}'.",
                    line,
                    col,
                )
            return GkValue(raw, tainted=False, origin=None)

        if name == "len":
            if len(args) != 1:
                raise GkRuntimeError(f"len() expects 1 arg, got {len(args)}", line, col)
            return GkValue(len(args[0].value), tainted=args[0].tainted, origin=args[0].origin)

        if name == "push":
            if len(args) != 2 or not isinstance(args[0].value, list):
                raise GkRuntimeError("push(array, value) expects an array and a value", line, col)
            args[0].value.append(args[1])
            return args[0]

        if name == "keys":
            if len(args) != 1 or not isinstance(args[0].value, dict):
                raise GkRuntimeError("keys(map) expects a map", line, col)
            return GkValue(
                [GkValue(k, tainted=args[0].tainted, origin=args[0].origin) for k in args[0].value.keys()],
                tainted=False,
            )

        if name == "range":
            if len(args) == 1:
                nums = range(int(args[0].value))
            elif len(args) == 2:
                nums = range(int(args[0].value), int(args[1].value))
            else:
                raise GkRuntimeError("range() expects 1 or 2 integer arguments", line, col)
            return GkValue([GkValue(n, tainted=False) for n in nums], tainted=False)

        if name in self.functions:
            fn = self.functions[name]
            if len(args) != len(fn.params):
                raise GkRuntimeError(
                    f"{name}() expects {len(fn.params)} args, got {len(args)}",
                    line,
                    col,
                )
            local_env = dict(self.globals)
            for p, a in zip(fn.params, args):
                local_env[p] = a
            try:
                self.exec_block(fn.body, local_env)
            except _ReturnSignal as ret:
                return ret.value
            return GkValue(None)

        raise GkRuntimeError(f"Undefined function '{name}' at {line}:{col}", line, col)
