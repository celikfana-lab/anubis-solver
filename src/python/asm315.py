#!/usr/bin/env python3
"""asm315 — raw CPython 3.15 bytecode assembler + tiny source compiler.

The Python tier has no `.py` solver source.  This file is the assembler used
at build time: it emits CPython 3.15 code objects directly (opcode bytes,
inline cache slots, EXTENDED_ARG, relative jumps) and marshals them into a
real sourceless `.pyc`.

Only the build tool needs CPython 3.15; the generated `.pyc` is 3.15-only by
construction (its magic number and bytecode are both 3.15's).
"""
from __future__ import annotations

import ast
import opcode
import types

OPMAP = opcode.opmap
CACHES = opcode._inline_cache_entries

# NB_* oparg indices for BINARY_OP (3.15)
NB = {}
for _i, (_name, _sym) in enumerate(opcode._nb_ops):
    NB[_sym] = _i
NB["[]"] = NB.get("[]", 26)
# COMPARISON_* masks in pycore_code.h (3.15)
CMP_MASK = {"<": 2, "<=": 10, "==": 8, "!=": 7, ">": 4, ">=": 12}
CMP_IDX = {s: i for i, s in enumerate(opcode.cmp_op)}

# LOAD_COMMON_CONSTANT indices (pycore_opcode_utils.h)
COMMON_CONST = {
    None: 7, "": 8, True: 9, False: 10, -1: 11,
}


class Asm:
    """One code object.  Labels resolve after every instruction is known."""

    def __init__(self, name="<pybc>", filename="<pybc>", firstlineno=1):
        self.code_name = name
        self.code_filename = filename
        self.firstlineno = firstlineno
        self.items = []                 # ('label', str) | ('op', opname, arg)
        self.consts = []
        self.const_keys = {}
        self.names = []
        self.name_keys = {}
        self.varnames = []
        self.var_keys = {}
        self.argcount = 0
        self.flags = 0
        self.stacksize = 256

    # ---- tables ---------------------------------------------------------
    def const(self, value):
        if value is None:
            key = ("none",)
        elif isinstance(value, bool):
            key = ("bool", value)
        elif isinstance(value, int):
            key = ("int", value)
        elif isinstance(value, float):
            key = ("float", value)
        elif isinstance(value, (bytes, str, tuple)):
            key = (type(value).__name__, value)
        elif isinstance(value, types.CodeType):
            key = ("code", id(value))
        else:
            raise TypeError(f"unsupported constant {value!r}")
        idx = self.const_keys.get(key)
        if idx is None:
            idx = len(self.consts)
            self.const_keys[key] = idx
            self.consts.append(value)
        return idx

    def name(self, s):
        idx = self.name_keys.get(s)
        if idx is None:
            idx = len(self.names)
            self.name_keys[s] = idx
            self.names.append(s)
        return idx

    def local(self, s):
        idx = self.var_keys.get(s)
        if idx is None:
            idx = len(self.varnames)
            self.var_keys[s] = idx
            self.varnames.append(s)
        return idx

    # ---- emission -------------------------------------------------------
    def label(self, name):
        self.items.append(("label", name))

    def emit(self, opname, arg=0):
        if opname not in OPMAP:
            raise ValueError(f"unknown opcode {opname}")
        self.items.append(("op", opname, arg))

    def _layout(self):
        instrs = []
        labels_at = {}
        pos = 0
        pending = []
        for item in self.items:
            if item[0] == "label":
                pending.append(item[1])
            else:
                _, opname, arg = item
                ins = {
                    "op": opname, "arg": arg, "labels": pending,
                    "cache": CACHES.get(opname, 0), "ext": 0,
                }
                pending = []
                instrs.append(ins)
        if pending:
            instrs.append({"op": None, "arg": 0, "labels": pending,
                           "cache": 0, "ext": 0})
        # iterate to a fixed point: EXTENDED_ARG changes offsets, which can
        # change a jump distance's width.
        for _ in range(20):
            off = 0
            for ins in instrs:
                ins["start"] = off
                ins["off"] = off + ins["ext"]
                for lbl in ins["labels"]:
                    labels_at[lbl] = off
                off += ins["ext"] + 1 + ins["cache"]
            end_off = off
            changed = False
            for ins in instrs:
                opname = ins["op"]
                if opname is None:
                    continue
                arg = ins["arg"]
                if isinstance(arg, tuple) and arg[0] == "label":
                    lbl = arg[1]
                    if lbl not in labels_at:
                        raise KeyError(f"undefined label {lbl}")
                    target = labels_at[lbl]
                    caches = ins["cache"]
                    base = ins["off"] + 1 + caches   # in code units
                    if opname.startswith("JUMP_BACKWARD"):
                        val = base - target
                        if val < 0:
                            raise ValueError(f"backward jump {opname} to later label {lbl}")
                    elif opname in ("JUMP_FORWARD", "POP_JUMP_IF_FALSE",
                                    "POP_JUMP_IF_TRUE", "FOR_ITER", "SEND"):
                        val = target - base
                        if val < 0:
                            raise ValueError(f"forward jump {opname} to earlier label {lbl}")
                    else:
                        raise ValueError(f"no jump handling for {opname}")
                    arg = val
                else:
                    if arg < 0:
                        arg = arg & 0xFFFFFFFF
                    if arg > 0xFFFFFFFF:
                        raise ValueError("oparg too large")
                ins["resolved"] = arg
                ext = 0
                if arg > 0xFF:
                    ext = (arg.bit_length() + 7) // 8 - 1
                if ext != ins["ext"]:
                    ins["ext"] = ext
                    changed = True
            if not changed:
                break
        else:
            raise RuntimeError("layout did not converge")
        return instrs, end_off

    def finalize(self):
        instrs, end_units = self._layout()
        out = bytearray()
        for ins in instrs:
            opname = ins["op"]
            if opname is None:
                continue
            arg = ins["resolved"]
            ext = ins["ext"]
            for k in range(ext, 0, -1):
                out.append(OPMAP["EXTENDED_ARG"])
                out.append((arg >> (8 * k)) & 0xFF)
            out.append(OPMAP[opname])
            out.append(arg & 0xFF)
            for _ in range(ins["cache"]):
                out.append(0)
                out.append(0)
        if len(out) != end_units * 2:
            raise AssertionError("layout mismatch")
        consts = tuple(self.consts)
        if not consts:
            consts = (None,)
        return types.CodeType(
            self.argcount, 0, 0, len(self.varnames), self.stacksize,
            self.flags, bytes(out), consts, tuple(self.names),
            tuple(self.varnames), self.code_filename, self.code_name, self.code_name,
            self.firstlineno, b"", b"", (), (),
        )


class Compiler:
    """Compile a small imperative subset of Python to raw 3.15 bytecode.

    There is no dependency on CPython's compiler: every opcode and cache slot
    is emitted by Asm.  Supported: functions, local variables, if/else,
    while, break/continue, return, calls, lists, indexing, arithmetic,
    comparisons and literals.
    """

    def __init__(self, filename="<pybc>"):
        self.filename = filename
        self.codes = {}

    # ---- locals ---------------------------------------------------------
    @staticmethod
    def _collect_locals(fn):
        names = [a.arg for a in fn.args.args]
        seen = set(names)

        class V(ast.NodeVisitor):
            def visit_Name(self, node):
                if isinstance(node.ctx, ast.Store) and node.id not in seen:
                    seen.add(node.id)
                    names.append(node.id)

            def visit_FunctionDef(self, node):
                # nested functions are not supported
                return

        for stmt in fn.body:
            V().visit(stmt)
        return names

    # ---- function -------------------------------------------------------
    def compile_function(self, node):
        a = Asm(name=node.name, filename=self.filename)
        a.flags = 0x3  # CO_OPTIMIZED | CO_NEWLOCALS
        a.argcount = len(node.args.args)
        for arg in node.args.args:
            a.local(arg.arg)
        for name in self._collect_locals(node):
            a.local(name)
        a.emit("RESUME", 0)
        self._function = a
        self._comp_func(node)
        return a.finalize()

    def _comp_func(self, node):
        body = node.body
        # skip docstring
        if (body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)):
            body = body[1:]
        self._break = []
        self._continue = []
        self._stmts(body)
        # implicit return None
        self._load_const(None)
        self._emit("RETURN_VALUE", 0)

    # ---- helpers --------------------------------------------------------
    @property
    def a(self):
        return self._function

    def _emit(self, op, arg=0):
        self.a.emit(op, arg)

    def _label(self, name):
        self.a.label(name)

    def _load_const(self, value):
        # Small-int / common-constant fast paths (3.15).
        if (value is None or isinstance(value, bool) or value == ""
                or (type(value) is int and value == -1)):
            self._emit("LOAD_COMMON_CONSTANT", COMMON_CONST[value])
            return
        if type(value) is int and 0 <= value <= 255:
            self._emit("LOAD_SMALL_INT", value)
            return
        self._emit("LOAD_CONST", self.a.const(value))

    def _load_name(self, name, push_null=False):
        idx = self.a.var_keys.get(name)
        if idx is not None:
            self._emit("LOAD_FAST", idx)
            if push_null:
                self._emit("PUSH_NULL", 0)
        else:
            n = self.a.name(name)
            self._emit("LOAD_GLOBAL", (n << 1) | (1 if push_null else 0))

    def _store_name(self, name):
        self._emit("STORE_FAST", self.a.local(name))

    # ---- statements -----------------------------------------------------
    def _stmts(self, body):
        for st in body:
            self._stmt(st)

    def _stmt(self, st):
        if isinstance(st, ast.Pass):
            return
        if isinstance(st, ast.Expr):
            self._expr(st.value)
            self._emit("POP_TOP", 0)
            return
        if isinstance(st, ast.Assign):
            value = st.value
            target = st.targets[0]
            if isinstance(target, ast.Name):
                self._expr(value)
                self._store_name(target.id)
                return
            if isinstance(target, ast.Tuple) and all(isinstance(t, ast.Name) for t in target.elts):
                self._expr(value)
                self._emit("UNPACK_SEQUENCE", len(target.elts))
                for t in target.elts:
                    self._store_name(t.id)
                return
            if isinstance(target, ast.Subscript):
                self._expr(value)
                self._expr(target.value)
                self._expr(target.slice)
                self._emit("STORE_SUBSCR", 0)
                return
            raise NotImplementedError("assignment target")
        if isinstance(st, ast.AugAssign):
            if not isinstance(st.target, ast.Name):
                raise NotImplementedError("aug target")
            name = st.target.id
            self._load_name(name)
            self._expr(st.value)
            op = self._binop_name(st.op)
            self._emit("BINARY_OP", NB[op])
            self._store_name(name)
            return
        if isinstance(st, ast.If):
            self._expr(st.test)
            self._emit("TO_BOOL", 0)
            end = self._new_label("if_end")
            self._emit("POP_JUMP_IF_FALSE", ("label", end))
            self._stmts(st.body)
            if st.orelse:
                other = self._new_label("if_else")
                self._emit("JUMP_FORWARD", ("label", other))
                self._label(end)
                self._stmts(st.orelse)
                self._label(other)
            else:
                self._label(end)
            return
        if isinstance(st, ast.While):
            top = self._new_label("while_top")
            end = self._new_label("while_end")
            self._label(top)
            self._continue.append(top)
            self._break.append(end)
            self._expr(st.test)
            self._emit("TO_BOOL", 0)
            self._emit("POP_JUMP_IF_FALSE", ("label", end))
            self._stmts(st.body)
            self._emit("JUMP_BACKWARD", ("label", top))
            self._label(end)
            self._continue.pop()
            self._break.pop()
            return
        if isinstance(st, ast.Break):
            self._emit("JUMP_FORWARD", ("label", self._break[-1]))
            return
        if isinstance(st, ast.Continue):
            self._emit("JUMP_BACKWARD", ("label", self._continue[-1]))
            return
        if isinstance(st, ast.Return):
            if st.value is None:
                self._load_const(None)
            else:
                self._expr(st.value)
            self._emit("RETURN_VALUE", 0)
            return
        raise NotImplementedError(f"statement {type(st).__name__}")

    # ---- expressions ----------------------------------------------------
    def _new_label(self, prefix):
        n = getattr(self, "_label_no", 0)
        self._label_no = n + 1
        return f"_{prefix}_{n}"

    @staticmethod
    def _binop_name(op):
        return {
            ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/",
            ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**",
            ast.LShift: "<<", ast.RShift: ">>",
            ast.BitOr: "|", ast.BitXor: "^", ast.BitAnd: "&",
        }[type(op)]

    def _expr(self, e):
        if isinstance(e, ast.Constant):
            self._load_const(e.value)
            return
        if isinstance(e, ast.Name):
            if isinstance(e.ctx, ast.Load):
                self._load_name(e.id)
                return
            raise NotImplementedError("name ctx")
        if isinstance(e, ast.BinOp):
            self._expr(e.left)
            self._expr(e.right)
            self._emit("BINARY_OP", NB[self._binop_name(e.op)])
            return
        if isinstance(e, ast.UnaryOp):
            self._expr(e.operand)
            if isinstance(e.op, ast.Invert):
                self._emit("UNARY_INVERT", 0)
            elif isinstance(e.op, ast.USub):
                self._emit("UNARY_NEGATIVE", 0)
            elif isinstance(e.op, ast.Not):
                self._emit("TO_BOOL", 0)
                self._emit("UNARY_NOT", 0)
            elif isinstance(e.op, ast.UAdd):
                pass
            else:
                raise NotImplementedError("unary")
            return
        if isinstance(e, ast.Compare):
            if len(e.ops) != 1:
                raise NotImplementedError("chained compare")
            self._expr(e.left)
            self._expr(e.comparators[0])
            sym = {ast.Lt: "<", ast.LtE: "<=", ast.Eq: "==", ast.NotEq: "!=",
                   ast.Gt: ">", ast.GtE: ">="}[type(e.ops[0])]
            self._emit("COMPARE_OP", (CMP_IDX[sym] << 5) | CMP_MASK[sym])
            return
        if isinstance(e, ast.BoolOp):
            end = self._new_label("bool_end")
            short = self._new_label("bool_short")
            is_or = isinstance(e.op, ast.Or)
            for val in e.values:
                self._expr(val)
                self._emit("TO_BOOL", 0)
                if is_or:
                    self._emit("POP_JUMP_IF_TRUE", ("label", short))
                else:
                    self._emit("POP_JUMP_IF_FALSE", ("label", short))
            self._load_const(not is_or)
            self._emit("JUMP_FORWARD", ("label", end))
            self._label(short)
            self._load_const(is_or)
            self._label(end)
            return
        if isinstance(e, ast.Subscript):
            self._expr(e.value)
            self._expr(e.slice)
            self._emit("BINARY_OP", NB["[]"])
            return
        if isinstance(e, ast.List):
            for elt in e.elts:
                self._expr(elt)
            self._emit("BUILD_LIST", len(e.elts))
            return
        if isinstance(e, ast.Tuple):
            for elt in e.elts:
                self._expr(elt)
            self._emit("BUILD_TUPLE", len(e.elts))
            return
        if isinstance(e, ast.Call):
            args = e.args
            if e.keywords:
                raise NotImplementedError("keywords")
            if isinstance(e.func, ast.Attribute):
                self._expr(e.func.value)
                n = self.a.name(e.func.attr)
                self._emit("LOAD_ATTR", (n << 1) | 1)
                for arg in args:
                    self._expr(arg)
                self._emit("CALL", len(args))
                return
            if isinstance(e.func, ast.Name):
                if e.func.id in self.a.var_keys:
                    self._load_name(e.func.id, push_null=True)
                else:
                    self._load_name(e.func.id, push_null=True)
                for arg in args:
                    self._expr(arg)
                self._emit("CALL", len(args))
                return
            raise NotImplementedError("call target")
        raise NotImplementedError(f"expression {type(e).__name__}")


def compile_source(source, filename="<pybc>"):
    """Compile source with top-level `def`s to a module code object."""
    tree = ast.parse(source, filename)
    c = Compiler(filename)
    items = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            items.append(("func", node.name, c.compile_function(node)))
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name)
              and isinstance(node.value, ast.Constant)):
            items.append(("const", node.targets[0].id, node.value.value))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            pass  # module docstring
        else:
            raise NotImplementedError("module-level statement")
    # module code: define each function / module constant
    a = Asm(name="<module>", filename=filename)
    a.flags = 0
    a.emit("RESUME", 0)
    for kind, name, val in items:
        if kind == "func":
            a.emit("LOAD_CONST", a.const(val))
            a.emit("MAKE_FUNCTION", 0)
            a.emit("STORE_NAME", a.name(name))
        else:
            a.emit("LOAD_CONST", a.const(val))
            a.emit("STORE_NAME", a.name(name))
    a.emit("LOAD_CONST", a.const(None))
    a.emit("RETURN_VALUE", 0)
    return a.finalize()
