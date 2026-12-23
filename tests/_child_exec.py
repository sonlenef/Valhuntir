"""Fork-free isolated child execution helpers for memory-capped and FIFO-timeout tests.

Replaces `os.fork()` inside multi-threaded pytest / xdist workers (`TEST-BUG-05`)
with `subprocess.Popen([sys.executable, ...])` (`posix_spawn`) + `marshal`/`pickle`
closure transport, preserving `RLIMIT_AS` address-space caps, `/proc/self/clear_refs`
`VmHWM` peak RSS measurement, hard `SIGKILL` timeouts, and active `monkeypatch` state
with zero `DeprecationWarning`s.
"""

from __future__ import annotations

import marshal
import os
import pickle
import subprocess
import sys
import types
from typing import Any


def _code_names(code: types.CodeType) -> set[str]:
    names = set(code.co_names)
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            names.update(_code_names(const))
    return names


def _is_local_fn(obj: Any) -> bool:
    return isinstance(obj, types.FunctionType) and (
        "<locals>" in obj.__qualname__ or "<lambda>" in obj.__qualname__
    )


def _serialize(obj: Any, memo: dict[int, Any] | None = None) -> Any:
    if memo is None:
        memo = {}
    oid = id(obj)
    if oid in memo:
        return memo[oid]
    if isinstance(obj, types.ModuleType):
        res = ("mod", obj.__name__)
        memo[oid] = res
        return res
    if _is_local_fn(obj):
        names = _code_names(obj.__code__)
        globs = {
            name: _serialize(obj.__globals__[name], memo)
            for name in names
            if name in obj.__globals__
        }
        cells = [
            _serialize(cell.cell_contents, memo) for cell in (obj.__closure__ or ())
        ]
        defaults = (
            tuple(_serialize(d, memo) for d in obj.__defaults__)
            if obj.__defaults__ is not None
            else None
        )
        kwdefaults = (
            {k: _serialize(v, memo) for k, v in obj.__kwdefaults__.items()}
            if obj.__kwdefaults__ is not None
            else None
        )
        res = (
            "fn",
            marshal.dumps(obj.__code__),
            globs,
            cells,
            defaults,
            kwdefaults,
            obj.__name__,
        )
        memo[oid] = res
        return res
    res = ("pkl", pickle.dumps(obj))
    memo[oid] = res
    return res


def _capture_patches() -> list[tuple[str, str, Any]]:
    from vhir_cli import approval_auth, case_io, keys, ledger, verification

    patches: list[tuple[str, str, Any]] = [
        (
            "vhir_cli.verification",
            "VERIFICATION_DIR",
            _serialize(verification.VERIFICATION_DIR),
        ),
        (
            "vhir_cli.approval_auth",
            "_PASSWORDS_DIR",
            _serialize(approval_auth._PASSWORDS_DIR),
        ),
        ("vhir_cli.keys", "KEYS_DIR", _serialize(keys.KEYS_DIR)),
        ("vhir_cli.ledger", "LEDGER_DIR", _serialize(ledger.LEDGER_DIR)),
    ]
    rev = sys.modules.get("vhir_cli.commands.review")
    if (
        rev is not None
        and getattr(rev, "get_case_dir", None) is not case_io.get_case_dir
    ):
        patches.append(
            ("vhir_cli.commands.review", "get_case_dir", _serialize(rev.get_case_dir))
        )
    if getattr(os.open, "__module__", "posix") != "posix":
        patches.append(("os", "open", _serialize(os.open)))
    return patches


_CHILD_SCRIPT = """\
from __future__ import annotations
import builtins
import importlib
import marshal
import os
import pickle
import resource
import sys
import types

def _make_cell(val):
    return (lambda: val).__closure__[0]

def _deserialize(spec):
    kind = spec[0]
    if kind == "mod":
        return importlib.import_module(spec[1])
    if kind == "pkl":
        return pickle.loads(spec[1])
    if kind == "fn":
        _, code_bytes, globs_spec, cells_spec, defs_spec, kwdefs_spec, name = spec
        code = marshal.loads(code_bytes)
        globs = {"__builtins__": builtins.__dict__}
        for k, v in globs_spec.items():
            globs[k] = _deserialize(v)
        closure = tuple(_make_cell(_deserialize(c)) for c in cells_spec) if cells_spec else None
        defaults = tuple(_deserialize(d) for d in defs_spec) if defs_spec is not None else None
        fn = types.FunctionType(code, globs, name, defaults, closure)
        if kwdefs_spec is not None:
            fn.__kwdefaults__ = {k: _deserialize(v) for k, v in kwdefs_spec.items()}
        return fn
    raise RuntimeError(f"Unknown spec kind: {kind}")

def _hwm() -> int:
    with open("/proc/self/status", encoding="utf-8") as f:
        return next(int(x.split()[1]) for x in f if x.startswith("VmHWM:"))

mode = sys.argv[1]
raw_in = sys.stdin.buffer.read()
patches_spec, fn_spec = pickle.loads(raw_in)
fn = _deserialize(fn_spec)

real_os_open = os.open
deferred_os_open = None
for mod_name, attr_name, val_spec in patches_spec:
    val = _deserialize(val_spec)
    if mod_name == "os" and attr_name == "open":
        deferred_os_open = val
    else:
        setattr(importlib.import_module(mod_name), attr_name, val)

if mode == "cap":
    try:
        with open("/proc/self/statm", encoding="utf-8") as f:
            size = int(f.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
        resource.setrlimit(resource.RLIMIT_AS, (size + (1 << 30), size + (1 << 30)))
        if deferred_os_open is not None:
            os.open = deferred_os_open
        try:
            out = ("ok", fn())
        finally:
            os.open = real_os_open
    except BaseException as e:
        os.open = real_os_open
        out = ("raised", f"{type(e).__name__}: {e}")
else:
    try:
        with open("/proc/self/clear_refs", "w", encoding="utf-8") as f:
            f.write("5")
        before = _hwm()
        if deferred_os_open is not None:
            os.open = deferred_os_open
        try:
            res = ("ok", fn())
        except BaseException as e:
            res = ("raised", f"{type(e).__name__}: {e}"[:2000])
        finally:
            os.open = real_os_open
        out = (*res, max(0, (_hwm() - before) >> 10))
    except BaseException as e:
        os.open = real_os_open
        out = ("raised", repr(e)[:2000], 0)

sys.stdout.buffer.write(pickle.dumps(out))
sys.stdout.buffer.flush()
"""


def run_within(fn: Any, timeout: float = 8.0) -> tuple[Any, ...]:
    """Execute `fn()` in a memory-capped (`+1 GiB` `RLIMIT_AS`) child subprocess."""
    payload = pickle.dumps((_capture_patches(), _serialize(fn)))
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD_SCRIPT, "cap"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return ("blocked",)
    if not stdout_bytes:
        err = stderr_bytes.decode("utf-8", errors="replace").strip()
        return ("raised", f"ChildError: {err}")
    return pickle.loads(stdout_bytes)


def run_in_child_hwm(fn: Any, timeout: float = 900.0) -> tuple[Any, ...]:
    """Execute `fn()` in an isolated child subprocess and report peak `VmHWM` growth in MiB."""
    payload = pickle.dumps((_capture_patches(), _serialize(fn)))
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD_SCRIPT, "hwm"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return ("blocked", "", 0)
    if not stdout_bytes:
        err = stderr_bytes.decode("utf-8", errors="replace").strip()
        return ("raised", f"ChildError: {err}"[:2000], 0)
    return pickle.loads(stdout_bytes)
