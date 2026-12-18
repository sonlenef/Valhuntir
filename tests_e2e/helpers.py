"""Opaque-box CLI, PTY, TLS gateway, RFC 3161 TSA, and case-staging helpers.

All helpers interact with Valhuntir strictly as an external end user via
subprocess CLI invocations (`vhir`, `valhuntir`, `python -m vhir_cli`,
standalone `setup-client-*.sh`, and `vhir-verify.py`). Zero private `vhir_cli._*`
functions are imported anywhere in `tests_e2e/`.

Interactive `/dev/tty` prompts (`enrol`, `config`, `approve`, `reject`,
`attest-peer`, `evidence unlock`, `case close`, `exec`) are driven over a real
kernel pseudo-terminal created via `pty.openpty()` +
`subprocess.Popen(..., start_new_session=True)` — never `pty.fork()` or
`os.fork()`.
"""

from __future__ import annotations

import base64
import datetime as dt
import errno
import hashlib
import http.server
import ipaddress
import json
import os
import pty
import re
import secrets
import select
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import termios
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PASSPHRASE = "correct-horse-battery-staple-99!"
ALT_PASSPHRASE = "solar-nebula-quantum-falcon-42!"
PEER_PASSPHRASE = "cobalt-harbor-lantern-spruce-77!"

_FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_HEAD_RE = re.compile(r"(?:([0-9a-f]{16,32})@)?(\d+):([0-9a-f]{64})")

# Pure-stdlib child interpreter startup hook placed in an isolated per-test
# site directory on PYTHONPATH. It contains zero `vhir_cli` imports:
# 1. Blocks any accidental access to the host's real `/var/lib/vhir`.
# 2. Redirects `Path("/var/lib/vhir/...")` to `VHIR_E2E_VAR_LIB` per test.
# 3. Acquires the PTY slave on fd 0 as the session's controlling `/dev/tty`
#    when `VHIR_E2E_CTTY=1` without `pty.fork()` or `os.fork()`.
# 4. Optionally blocks specific optional imports (`VHIR_E2E_BLOCK_IMPORTS`).
SITECUSTOMIZE_SOURCE = """\
from __future__ import annotations

import importlib.abc
import os
import pathlib
import sys

_REAL_VAR_LIB = "/var/lib/vhir"
_VAR_LIB = os.environ.get("VHIR_E2E_VAR_LIB", "")

if _VAR_LIB:
    def _remap_var_lib(args: tuple[object, ...]) -> tuple[object, ...]:
        if args and isinstance(args[0], str):
            first = args[0]
            if first == _REAL_VAR_LIB:
                return (_VAR_LIB, *args[1:])
            if first.startswith(_REAL_VAR_LIB + "/"):
                return (_VAR_LIB + first[len(_REAL_VAR_LIB):], *args[1:])
        return args

    if pathlib.PurePath.__init__ is not object.__init__:
        _orig_init = pathlib.PurePath.__init__

        def _e2e_purepath_init(self: pathlib.PurePath, *args: object) -> None:
            _orig_init(self, *_remap_var_lib(args))

        pathlib.PurePath.__init__ = _e2e_purepath_init  # type: ignore[method-assign]
    else:
        _orig_new = pathlib.Path.__new__

        def _e2e_path_new(
            cls: type[pathlib.Path], *args: object, **kwargs: object
        ) -> pathlib.Path:
            return _orig_new(cls, *_remap_var_lib(args), **kwargs)

        pathlib.Path.__new__ = staticmethod(_e2e_path_new)  # type: ignore[assignment]

_AUDIT_EVENTS = {
    "open": (0,),
    "os.listdir": (0,),
    "os.scandir": (0,),
    "os.mkdir": (0,),
    "os.rename": (0, 1),
    "os.replace": (0, 1),
    "os.remove": (0,),
    "os.rmdir": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.utime": (0,),
    "os.truncate": (0,),
    "os.link": (0, 1),
    "os.symlink": (0, 1),
}


def _guard_real_var_lib(event: str, args: tuple[object, ...]) -> None:
    positions = _AUDIT_EVENTS.get(event)
    if not positions:
        return
    for idx in positions:
        if idx < len(args) and isinstance(args[idx], (str, bytes, os.PathLike)):
            resolved = os.path.abspath(os.fsdecode(args[idx]))  # type: ignore[arg-type]
            if resolved == _REAL_VAR_LIB or resolved.startswith(_REAL_VAR_LIB + "/"):
                raise PermissionError(f"E2E guard blocked host access: {resolved}")


sys.addaudithook(_guard_real_var_lib)

if os.environ.get("VHIR_E2E_CTTY") == "1":
    try:
        import fcntl
        import termios

        if os.isatty(0) and os.getsid(0) == os.getpid():
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    except OSError:
        pass
    finally:
        os.environ.pop("VHIR_E2E_CTTY", None)

_blocked = {
    name.strip()
    for name in os.environ.get("VHIR_E2E_BLOCK_IMPORTS", "").split(",")
    if name.strip()
}
if _blocked:
    class _ImportBlocker(importlib.abc.MetaPathFinder):
        def find_spec(
            self, fullname: str, path: object = None, target: object = None
        ) -> None:
            top = fullname.split(".", 1)[0]
            if fullname in _blocked or top in _blocked:
                raise ModuleNotFoundError(f"No module named {fullname!r}")
            return None

    sys.meta_path.insert(0, _ImportBlocker())
"""

_HASH_EXCLUDE_KEYS = frozenset(
    {
        "status",
        "approved_at",
        "approved_by",
        "rejected_at",
        "rejected_by",
        "rejection_reason",
        "examiner_notes",
        "examiner_modifications",
        "content_hash",
        "verification",
        "modified_at",
        "provenance",
        "provenance_warnings",
        "timeline_event_id",
        "source_evidence",
    }
)


@dataclass(frozen=True)
class CliOutcome:
    """Captured process exit status and output streams from a CLI invocation."""

    returncode: int
    stdout: str
    stderr: str
    argv: tuple[str, ...]

    @property
    def combined(self) -> str:
        if self.stdout and self.stderr:
            return f"{self.stdout}\n{self.stderr}"
        return self.stdout or self.stderr


def extract_fingerprint(text: str) -> str:
    """Extract the last `SHA256:<43-b64-chars>` Ed25519 key fingerprint from CLI text."""
    matches = _FINGERPRINT_RE.findall(text)
    if not matches:
        raise AssertionError(f"No SHA256 key fingerprint found in CLI text:\n{text}")
    return matches[-1]


def extract_all_fingerprints(text: str) -> list[str]:
    """Extract all `SHA256:<43-b64-chars>` fingerprints in appearance order."""
    return list(dict.fromkeys(_FINGERPRINT_RE.findall(text)))


def extract_expect_head(text: str) -> str:
    """Extract `--expect-head <TOKEN>` (or `<SEQ>:<SHA256>`) printed by `vhir`."""
    flag_match = re.search(
        r"--expect-head\s+((?:[0-9a-f]{16,32}@)?\d+:[0-9a-f]{64})", text
    )
    if flag_match:
        return flag_match.group(1)
    matches = _HEAD_RE.findall(text)
    if not matches:
        raise AssertionError(f"No ledger head token found in CLI text:\n{text}")
    chain_id, seq, digest = matches[-1]
    return f"{chain_id}@{seq}:{digest}" if chain_id else f"{seq}:{digest}"


def compute_item_content_hash(item: dict[str, Any]) -> str:
    """Compute canonical substantive content hash matching `pending-reviews.json`."""
    hashable = {k: v for k, v in item.items() if k not in _HASH_EXCLUDE_KEYS}
    imported = hashable.get("imported_from")
    if isinstance(imported, dict) and "imported_at" in imported:
        hashable["imported_from"] = {
            k: v for k, v in imported.items() if k != "imported_at"
        }
    canonical = json.dumps(hashable, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def write_protected_json(path: Path, payload: Any, mode: int = 0o444) -> None:
    """Atomically write JSON to a case record file (e.g., `0o444` `findings.json`)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        data = json.dumps(payload, indent=2).encode("utf-8")
        os.write(fd, data)
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.replace(tmp_str, str(path))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_str)
        except OSError:
            pass
        raise


def make_draft_finding(
    finding_id: str = "F-alice-001",
    *,
    title: str = "Suspicious SMB Lateral Movement to DC01",
    observation: str = "Event ID 4624 Type 3 network logon from 10.10.5.4 to DC01.",
    interpretation: str = "Adversary pivoted using stolen domain credentials.",
    confidence: str = "HIGH",
    confidence_justification: str = "Corroborated across Security.evtx and SMB pcap.",
    examiner: str = "alice",
    mitre_ids: Sequence[str] = ("T1021.002",),
    iocs: Sequence[dict[str, str] | str] | None = None,
    audit_ids: Sequence[str] = (),
    evidence_path: Path | None = None,
    evidence_sha256: str | None = None,
    audit_entry_sha256: tuple[str, str] | None = None,
    staged_at: str = "2026-12-16T10:00:00Z",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a realistic `DRAFT` finding record for `findings.json`."""
    record: dict[str, Any] = {
        "id": finding_id,
        "type": "finding",
        "status": "DRAFT",
        "title": title,
        "observation": observation,
        "interpretation": interpretation,
        "confidence": confidence,
        "confidence_justification": confidence_justification,
        "mitre_ids": list(mitre_ids),
        "iocs": list(iocs) if iocs is not None else [],
        "audit_ids": list(audit_ids),
        "created_by": examiner,
        "staged": staged_at,
    }
    if evidence_path is not None:
        sha = evidence_sha256 or hashlib.sha256(evidence_path.read_bytes()).hexdigest()
        chain: list[dict[str, Any]] = []
        if audit_entry_sha256 is not None:
            aid, entry_sha = audit_entry_sha256
            chain.append({"audit_id": aid, "entry_sha256": entry_sha})
            if aid not in record["audit_ids"]:
                record["audit_ids"].append(aid)
        artifact = {
            "source": str(evidence_path),
            "extraction": f"Extracted forensic evidence from {evidence_path.name}",
            "content_hash": hashlib.sha256(observation.encode("utf-8")).hexdigest(),
            "provenance_grade": "FULL",
            "provenance_root": {
                "path": str(evidence_path.resolve()),
                "sha256": sha,
                "registered_via": "cli",
                "registered_by": examiner,
            },
            "provenance_chain": chain,
        }
        record["provenance_schema"] = 2
        record["provenance_grade"] = "FULL"
        record["artifacts"] = [artifact]
    if extra:
        record.update(extra)
    record["content_hash"] = compute_item_content_hash(record)
    return record


def make_draft_timeline(
    event_id: str = "T-alice-001",
    *,
    timestamp: str = "2026-12-16T09:45:00Z",
    description: str = "SMB Type 3 Logon observed on DC01 from WKSTN04",
    event_type: str = "lateral",
    source: str = "Security.evtx",
    examiner: str = "alice",
    related_findings: Sequence[str] = (),
    staged_at: str = "2026-12-16T10:01:00Z",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a realistic `DRAFT` timeline event record for `timeline.json`."""
    record: dict[str, Any] = {
        "id": event_id,
        "status": "DRAFT",
        "timestamp": timestamp,
        "description": description,
        "event_type": event_type,
        "type": event_type,
        "source": source,
        "related_findings": list(related_findings),
        "created_by": examiner,
        "staged": staged_at,
    }
    if extra:
        record.update(extra)
    record["content_hash"] = compute_item_content_hash(record)
    return record


def make_draft_ioc(
    ioc_id: str = "IOC-alice-001",
    *,
    ioc_type: str = "ipv4-addr",
    value: str = "198.51.100.42",
    description: str = "External C2 beacon endpoint",
    source_findings: Sequence[str] = ("F-alice-001",),
    confidence: str = "HIGH",
    examiner: str = "alice",
    staged_at: str = "2026-12-16T10:02:00Z",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a realistic `DRAFT` IOC record for `iocs.json`."""
    record: dict[str, Any] = {
        "id": ioc_id,
        "status": "DRAFT",
        "type": ioc_type,
        "value": value,
        "description": description,
        "source_findings": list(source_findings),
        "sightings": max(1, len(source_findings)),
        "confidence": confidence,
        "mitre_techniques": ["T1071.001"],
        "tags": ["c2"],
        "created_by": examiner,
        "staged": staged_at,
    }
    if extra:
        record.update(extra)
    record["content_hash"] = compute_item_content_hash(record)
    return record


def stage_case_records(
    case_dir: Path,
    *,
    findings: Sequence[dict[str, Any]] | None = None,
    timeline: Sequence[dict[str, Any]] | None = None,
    iocs: Sequence[dict[str, Any]] | None = None,
) -> None:
    """Write staged `findings.json`, `timeline.json`, and/or `iocs.json` (`0o444`)."""
    if findings is not None:
        write_protected_json(case_dir / "findings.json", list(findings), mode=0o444)
    if timeline is not None:
        write_protected_json(case_dir / "timeline.json", list(timeline), mode=0o444)
    if iocs is not None:
        write_protected_json(case_dir / "iocs.json", list(iocs), mode=0o444)


def make_schema3_pbkdf2_keyfile(
    examiner: str, passphrase: str, *, iterations: int = 600_000
) -> tuple[dict[str, Any], str]:
    """Build an authentic legacy Schema-3 (`pbkdf2-sha256`) keyfile dict & fingerprint.

    Used for backward-compatibility E2E testing of Schema-3 -> Schema-4 migration.
    """
    salt_auth = secrets.token_hex(32)
    salt_ledger = secrets.token_hex(32)
    auth_hash = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        b"vhir-auth\x00" + bytes.fromhex(salt_auth),
        iterations,
    ).hex()
    kek = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        b"vhir-kek\x00" + bytes.fromhex(salt_ledger),
        iterations,
    )
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(pub_raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    aad = f"vhir-ledger-key|3|{examiner}|{fp}".encode("ascii")
    der = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    nonce = secrets.token_bytes(12)
    wrapped = base64.b64encode(nonce + AESGCM(kek).encrypt(nonce, der, aad)).decode(
        "ascii"
    )
    doc = {
        "schema": 3,
        "kdf": {"alg": "pbkdf2-sha256", "iterations": iterations},
        "salt_auth": salt_auth,
        "salt_ledger": salt_ledger,
        "auth_hash": auth_hash,
        "keys": [
            {
                "public_key": pub_b64,
                "wrapped_private": wrapped,
                "created_at": "2026-12-16T00:00:00+00:00",
                "status": "active",
            }
        ],
    }
    return doc, fp


@dataclass
class VhirEnv:
    """Isolated end-user workstation environment for opaque-box E2E CLI execution."""

    root: Path
    home_dir: Path = field(init=False)
    cases_dir: Path = field(init=False)
    xdg_config: Path = field(init=False)
    var_lib: Path = field(init=False)
    site_dir: Path = field(init=False)

    def __post_init__(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.home_dir = self.root / "home"
        self.cases_dir = self.root / "cases"
        self.xdg_config = self.root / "xdg_config"
        self.var_lib = self.root / "var_lib_vhir"
        self.site_dir = self.root / "_e2e_site"

        self.home_dir.mkdir(mode=0o700, exist_ok=True)
        (self.home_dir / ".vhir").mkdir(mode=0o700, exist_ok=True)
        self.cases_dir.mkdir(mode=0o700, exist_ok=True)
        self.xdg_config.mkdir(mode=0o700, exist_ok=True)
        self.var_lib.mkdir(mode=0o700, exist_ok=True)
        for sub in ("keys", "ledger", "passwords", "verification", "snapshots"):
            (self.var_lib / sub).mkdir(mode=0o700, exist_ok=True)
        self.site_dir.mkdir(mode=0o700, exist_ok=True)
        (self.site_dir / "sitecustomize.py").write_text(
            SITECUSTOMIZE_SOURCE, encoding="utf-8"
        )

    def make_env(
        self,
        *,
        examiner: str | None = "alice",
        extra: dict[str, str | None] | None = None,
    ) -> dict[str, str]:
        """Construct hermetic environment dictionary for child CLI subprocesses."""
        venv_bin = str(Path(sys.executable).parent)
        sys_path = os.environ.get("PATH", "/usr/bin:/bin")
        path_parts = [venv_bin] + [
            p for p in sys_path.split(os.pathsep) if p and p != venv_bin
        ]
        py_parts = [str(self.site_dir), str(REPO_ROOT / "src")]
        existing_py = os.environ.get("PYTHONPATH", "")
        if existing_py:
            py_parts.extend(p for p in existing_py.split(os.pathsep) if p)

        env: dict[str, str] = {
            "HOME": str(self.home_dir),
            "USER": examiner or "examiner",
            "LOGNAME": examiner or "examiner",
            "VHIR_CASES_DIR": str(self.cases_dir),
            "XDG_CONFIG_HOME": str(self.xdg_config),
            "VHIR_E2E_VAR_LIB": str(self.var_lib),
            "PYTHONPATH": os.pathsep.join(py_parts),
            "PATH": os.pathsep.join(path_parts),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "TERM": "xterm-256color",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
        }
        if tmpdir := os.environ.get("TMPDIR"):
            env["TMPDIR"] = tmpdir
        if pycache := os.environ.get("PYTHONPYCACHEPREFIX"):
            env["PYTHONPYCACHEPREFIX"] = pycache
        if examiner is not None:
            env["VHIR_EXAMINER"] = examiner
        if extra:
            for key, val in extra.items():
                if val is None:
                    env.pop(key, None)
                else:
                    env[key] = val
        return env

    def resolve_entrypoint(self, entrypoint: str = "vhir") -> list[str]:
        """Resolve CLI entrypoint (`vhir`, `valhuntir`, or `module`) to argv prefix."""
        if entrypoint == "module":
            return [sys.executable, "-m", "vhir_cli"]
        venv_script = Path(sys.executable).parent / entrypoint
        if venv_script.is_file() and os.access(venv_script, os.X_OK):
            return [str(venv_script)]
        found = shutil.which(entrypoint)
        if found:
            return [found]
        return [sys.executable, "-m", "vhir_cli"]

    def run_cli(
        self,
        *args: str,
        entrypoint: str = "vhir",
        stdin_text: str | None = None,
        examiner: str | None = "alice",
        extra_env: dict[str, str | None] | None = None,
        cwd: Path | None = None,
        timeout: float = 30.0,
        detach_tty: bool = True,
    ) -> CliOutcome:
        """Execute Valhuntir CLI as a detached non-TTY subprocess."""
        argv = [*self.resolve_entrypoint(entrypoint), *args]
        env = self.make_env(examiner=examiner, extra=extra_env)
        proc = subprocess.run(
            argv,
            cwd=str(cwd or self.root),
            env=env,
            input=stdin_text,
            stdin=None if stdin_text is not None else subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=detach_tty,
        )
        return CliOutcome(proc.returncode, proc.stdout, proc.stderr, tuple(argv))

    def run_pty(
        self,
        *args: str,
        steps: Sequence[tuple[str | re.Pattern[str], str]] = (),
        entrypoint: str = "vhir",
        examiner: str | None = "alice",
        extra_env: dict[str, str | None] | None = None,
        cwd: Path | None = None,
        timeout: float = 15.0,
    ) -> CliOutcome:
        """Execute Valhuntir CLI attached to a real pseudo-terminal (`/dev/tty`).

        Uses `pty.openpty()` + `subprocess.Popen(..., start_new_session=True)`
        (zero `pty.fork()` / `os.fork()`). Waits sequentially for each prompt
        substring or regex in `steps` before sending its response bytes, and
        synchronizes with `tty.setraw()` (`TCSAFLUSH`) on passphrase prompts.
        """
        argv = [*self.resolve_entrypoint(entrypoint), *args]
        merged_extra: dict[str, str | None] = {"VHIR_E2E_CTTY": "1"}
        if extra_env:
            merged_extra.update(extra_env)
        env = self.make_env(examiner=examiner, extra=merged_extra)

        master_fd, slave_fd = pty.openpty()
        proc: subprocess.Popen[bytes] | None = None
        raw_chunks: list[bytes] = []
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd or self.root),
                env=env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                start_new_session=True,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1

            deadline = time.monotonic() + timeout
            step_idx = 0
            cursor = 0
            transcript = ""

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    try:
                        os.killpg(proc.pid, 9)
                    except OSError:
                        proc.kill()
                    proc.wait(timeout=5)
                    waiting_on = (
                        steps[step_idx][0] if step_idx < len(steps) else "<process EOF>"
                    )
                    raise TimeoutError(
                        f"PTY command {argv!r} timed out waiting for {waiting_on!r}.\n"
                        f"Transcript so far:\n{transcript}"
                    )

                ready, _, _ = select.select([master_fd], [], [], min(0.05, remaining))
                if ready:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    raw_chunks.append(chunk)
                    transcript = b"".join(raw_chunks).decode("utf-8", errors="replace")

                while step_idx < len(steps):
                    expect_prompt, reply = steps[step_idx]
                    if isinstance(expect_prompt, re.Pattern):
                        match = expect_prompt.search(transcript, cursor)
                        if match is None:
                            break
                        cursor = match.end()
                        prompt_label = expect_prompt.pattern
                    else:
                        pos = transcript.find(expect_prompt, cursor)
                        if pos == -1:
                            break
                        cursor = pos + len(expect_prompt)
                        prompt_label = expect_prompt
                    step_idx += 1
                    if reply:
                        if "passphrase" in prompt_label.lower():
                            raw_wait = time.monotonic() + 0.6
                            while time.monotonic() < raw_wait:
                                try:
                                    lflag = termios.tcgetattr(master_fd)[3]
                                    if (lflag & termios.ECHO) == 0:
                                        break
                                except termios.error:
                                    break
                                time.sleep(0.005)
                        os.write(master_fd, reply.encode("utf-8"))

                if proc.poll() is not None and not ready:
                    # Drain any trailing bytes still buffered on the PTY master.
                    while select.select([master_fd], [], [], 0.02)[0]:
                        try:
                            tail = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not tail:
                            break
                        raw_chunks.append(tail)
                    break

            rc = proc.wait(timeout=5)
        finally:
            if slave_fd >= 0:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(proc.pid, 9)
                except OSError:
                    proc.kill()
                proc.wait(timeout=5)

        text = (
            b"".join(raw_chunks).decode("utf-8", errors="replace").replace("\r\n", "\n")
        )
        return CliOutcome(rc, text, "", tuple(argv))

    def init_case(
        self,
        case_id: str = "INC-2026-0001",
        *,
        name: str = "E2E Investigation",
        description: str = "Opaque-box E2E test case",
        examiner: str = "alice",
    ) -> Path:
        """Initialize and activate a new case via `vhir case init`."""
        res = self.run_cli(
            "case",
            "init",
            name,
            "--case-id",
            case_id,
            "--description",
            description,
            examiner=examiner,
        )
        assert res.returncode == 0, f"case init failed:\n{res.combined}"
        case_dir = self.cases_dir / case_id
        assert (case_dir / "CASE.yaml").is_file()
        return case_dir

    def register_evidence(
        self,
        path: Path | str,
        *,
        description: str = "",
        force_reregister: bool = False,
        examiner: str = "alice",
        confirm: str = "y\n",
        timeout: float = 15.0,
    ) -> CliOutcome:
        """Register an evidence file via `vhir evidence register` over `/dev/tty` PTY."""
        cli_args: list[str] = ["evidence", "register", str(path)]
        if description:
            cli_args.extend(["--description", description])
        if force_reregister:
            cli_args.append("--force-reregister")
        return self.run_pty(
            *cli_args,
            examiner=examiner,
            steps=[("as evidence? [y/N]:", confirm)],
            timeout=timeout,
        )

    def enrol_examiner(
        self,
        examiner: str = "alice",
        *,
        passphrase: str = DEFAULT_PASSPHRASE,
        via_config: bool = False,
    ) -> str:
        """Enrol `examiner` interactively over `/dev/tty` PTY and return fingerprint."""
        cli_args = (
            ("config", "--setup-password")
            if via_config
            else ("enrol", "--name", examiner)
        )
        res = self.run_pty(
            *cli_args,
            examiner=examiner,
            steps=[
                ("New passphrase:", passphrase + "\n"),
                ("Confirm new passphrase:", passphrase + "\n"),
            ],
        )
        assert res.returncode == 0, f"enrol failed for {examiner}:\n{res.combined}"
        return extract_fingerprint(res.combined)

    def approve_ids(
        self,
        *ids: str,
        examiner: str = "alice",
        passphrase: str = DEFAULT_PASSPHRASE,
        extra_flags: Sequence[str] = (),
        pre_steps: Sequence[tuple[str | re.Pattern[str], str]] = (),
        extra_env: dict[str, str | None] | None = None,
    ) -> CliOutcome:
        """Run `vhir approve <ids...> <extra_flags...>` over PTY."""
        return self.run_pty(
            "approve",
            *ids,
            *extra_flags,
            examiner=examiner,
            extra_env=extra_env,
            steps=[*pre_steps, ("Passphrase to sign", passphrase + "\n")],
        )

    def reject_ids(
        self,
        *ids: str,
        reason: str = "Insufficient corroborating evidence",
        examiner: str = "alice",
        passphrase: str = DEFAULT_PASSPHRASE,
        extra_flags: Sequence[str] = (),
    ) -> CliOutcome:
        """Run `vhir reject <ids...> --reason <reason>` over PTY."""
        return self.run_pty(
            "reject",
            *ids,
            "--reason",
            reason,
            *extra_flags,
            examiner=examiner,
            steps=[("Passphrase to sign", passphrase + "\n")],
        )


# ---------------------------------------------------------------------------
# TLS Certificate Generation, Mock HTTPS Gateway & Mock RFC 3161 TSA Server
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TlsBundle:
    """Generated local X.509 CA + Server Leaf certificate pair for HTTPS E2E tests."""

    ca_cert_path: Path
    server_cert_path: Path
    server_key_path: Path
    self_signed_cert_path: Path
    self_signed_key_path: Path
    server_leaf_sha256: str
    self_signed_leaf_sha256: str


def generate_tls_bundle(dest_dir: Path) -> TlsBundle:
    """Generate a local Root CA, CA-signed localhost server cert, and self-signed cert."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5)
    until = now + dt.timedelta(days=7)

    # 1. Root CA
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Valhuntir E2E Root CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    ca_cert_path = dest_dir / "ca-cert.pem"
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    # 2. CA-signed Server Leaf Certificate for 127.0.0.1 / localhost
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        # Python 3.13+ verifies with VERIFY_X509_STRICT, which refuses a CA-issued
        # certificate that has no Authority Key Identifier.
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    server_cert_path = dest_dir / "server-cert.pem"
    server_key_path = dest_dir / "server-key.pem"
    server_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    server_key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_leaf_sha256 = hashlib.sha256(
        srv_cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()

    # 3. Standalone Self-Signed Leaf Certificate (untrusted by any CA)
    ss_key = ec.generate_private_key(ec.SECP256R1())
    ss_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    ss_cert = (
        x509.CertificateBuilder()
        .subject_name(ss_name)
        .issuer_name(ss_name)
        .public_key(ss_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ss_key, hashes.SHA256())
    )
    ss_cert_path = dest_dir / "self-signed-cert.pem"
    ss_key_path = dest_dir / "self-signed-key.pem"
    ss_cert_path.write_bytes(ss_cert.public_bytes(serialization.Encoding.PEM))
    ss_key_path.write_bytes(
        ss_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ss_leaf_sha256 = hashlib.sha256(
        ss_cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()

    return TlsBundle(
        ca_cert_path=ca_cert_path,
        server_cert_path=server_cert_path,
        server_key_path=server_key_path,
        self_signed_cert_path=ss_cert_path,
        self_signed_key_path=ss_key_path,
        server_leaf_sha256=server_leaf_sha256,
        self_signed_leaf_sha256=ss_leaf_sha256,
    )


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MockGatewayServer:
    """Local HTTP/HTTPS mock SIFT gateway implementing `/api/v1/{services,setup/join*}`."""

    def __init__(
        self,
        *,
        certfile: Path | None = None,
        keyfile: Path | None = None,
        expected_join_code: str = "K7QM-4XRT",
        issued_token: str = "vhir_gw_e2etoken987654321",
        expected_bearer: str | None = "vhir_gw_e2etoken987654321",
        services: list[dict[str, Any]] | None = None,
        custom_responder: Callable[
            [str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes] | None
        ]
        | None = None,
    ) -> None:
        self.certfile = certfile
        self.keyfile = keyfile
        self.expected_join_code = expected_join_code
        self.issued_token = issued_token
        self.expected_bearer = expected_bearer
        self.services = (
            services
            if services is not None
            else [
                {
                    "name": "forensic-mcp",
                    "type": "stdio",
                    "started": True,
                    "health": {"status": "healthy"},
                },
                {
                    "name": "case-mcp",
                    "type": "stdio",
                    "started": False,
                    "health": {"status": "stopped"},
                },
            ]
        )
        self.custom_responder = custom_responder
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = "127.0.0.1"
        self.port = 0

    @property
    def scheme(self) -> str:
        return "https" if self.certfile else "http"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def host_port(self) -> str:
        return f"{self.host}:{self.port}"

    def __enter__(self) -> MockGatewayServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                hdrs = {k: v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests.append(
                        {
                            "method": method,
                            "path": self.path,
                            "headers": hdrs,
                            "body": body,
                        }
                    )

                if outer.custom_responder is not None:
                    override = outer.custom_responder(method, self.path, hdrs, body)
                    if override is not None:
                        code, extra_headers, payload = override
                        self.send_response(code)
                        for hk, hv in extra_headers.items():
                            self.send_header(hk, hv)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return

                if method == "POST" and self.path == "/api/v1/setup/join":
                    try:
                        req_json = json.loads(body.decode("utf-8"))
                    except ValueError:
                        self._json(400, {"error": "invalid json"})
                        return
                    if req_json.get("code") != outer.expected_join_code:
                        self._json(403, {"error": "Invalid or expired join code"})
                        return
                    examiner = req_json.get("name") or "remote1"
                    self._json(
                        200,
                        {
                            "gateway_url": outer.url,
                            "gateway_token": outer.issued_token,
                            "examiner": examiner,
                            "backends": ["forensic-mcp", "case-mcp", "report-mcp"],
                        },
                    )
                    return

                # Check Bearer token on authenticated endpoints when configured
                if outer.expected_bearer is not None:
                    auth = hdrs.get("Authorization", "")
                    if auth != f"Bearer {outer.expected_bearer}":
                        self._json(401, {"error": "Unauthorized"})
                        return

                if method == "GET" and self.path == "/api/v1/services":
                    self._json(200, {"services": outer.services})
                    return

                m_svc = re.fullmatch(
                    r"/api/v1/services/([A-Za-z0-9_.-]+)/(start|stop|restart)",
                    self.path,
                )
                if method == "POST" and m_svc:
                    svc_name, action = m_svc.group(1), m_svc.group(2)
                    known = {s["name"] for s in outer.services}
                    if svc_name not in known:
                        self._json(404, {"error": f"Unknown backend: {svc_name}"})
                        return
                    status_word = {
                        "start": "started",
                        "stop": "stopped",
                        "restart": "restarted",
                    }[action]
                    self._json(200, {"name": svc_name, "status": status_word})
                    return

                self._json(404, {"error": f"Not found: {self.path}"})

            def _json(self, status: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch("DELETE")

        srv = _ThreadingHTTPServer((self.host, 0), Handler)
        if self.certfile and self.keyfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(self.certfile), keyfile=str(self.keyfile))
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        self.port = int(srv.server_address[1])
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


# --- Minimal ASN.1 DER encoder/decoder for authentic RFC 3161 Mock TSA ---


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    encoded = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    length = (value.bit_length() + 8) // 8
    return _der_tlv(0x02, value.to_bytes(length, "big", signed=True))


def _der_oid(dotted: str) -> bytes:
    arc = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * arc[0] + arc[1]])
    for val in arc[2:]:
        if val == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        while val:
            chunks.append(val & 0x7F)
            val >>= 7
        for b in reversed(chunks[1:]):
            out.append(0x80 | b)
        out.append(chunks[0])
    return _der_tlv(0x06, bytes(out))


def _der_read_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    tag = buf[offset]
    first_len = buf[offset + 1]
    pos = offset + 2
    if first_len < 0x80:
        length = first_len
    else:
        num = first_len & 0x7F
        length = int.from_bytes(buf[pos : pos + num], "big")
        pos += num
    return tag, buf[pos : pos + length], pos + length


def _parse_timestamp_req(der_req: bytes) -> tuple[bytes, int | None]:
    """Extract `(hashed_message_bytes, nonce_or_None)` from DER `TimeStampReq`."""
    _, seq_body, _ = _der_read_tlv(der_req, 0)
    _, _ver, pos = _der_read_tlv(seq_body, 0)
    _, imprint_body, pos = _der_read_tlv(seq_body, pos)
    _, _alg_body, imp_pos = _der_read_tlv(imprint_body, 0)
    _, hashed_msg, _ = _der_read_tlv(imprint_body, imp_pos)

    nonce: int | None = None
    while pos < len(seq_body):
        tag, val, pos = _der_read_tlv(seq_body, pos)
        if tag == 0x02:  # nonce INTEGER
            nonce = int.from_bytes(val, "big", signed=True)
    return hashed_msg, nonce


def _build_timestamp_resp(
    hashed_msg: bytes,
    nonce: int | None,
    tsa_key: ec.EllipticCurvePrivateKey,
    tsa_cert: x509.Certificate,
) -> bytes:
    """Construct a cryptographic DER `TimeStampResp` (RFC 3161 + RFC 5652 CMS)."""
    sha256_alg = _der_tlv(
        0x30, _der_oid("2.16.840.1.101.3.4.2.1") + _der_tlv(0x05, b"")
    )
    imprint = _der_tlv(0x30, sha256_alg + _der_tlv(0x04, hashed_msg))
    gen_time = dt.datetime.now(dt.UTC).strftime("%Y%m%d%H%M%SZ").encode("ascii")

    tst_fields = (
        _der_int(1)
        + _der_oid("1.3.6.1.4.1.55555.1.1")  # TSA policy OID
        + imprint
        + _der_int(secrets.randbits(48) | 1)  # serialNumber
        + _der_tlv(0x18, gen_time)  # GeneralizedTime
    )
    if nonce is not None:
        tst_fields += _der_int(nonce)
    tst_info_der = _der_tlv(0x30, tst_fields)

    tst_digest = hashlib.sha256(tst_info_der).digest()
    attr_ct = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.3")
        + _der_tlv(0x31, _der_oid("1.2.840.113549.1.9.16.1.4")),
    )
    attr_md = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.4") + _der_tlv(0x31, _der_tlv(0x04, tst_digest)),
    )
    attrs_sorted = b"".join(sorted([attr_ct, attr_md]))
    signed_attrs_for_sig = _der_tlv(0x31, attrs_sorted)
    signed_attrs_implicit = _der_tlv(0xA0, attrs_sorted)

    sig_bytes = tsa_key.sign(signed_attrs_for_sig, ec.ECDSA(hashes.SHA256()))
    cert_der = tsa_cert.public_bytes(serialization.Encoding.DER)

    # Extract exact DER issuer Name from certificate TBSCertificate
    _, cert_seq, _ = _der_read_tlv(cert_der, 0)
    _, tbs_seq, _ = _der_read_tlv(cert_seq, 0)
    t_pos = 0
    if tbs_seq[0] == 0xA0:
        _, _, t_pos = _der_read_tlv(tbs_seq, 0)
    _, _serial_raw, t_pos = _der_read_tlv(tbs_seq, t_pos)
    _, _sig_alg_raw, t_pos = _der_read_tlv(tbs_seq, t_pos)
    _, issuer_body, _ = _der_read_tlv(tbs_seq, t_pos)
    issuer_der = _der_tlv(0x30, issuer_body)

    sid = _der_tlv(0x30, issuer_der + _der_int(tsa_cert.serial_number))
    ecdsa_sha256_alg = _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2"))
    signer_info = _der_tlv(
        0x30,
        _der_int(1)
        + sid
        + sha256_alg
        + signed_attrs_implicit
        + ecdsa_sha256_alg
        + _der_tlv(0x04, sig_bytes),
    )

    encap = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.9.16.1.4")
        + _der_tlv(0xA0, _der_tlv(0x04, tst_info_der)),
    )
    signed_data = _der_tlv(
        0x30,
        _der_int(3)
        + _der_tlv(0x31, sha256_alg)
        + encap
        + _der_tlv(0xA0, cert_der)
        + _der_tlv(0x31, signer_info),
    )
    content_info = _der_tlv(
        0x30,
        _der_oid("1.2.840.113549.1.7.2") + _der_tlv(0xA0, signed_data),
    )
    pki_status_info = _der_tlv(0x30, _der_int(0))  # status = 0 (granted)
    return _der_tlv(0x30, pki_status_info + content_info)


class MockRfc3161TsaServer:
    """Local RFC 3161 HTTP Time-Stamp Authority returning signed DER `TimeStampResp`."""

    def __init__(self, dest_dir: Path) -> None:
        dest_dir.mkdir(parents=True, exist_ok=True)
        now = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5)
        until = now + dt.timedelta(days=7)
        self.tsa_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Valhuntir E2E RFC3161 TSA")]
        )
        self.tsa_cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.tsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(until)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                critical=True,
            )
            .sign(self.tsa_key, hashes.SHA256())
        )
        self.ca_bundle_path = dest_dir / "tsa-ca.pem"
        self.ca_bundle_path.write_bytes(
            self.tsa_cert.public_bytes(serialization.Encoding.PEM)
        )
        self.requests: list[dict[str, Any]] = []
        self._server: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = "127.0.0.1"
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/tsr"

    def __enter__(self) -> MockRfc3161TsaServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                der_req = self.rfile.read(length)
                hashed_msg, nonce = _parse_timestamp_req(der_req)
                outer.requests.append(
                    {
                        "content_type": self.headers.get("Content-Type", ""),
                        "imprint_hex": hashed_msg.hex(),
                        "nonce": nonce,
                        "raw_req": der_req,
                    }
                )
                resp = _build_timestamp_resp(
                    hashed_msg, nonce, outer.tsa_key, outer.tsa_cert
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/timestamp-reply")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = _ThreadingHTTPServer((self.host, 0), Handler)
        self.port = int(srv.server_address[1])
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
