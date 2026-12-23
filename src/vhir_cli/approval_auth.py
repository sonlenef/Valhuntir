"""Approval authentication: mandatory password for approve/reject.

The password is read from /dev/tty without echo. That stops a plain shell
pipe from supplying it. It doesn't stop a program that runs vhir under a
pseudo-terminal, or a process with administrative rights (limit 3). The
Claude Code deny rules for `vhir approve`/`vhir reject` stop an assistant's
shell tool from running them. They guard against accidents and aren't a
security boundary. Credential files are readable by processes running as the
examiner (limit 2).

A 0.6 password (a PBKDF2 hash in /var/lib/vhir/passwords/{examiner}.json, or
the older config.yaml location) is read here only to upgrade it to a signing
key; the credential since 0.6.4 is the keys file (vhir_cli.keys), and
passwords/{examiner}.json then holds a pointer to it. The failed-attempt
lockout is kept here, shared by the CLI and the portal.
"""

from __future__ import annotations

import codecs
import contextlib
import errno
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Any

try:
    import termios
    import tty

    _HAS_TERMIOS = True
except ImportError:
    _HAS_TERMIOS = False

import yaml

from vhir_cli._platform import (
    O_CLOEXEC,
    O_NOFOLLOW,
    O_NONBLOCK,
    fchmod_safe,
    fsync_dir,
    is_reparse_or_symlink,
    lock_ex,
    unlock,
)
from vhir_cli.display import display_safe

PBKDF2_ITERATIONS = 600_000
_MAX_PASSWORD_ATTEMPTS = 3
_LOCKOUT_SECONDS = 900  # 15 minutes
_LOCKOUT_FILE = Path.home() / ".vhir" / ".password_lockout"
_MIN_PASSWORD_LENGTH = 8
_PASSWORDS_DIR = Path("/var/lib/vhir/passwords")

_EXAMINER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,19}$")
_COMBINING_MARKS = frozenset({"Mn", "Me"})
_LOCKOUT_LOCAL = threading.local()


def _validate_examiner_name(analyst: str) -> None:
    """Reject examiner names that don't match canonical slug format."""
    if not _EXAMINER_RE.fullmatch(analyst):
        raise ValueError(f"Invalid examiner name: {analyst!r}")


def _password_file(passwords_dir: Path, analyst: str) -> Path:
    """Return the per-examiner password file path."""
    _validate_examiner_name(analyst)
    return passwords_dir / f"{analyst}.json"


def _load_password_entry(passwords_dir: Path, analyst: str) -> dict[str, Any] | None:
    """Load password entry from per-examiner JSON file. Returns None if missing."""
    path = _password_file(passwords_dir, analyst)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "hash" in data and "salt" in data:
            return data
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return None


def _save_password_entry(
    passwords_dir: Path, analyst: str, entry: dict[str, Any]
) -> None:
    """Write password entry atomically with 0o600 permissions."""
    _validate_examiner_name(analyst)
    passwords_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = _password_file(passwords_dir, analyst)
    fd, tmp_path = tempfile.mkstemp(dir=str(passwords_dir), suffix=".tmp")
    try:
        fchmod_safe(fd, 0o600, Path(tmp_path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entry, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, str(path))
        fsync_dir(passwords_dir)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _maybe_migrate(config_path: Path, passwords_dir: Path, analyst: str) -> None:
    """Auto-migrate password from config.yaml to per-examiner file.

    1. If new location already has the file → no-op.
    2. If old config.yaml has passwords.{analyst} (or legacy pins.{analyst}) → copy to new, strip from old.
    3. If new location write fails → silently continue using old.
    """
    if _load_password_entry(passwords_dir, analyst) is not None:
        return
    config = _load_config(config_path)
    section = config.get("passwords", config.get("pins", {}))
    entry = section.get(analyst) if isinstance(section, dict) else None
    if not entry or "hash" not in entry or "salt" not in entry:
        return
    try:
        _save_password_entry(
            passwords_dir, analyst, {"hash": entry["hash"], "salt": entry["salt"]}
        )
    except OSError:
        return  # New location not writable — keep using old
    for key in ("passwords", "pins"):
        if key in config and analyst in config[key]:
            del config[key][analyst]
            if not config[key]:
                del config[key]
    _save_config(config_path, config)


def require_tty_confirmation(prompt: str) -> bool:
    """Prompt y/N via /dev/tty. Returns True if confirmed."""
    try:
        tty_file = open("/dev/tty")
    except OSError:
        print(
            "No terminal available (/dev/tty). Cannot confirm interactively.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        # it can name a file: its controls shown as "?" before the examiner answers
        sys.stderr.write(display_safe(prompt))
        sys.stderr.flush()
        response = tty_file.readline().strip().lower()
        return response == "y"
    finally:
        tty_file.close()


def read_tty_line(prompt: str) -> str | None:
    """A line the examiner types at the terminal (/dev/tty), stripped; None
    when there is no terminal. Never stdin, so a pipe or a file can't supply
    it."""
    try:
        tty_file = open("/dev/tty")
    except OSError:
        return None
    try:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        return tty_file.readline().strip()
    finally:
        tty_file.close()


def verify_password(
    config_path: Path,
    analyst: str,
    password: str,
    *,
    passwords_dir: Path | None = None,
) -> str | None:
    """The reading of `password` that reproduces the stored hash (new
    location, fallback old), or None. That is the typed text, or for a 0.6
    entry stored byte by byte, its 0.6 reading. Derive keys only from it."""
    passwords_dir = passwords_dir or _PASSWORDS_DIR
    _maybe_migrate(config_path, passwords_dir, analyst)
    entry = _load_password_entry(passwords_dir, analyst)
    if entry is None:
        config = _load_config(config_path)
        section = config.get("passwords", config.get("pins", {}))
        entry = section.get(analyst) if isinstance(section, dict) else None
    if not entry:
        return None
    try:
        stored_hash = entry["hash"]
        salt = bytes.fromhex(entry["salt"])
    except (KeyError, ValueError):
        return None

    def matches(text: str) -> bool:
        computed = hashlib.pbkdf2_hmac(
            "sha256", text.encode("utf-8"), salt, PBKDF2_ITERATIONS
        ).hex()
        return secrets.compare_digest(computed, stored_hash)

    nfc_pw = unicodedata.normalize("NFC", password)
    if matches(nfc_pw):
        return nfc_pw
    if nfc_pw != password and matches(password):
        return password
    # 0.6 read each byte on its own, so a non-ASCII password was stored as
    # that reading. Accept it, and mark the entry for the upgrade at the
    # next signed decision.
    legacy = legacy_decoded(password)
    if legacy == password or not matches(legacy):
        return None
    _mark_legacy_decoding(passwords_dir, analyst)
    return legacy


def _mark_legacy_decoding(passwords_dir: Path, analyst: str) -> None:
    """Record on a 0.6 entry that it was stored with the byte-wise reading."""
    entry = _load_password_entry(passwords_dir, analyst)
    if entry is None or entry.get("legacy_decoding"):
        return
    try:
        _save_password_entry(passwords_dir, analyst, {**entry, "legacy_decoding": True})
    except OSError:
        pass  # the passphrase was accepted; the mark is a hint for the upgrade


@contextlib.contextmanager
def lockout_guard() -> Iterator[None]:
    """Serialize concurrent access to `_LOCKOUT_FILE` across CLI and portal
    processes via a companion `.lock` descriptor."""
    depth = getattr(_LOCKOUT_LOCAL, "depth", 0)
    if depth > 0:
        _LOCKOUT_LOCAL.depth = depth + 1
        try:
            yield
        finally:
            _LOCKOUT_LOCAL.depth = depth
        return

    lock_path = _LOCKOUT_FILE.with_name(_LOCKOUT_FILE.name + ".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_CLOEXEC
        lock_fd = os.open(lock_path, flags, 0o600)
        fchmod_safe(lock_fd, 0o600, lock_path)
    except OSError:
        # If the lock file cannot be opened (e.g. unwritable parent or symlink),
        # proceed so `_load_failures_state` can fail closed if `_LOCKOUT_FILE`
        # is tampered with.
        yield
        return

    lock_ex(lock_fd)
    _LOCKOUT_LOCAL.depth = 1
    try:
        yield
    finally:
        _LOCKOUT_LOCAL.depth = 0
        try:
            unlock(lock_fd)
        finally:
            os.close(lock_fd)


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key: {k!r}")
        out[k] = v
    return out


def _is_valid_timestamp(v: object) -> bool:
    return (
        isinstance(v, (int, float))
        and not isinstance(v, bool)
        and math.isfinite(float(v))
    )


def _load_failures_state() -> tuple[bool, dict[str, list[float]]]:
    """Read `_LOCKOUT_FILE` safely.

    Returns `(corrupt, records)`:
    - `(False, {})` when `_LOCKOUT_FILE` does not exist yet.
    - `(False, parsed)` when `_LOCKOUT_FILE` is a valid regular JSON object
      mapping analyst names to lists of finite numeric timestamps.
    - `(True, {})` (fail-closed!) on any symlink, non-regular file, unreadable
      permission error, JSON syntax/duplicate-key error, or schema corruption.
    """
    if is_reparse_or_symlink(_LOCKOUT_FILE):
        return True, {}
    flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    try:
        fd = os.open(_LOCKOUT_FILE, flags)
    except FileNotFoundError:
        return False, {}
    except OSError:
        return True, {}

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True, {}
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > (1 << 20):
                return True, {}
            chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8")
        parsed = json.loads(raw, object_pairs_hook=_no_dup_pairs)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return True, {}
    finally:
        os.close(fd)

    if not isinstance(parsed, dict):
        return True, {}
    validated: dict[str, list[float]] = {}
    for k, vals in parsed.items():
        if not isinstance(k, str) or not isinstance(vals, list):
            return True, {}
        if not all(_is_valid_timestamp(item) for item in vals):
            return True, {}
        validated[k] = [float(item) for item in vals]
    return False, validated


def _load_failures() -> dict[str, list[float]]:
    """Load failure timestamps from disk (returns `{}` when absent; raises no
    exception). Callers checking lockout use `_load_failures_state()` so
    corrupt files fail closed."""
    with lockout_guard():
        corrupt, data = _load_failures_state()
        return {} if corrupt else data


def _save_failures(data: dict[str, list[float]]) -> None:
    """Write failure timestamps atomically to disk with 0o600 permissions."""
    if is_reparse_or_symlink(_LOCKOUT_FILE):
        raise OSError(errno.ELOOP, f"Refusing symlink lockout path: {_LOCKOUT_FILE}")
    _LOCKOUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(_LOCKOUT_FILE.parent), suffix=".tmp")
    try:
        fchmod_safe(fd, 0o600, Path(tmp_path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, str(_LOCKOUT_FILE))
        fsync_dir(_LOCKOUT_FILE.parent)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _recent_clamped(timestamps: list[float], now: float) -> list[float]:
    """Filter timestamps within `_LOCKOUT_SECONDS`, clamping future timestamps
    (`min(float(t), now)`) so NTP backward clock steps cannot extend a 15-minute
    lockout into months or years."""
    recent: list[float] = []
    for t in timestamps:
        clamped = min(float(t), now)
        if 0.0 <= now - clamped < _LOCKOUT_SECONDS:
            recent.append(clamped)
    return recent


def _recent_failure_count(analyst: str) -> int:
    """Count failures within the lockout window (failing closed to
    `_MAX_PASSWORD_ATTEMPTS` if `_LOCKOUT_FILE` is corrupt)."""
    with lockout_guard():
        corrupt, records = _load_failures_state()
        if corrupt:
            return _MAX_PASSWORD_ATTEMPTS
        now = time.time()
        return len(_recent_clamped(records.get(analyst, []), now))


def _check_lockout(analyst: str) -> None:
    """Exit if analyst is locked out from too many failed attempts or if the
    lockout state file is corrupt (fail-closed)."""
    with lockout_guard():
        corrupt, records = _load_failures_state()
        now = time.time()
        if corrupt:
            print(
                f"Warning: lockout state file {_LOCKOUT_FILE} is unreadable or corrupt; "
                "failing closed.",
                file=sys.stderr,
            )
            remaining = _LOCKOUT_SECONDS
            locked = True
        else:
            recent = _recent_clamped(records.get(analyst, []), now)
            locked = len(recent) >= _MAX_PASSWORD_ATTEMPTS
            if recent:
                oldest_recent = min(recent)
                remaining = max(int(_LOCKOUT_SECONDS - (now - oldest_recent)), 1)
            else:
                remaining = _LOCKOUT_SECONDS
    if locked:
        print(
            f"Passphrase locked. Too many failed attempts. Try again in {remaining} seconds.",
            file=sys.stderr,
        )
        sys.exit(1)


def _record_failure(analyst: str) -> None:
    """Record a failed passphrase attempt under an exclusive lockout lock."""
    with lockout_guard():
        corrupt, data = _load_failures_state()
        now = time.time()
        if corrupt:
            data = {analyst: [now] * _MAX_PASSWORD_ATTEMPTS}
        else:
            clamped = _recent_clamped(data.get(analyst, []), now)
            clamped.append(now)
            data[analyst] = clamped
        _save_failures(data)


def _clear_failures(analyst: str) -> None:
    """Clear failures on successful authentication under an exclusive lock."""
    with lockout_guard():
        corrupt, data = _load_failures_state()
        if corrupt:
            return
        if analyst in data:
            del data[analyst]
            _save_failures(data)


class NoTerminal(RuntimeError):
    """The passphrase prompt can't open /dev/tty: no examiner is at a
    terminal (an AI's shell, a pipe). Signing refuses and saves nothing."""


def require_terminal() -> None:
    """Raise NoTerminal unless the passphrase prompt could open /dev/tty."""
    if not _HAS_TERMIOS:
        raise NoTerminal("Passphrase entry requires a terminal with termios support.")
    try:
        open("/dev/tty").close()
    except OSError as err:
        raise NoTerminal("Passphrase entry requires /dev/tty.") from err


def getpass_prompt(prompt: str) -> str:
    """Read passphrase from /dev/tty with masked input (`*` per base character),
    grouping combining marks (`Mn`/`Me`) onto their base character for single-step
    backspace.

    The text is returned exactly as typed, never Unicode-normalized here:
    credentials made before 0.6.6.3 hashed the raw text, so an examiner whose
    terminal or input method sends decomposed (NFD) characters can only match
    them through the raw-text fallbacks in `keys` and `verify_password`. Those
    fallbacks run only when the text differs from its NFC form, so normalizing
    here would disable them. The KDF layer applies NFC itself.

    Raises NoTerminal if /dev/tty or termios is unavailable.
    """
    if not _HAS_TERMIOS:
        raise NoTerminal(
            "Passphrase entry requires a terminal with termios support. "
            "Cannot read the passphrase without /dev/tty."
        )

    try:
        tty_in = open("/dev/tty")
    except OSError as err:
        raise NoTerminal(
            "Passphrase entry requires /dev/tty. Cannot read the passphrase in this environment. "
            "Ensure you are running from an interactive terminal."
        ) from err
    try:
        fd = tty_in.fileno()
        sys.stderr.write(prompt)
        sys.stderr.flush()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            clusters: list[str] = []
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            done = False
            while not done:
                raw_byte = os.read(fd, 1)
                if not raw_byte:
                    break
                decoded = decoder.decode(raw_byte)
                if not decoded:
                    continue  # middle of a multi-byte UTF-8 sequence
                for ch in decoded:
                    if ch in ("\r", "\n"):
                        done = True
                        break
                    if ch in ("\x7f", "\x08"):  # backspace/delete
                        if clusters:
                            clusters.pop()
                            sys.stderr.write("\b \b")
                            sys.stderr.flush()
                    elif ch == "\x03":  # Ctrl-C
                        sys.stderr.write("\n")
                        sys.stderr.flush()
                        raise KeyboardInterrupt
                    elif unicodedata.category(ch) in _COMBINING_MARKS and clusters:
                        clusters[-1] += ch
                    elif ch >= " ":  # printable base character
                        clusters.append(ch)
                        sys.stderr.write("*")
                        sys.stderr.flush()
            return "".join(clusters)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            sys.stderr.write("\n")
            sys.stderr.flush()
    finally:
        tty_in.close()


def legacy_decoded(password: str) -> str:
    """`password` as 0.6's reader read it: each byte decoded on its own, so
    every byte of a non-ASCII character became U+FFFD. Only the upgrade's
    one retry against a 0.6 verifier uses it."""
    return "".join(
        ch if ord(ch) < 128 else "\ufffd" * len(ch.encode("utf-8")) for ch in password
    )


def _load_config(config_path: Path) -> dict[str, Any]:
    """Load YAML config file."""
    if not config_path.exists():
        return {}
    try:
        with open(config_path, encoding="utf-8") as f:
            loaded = yaml.safe_load(f)
            return loaded if isinstance(loaded, dict) else {}
    except (yaml.YAMLError, OSError, UnicodeDecodeError):
        return {}


def _save_config(config_path: Path, config: dict[str, Any]) -> None:
    """Save YAML config file atomically with restricted permissions."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(config_path.parent), suffix=".tmp")
    try:
        fchmod_safe(fd, 0o600, Path(tmp_path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.dump(config, f, default_flow_style=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, str(config_path))
        fsync_dir(config_path.parent)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
