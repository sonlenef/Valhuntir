"""Signing credentials for every command that sets, changes or uses them.

Which path runs is chosen by the state of `passwords/{x}.json`, never by
whether `keys/{x}.json` exists:

- a 0.6 credential there (verifier only) is **legacy**: the first signed
  decision, `--upgrade-key` or `--reset-password` makes a key pair (fresh
  salts) and writes a stub in its place. A `keys/` file found beside it is
  never adopted: it is set aside byte-identical as `.untrusted-<UTC>` and its
  keys are recorded as retired, held once confirmed (`--confirm-key`);
- otherwise `keys/{x}.json` (schema 3) is the credential;
- otherwise there is none.

Every passphrase that is set goes through the passphrase rule (8 to 256 code
points; 15 or more recommended). Valhuntir commands never replace a key
without a retired record.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import unicodedata
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vhir_cli import __version__, approval_auth, keys, ledger, passphrase
from vhir_cli._platform import IS_WINDOWS
from vhir_cli.display import one_line
from vhir_cli.identity import valid_name

ACTIVE_SCHEMAS = ("schema3", "schema4")

FINGERPRINT_NOTE = (
    "This fingerprint is printed on every report and export. Any copy that leaves "
    "this machine lets you confirm later that this key is yours."
)


class CredentialError(Exception):
    """A credential command or check that can't go ahead; the message says why."""


class AttemptsExhausted(Exception):
    """The final prompt used up the attempts the lockout leaves."""


# --- State --------------------------------------------------------------------------


def _stub_path(examiner: str) -> Path:
    return approval_auth._password_file(approval_auth._PASSWORDS_DIR, examiner)


def _is_stub(data: object) -> bool:
    return (
        isinstance(data, dict)
        and data.get("schema") in keys.SUPPORTED_SCHEMAS
        and "moved_to" in data
    )


def _passwords_entry(examiner: str) -> tuple[bool, dict[str, Any] | None]:
    """(whether `passwords/{x}.json` exists, its 0.6 `hash`/`salt` entry or None)."""
    try:
        data = json.loads(_stub_path(examiner).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False, None
    except (OSError, ValueError):
        return True, None
    legacy = (
        isinstance(data, dict)
        and "hash" in data
        and "salt" in data
        and not _is_stub(data)
    )
    return True, data if legacy else None


def _config_entry(examiner: str, config_path: Path) -> dict[str, Any] | None:
    """A 0.6 entry in the old config.yaml location, read only as a 0.6 source."""
    section = approval_auth._load_config(config_path)
    section = section.get("passwords", section.get("pins", {}))
    entry = section.get(examiner) if isinstance(section, dict) else None
    if isinstance(entry, dict) and "hash" in entry and "salt" in entry:
        return entry
    return None


def _legacy_entry(examiner: str, config_path: Path) -> dict[str, Any] | None:
    """The 0.6 credential (`hash`/`salt`) for the examiner, or None."""
    exists, entry = _passwords_entry(examiner)
    if entry is not None or exists:
        return entry
    return _config_entry(examiner, config_path)


def state(examiner: str, config_path: Path) -> str:
    """`"legacy"`, `"schema3"`, `"schema4"` or `"none"`; a keys file that
    doesn't load raises `KeysFileInvalid`. A 0.6 entry in `passwords/` is
    legacy whatever `keys/` holds (a keys file beside it is never adopted).
    A valid `keys/` file outranks a 0.6 entry left in config.yaml."""
    if not valid_name(examiner):
        raise CredentialError(f"Invalid examiner name: {examiner!r}")
    exists, entry = _passwords_entry(examiner)
    if entry is not None:
        return "legacy"
    data = keys.load(examiner)
    if data is not None and keys.active(data) is not None:
        return "schema4" if data.get("schema") == keys.SCHEMA_V4 else "schema3"
    if not exists and _config_entry(examiner, config_path) is not None:
        return "legacy"
    return "none"


def _write_stub(examiner: str, schema: int = keys.SCHEMA) -> None:
    approval_auth._save_password_entry(
        approval_auth._PASSWORDS_DIR,
        examiner,
        {"schema": schema, "moved_to": str(keys.keys_path(examiner))},
    )


def _now() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


# --- Prompts --------------------------------------------------------------------------


def _prompt_or_cred_error(prompt: str, *, allow_no_terminal: bool = False) -> str:
    """Read passphrase via `getpass_prompt`, converting `NoTerminal` into
    `CredentialError` for direct `vhir enrol` / `vhir config` invocations while
    letting `preflight`/`unlock` propagate `NoTerminal` to `approve`/`reject`."""
    try:
        return approval_auth.getpass_prompt(prompt)
    except approval_auth.NoTerminal as e:
        if allow_no_terminal:
            raise
        raise CredentialError(str(e)) from e


def _new_passphrase(
    examiner: str,
    current_checks: Sequence[Callable[[str], bool]] = (),
    lead: str = "",
    *,
    allow_no_terminal: bool = False,
) -> str:
    """Prompt for a new passphrase twice, with up to three attempts on a rule
    rejection, a mismatch or (for a reset) the current passphrase."""
    if lead:
        print(lead)
    print(passphrase.RECOMMENDATION)
    for _ in range(3):
        first = unicodedata.normalize(
            "NFC",
            _prompt_or_cred_error(
                "New passphrase: ",
                allow_no_terminal=allow_no_terminal,
            ),
        )
        error, warnings = passphrase.check(first, examiner)
        if error:
            print(error, file=sys.stderr)
            continue
        if any(check(first) for check in current_checks):
            print(
                "Choose a passphrase different from the current one.", file=sys.stderr
            )
            continue
        confirm = unicodedata.normalize(
            "NFC",
            _prompt_or_cred_error(
                "Confirm new passphrase: ",
                allow_no_terminal=allow_no_terminal,
            ),
        )
        if confirm != first:
            print("Passphrases do not match.", file=sys.stderr)
            continue
        for w in warnings:
            print(f"  Note: {w}")
        return first
    raise CredentialError("No passphrase was set.")


def _print_new_key(data: dict[str, Any]) -> None:
    act = keys.active(data)
    assert act is not None
    print(f"Signing key fingerprint: {keys.key_fingerprint(act)}")
    print(FINGERPRINT_NOTE)


# --- Ledger key scan ------------------------------------------------------------------


def _safe_pub_fp(value: object) -> str | None:
    """Return canonical `SHA256:...` fingerprint if `value` is a valid prime-order
    Ed25519 public key in canonical Base64, else None."""
    if not isinstance(value, str):
        return None
    try:
        raw = keys.strict_unb64(value, expected_len=32)
        keys.validate_ed25519_public_bytes(raw)
        return keys.fingerprint(raw)
    except ValueError:
        return None


def _ledger_keys(examiner: str) -> list[str]:
    """Validated public keys this examiner signed with in the local ledgers,
    deduplicated by canonical fingerprint."""
    found: list[str] = []
    seen_fps: set[str] = set()
    try:
        chains = sorted(ledger.LEDGER_DIR.glob("*.jsonl"))
    except OSError:
        return found
    for path in chains:
        for _, _, line in ledger.read_lines(path):
            if isinstance(line, dict) and line.get("examiner") == examiner:
                pub = line.get("public_key")
                fp = _safe_pub_fp(pub)
                if isinstance(pub, str) and fp is not None and fp not in seen_fps:
                    seen_fps.add(fp)
                    found.append(pub)
    return found


def _record_ledger_keys(
    examiner: str, data: dict[str, Any], held: list[str] | None = None
) -> None:
    """Record each key this name signed with in local ledgers, other than the
    keys in `data` or `held`, as retired with keys.FOUND_IN_LEDGER: held here
    only once confirmed."""
    held_fps = {fp for p in (held or []) if (fp := _safe_pub_fp(p)) is not None}
    for pub in _ledger_keys(examiner):
        fp = _safe_pub_fp(pub)
        if fp is not None and fp not in held_fps:
            keys.add_retired(data, pub, keys.FOUND_IN_LEDGER)


def _say_found_keys_wait(examiner: str, data: dict[str, Any]) -> None:
    """When keys known only from this box's ledger wait for confirmation, say
    so, what that means for their approvals, and the command."""
    if any(keys.found_in_ledger(k) and not keys.held_here(k) for k in data["keys"]):
        print(
            f"Signing keys found in this box's ledger under {examiner}'s name wait "
            "for confirmation; the approvals they signed read UNANCHORED until then. "
            f"Confirm yours with: VHIR_EXAMINER={examiner} vhir config --confirm-key"
        )


def _ledgers_signed_by(
    examiner: str, public_key: str
) -> list[tuple[str, int, tuple[int, str] | None]]:
    """(case id, last seq signed with the key, head) for each local chain,
    matched by canonical public-key fingerprint."""
    target_fp = _safe_pub_fp(public_key)
    if target_fp is None:
        return []
    out: list[tuple[str, int, tuple[int, str] | None]] = []
    for path in sorted(ledger.LEDGER_DIR.glob("*.jsonl")):
        lines = ledger.read_lines(path)
        mine = [
            p["seq"]
            for _, _, p in lines
            if isinstance(p, dict)
            and isinstance(p.get("seq"), int)
            and not isinstance(p.get("seq"), bool)
            and p.get("examiner") == examiner
            and _safe_pub_fp(p.get("public_key")) == target_fp
        ]
        if mine:
            out.append((path.stem, max(mine), ledger.head_of(lines)))
    return out


# --- Commands -------------------------------------------------------------------------


def enrol(examiner: str, config_path: Path, *, by_name: bool = False) -> None:
    """Set up a credential for an examiner who has none (an examiner who has one
    is refused). Pre-existing retired entries from an unauthenticated keys file
    never carry `confirmed_by`/`confirmed_at` and any reason that would imply
    `held_here` is normalized to `"restored from a backup"` so explicit terminal
    confirmation (`--confirm-key`) is always required."""
    current = state(examiner, config_path)
    if current != "none":
        flags = (
            f"`vhir enrol --name {examiner} --upgrade | --reset | --forgot`"
            if by_name
            else "`vhir config --upgrade-key`, `--reset-password` or `--forgot-password`"
        )
        raise CredentialError(
            f"{examiner} already has a credential; nothing was changed. Use {flags}."
        )
    if by_name:
        print(
            f"This enrols {examiner} for approvals. The person named must type their own passphrase here."
        )
    pw = _new_passphrase(examiner)
    data = keys.new_credential(examiner, pw)
    existing = keys.load(examiner) or {"keys": []}
    for k in existing["keys"]:
        reason = k.get("retired_reason")
        if not isinstance(reason, str) or not keys.held_once_confirmed(k):
            reason = "restored from a backup"
        keys.add_retired(
            data,
            k["public_key"],
            reason,
            k.get("superseded_by"),
        )
    _record_ledger_keys(examiner, data)
    keys.save(examiner, data)
    print(f"Passphrase and signing key set up for {examiner}.")
    _print_new_key(data)
    _say_found_keys_wait(examiner, data)


def _found_keys(examiner: str) -> list[str]:
    """The public keys a keys file that won't be adopted holds (read, not
    moved). Only a valid canonical prime-order Ed25519 key is kept (recorded as
    retired); any other entry is named and left out."""
    path = keys.keys_path(examiner)
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
        pubs = [
            k.get("public_key") for k in found.get("keys", []) if isinstance(k, dict)
        ]
    except (OSError, ValueError, TypeError, AttributeError):
        pubs = []
    kept: list[str] = []
    seen_fps: set[str] = set()
    for pub in dict.fromkeys(
        p for p in pubs if p is not None and not isinstance(p, (dict, list))
    ):
        fp = _safe_pub_fp(pub)
        if isinstance(pub, str) and fp is not None:
            if fp not in seen_fps:
                seen_fps.add(fp)
                kept.append(pub)
        else:
            print(
                f"A public key in {path} isn't a valid key and was left out: "
                f"{one_line(str(pub))[:60]!r}",
                file=sys.stderr,
            )
    return kept


def _restore_records(examiner: str) -> dict[str, dict[str, Any]]:
    """The entries of the keys file on disk held only once confirmed (restored,
    or found in this box's ledger), keyed by canonical fingerprint (read raw, so
    a file that doesn't load still gives them): a set-aside keeps their reason,
    never a confirmation (the file set aside is untrusted)."""
    try:
        found = json.loads(keys.keys_path(examiner).read_text(encoding="utf-8"))
        entries = [k for k in found.get("keys", []) if isinstance(k, dict)]
    except (OSError, ValueError, TypeError, AttributeError):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k in entries:
        fp = _safe_pub_fp(k.get("public_key"))
        if fp is not None and keys.held_once_confirmed(k):
            out[fp] = k
    return out


def _is_public_key(value: object) -> bool:
    return _safe_pub_fp(value) is not None


def _replace_credential(
    examiner: str,
    data: dict[str, Any],
    retired: list[str],
    reason: str,
    what: str,
) -> None:
    """Write `data` as the credential in one step: the keys it replaces are
    recorded as retired, the file it replaces is kept byte-identical as
    `.untrusted-<UTC>` (a hard link, made first), then the new file replaces
    it atomically and the 0.6 entry becomes a stub."""
    act = keys.active(data)
    assert act is not None
    new_fp = keys.key_fingerprint(act)
    restored = _restore_records(examiner)
    waiting: list[str] = []
    for pub in retired:
        pub_fp = _safe_pub_fp(pub)
        if pub_fp is not None and pub_fp != new_fp:
            was = restored.get(pub_fp)
            why = f"{was['retired_reason']}; {reason}" if was else reason
            if keys.add_retired(data, pub, why, superseded_by=new_fp):
                waiting.append(keys.key_fingerprint(data["keys"][-1]))
    path = keys.keys_path(examiner)
    target = None
    if path.exists():
        target = path.with_name(f"{path.name}.untrusted-{_now()}")
        try:
            os.link(path, target)
        except OSError:
            shutil.copy2(path, target)
        print(f"{what} was set aside: {target}")
    keys.save(examiner, data, set_aside=target)
    _write_stub(examiner, schema=data["schema"])
    for fp in waiting:
        print(key_waits_line(examiner, fp, ", from the file set aside,"))


def key_waits_line(examiner: str, fp: str, origin: str = "") -> str:
    """The line naming a key that waits for confirmation, and the command."""
    return (
        f"Signing key {fp}{origin} waits for confirmation; the approvals it "
        "signed read UNANCHORED until then. Confirm it with: "
        f"VHIR_EXAMINER={examiner} vhir config --confirm-key"
    )


def upgrade(
    examiner: str,
    config_path: Path,
    typed: str | None = None,
    *,
    _from_preflight: bool = False,
) -> bool:
    """Upgrade a 0.6 credential to a signing credential. `typed`: the 0.6
    passphrase if already typed. Returns True when a new passphrase was set."""
    current = state(examiner, config_path)
    if current in ACTIVE_SCHEMAS:
        print(f"{examiner} already has a signing key.")
        loaded = keys.load(examiner)
        assert loaded is not None
        _print_new_key(loaded)
        return False
    if current == "none":
        raise CredentialError(
            f"No passphrase for {examiner}; run `vhir config --setup-password`."
        )
    if typed is None:
        approval_auth._check_lockout(examiner)
        typed = _prompt_or_cred_error(
            f"Current passphrase for {examiner}: ",
            allow_no_terminal=_from_preflight,
        )
    reading = approval_auth.verify_password(config_path, examiner, typed)
    if reading is None:
        approval_auth._record_failure(examiner)  # nothing is moved
        raise CredentialError("Incorrect passphrase.")
    approval_auth._clear_failures(examiner)
    new_pw = unicodedata.normalize("NFC", typed)
    changed = False
    if len(new_pw) < passphrase.MIN_LENGTH:
        new_pw = _new_passphrase(
            examiner,
            lead=(
                f"Valhuntir {__version__} needs a passphrase of at least "
                f"{passphrase.MIN_LENGTH} "
                f"characters (yours is {len(new_pw)}); 15 or more is recommended. "
                "Choose a new one now; nothing you've done in this command is lost."
            ),
            allow_no_terminal=_from_preflight,
        )
        changed = True
    elif len(new_pw) < passphrase.RECOMMENDED:
        from vhir_cli import human_steps  # in update's flow, a step for the block

        human_steps.add(
            f"Your passphrase is {len(new_pw)} characters; 15 or more is recommended. "
            "You can change it later with `vhir config --reset-password`."
        )
    data = keys.new_credential(examiner, new_pw)
    _replace_credential(
        examiner,
        data,
        _found_keys(examiner),
        "set aside at upgrade",
        "A signing-key file found beside your 0.6 passphrase",
    )
    print(f"Signing key made for {examiner} (Valhuntir {__version__}).")
    _print_new_key(data)
    return changed


def reset(examiner: str, config_path: Path) -> None:
    """Change the passphrase. Schema 3/4: the same key re-wrapped in Schema 4
    (its public key unchanged). Legacy: a key pair is made. None: as setup."""
    current = state(examiner, config_path)
    if current == "none":
        enrol(examiner, config_path)
        return
    approval_auth._check_lockout(examiner)
    typed = _prompt_or_cred_error("Current passphrase: ")
    if current == "legacy":
        if approval_auth.verify_password(config_path, examiner, typed) is None:
            approval_auth._record_failure(examiner)
            raise CredentialError(
                "Incorrect passphrase. If you've forgotten it, run `vhir config --forgot-password`."
            )
        approval_auth._clear_failures(examiner)
        pw = _new_passphrase(examiner)
        data = keys.new_credential(examiner, pw)
        _replace_credential(
            examiner,
            data,
            _found_keys(examiner),
            "set aside at upgrade",
            "A signing-key file found beside your 0.6 passphrase",
        )
        print(f"Passphrase changed and signing key made for {examiner}.")
        _print_new_key(data)
        return
    loaded = keys.load(examiner)
    assert loaded is not None
    if not keys.check_password(loaded, typed):
        approval_auth._record_failure(examiner)
        raise CredentialError(
            "Incorrect passphrase. If you've forgotten it, run `vhir config --forgot-password`."
        )
    approval_auth._clear_failures(examiner)
    pw = _new_passphrase(examiner)
    new = keys.rewrap(loaded, examiner, typed, pw)
    keys.save(examiner, new)
    act = keys.active(new)
    assert act is not None
    print(f"Passphrase changed for {examiner}; the signing key is unchanged.")
    print(f"Signing key fingerprint: {keys.key_fingerprint(act)}")


def _tty_answer(what: str, prompt: str) -> str:
    """A line typed on the terminal (/dev/tty), never stdin; no terminal
    refuses with `what` named."""
    try:
        tty_file = open("/dev/tty")
    except OSError as e:
        raise CredentialError(f"{what} needs a terminal (/dev/tty).") from e
    try:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        return tty_file.readline().strip()
    finally:
        tty_file.close()


def _confirm_new_key() -> None:
    """`NEW KEY`, typed on the terminal, confirms a forgotten-passphrase reset."""
    answer = _tty_answer(
        "A forgotten-passphrase reset",
        "This makes a new signing key; your old key is kept as retired. "
        "Type NEW KEY to continue: ",
    )
    if answer != "NEW KEY":
        raise CredentialError("Nothing was changed.")


def forgot(examiner: str, config_path: Path) -> None:
    """A new key under a new passphrase; the old key is retired (public key
    kept). Prints both fingerprints and, for each local case it signed in,
    the bounded pin and head to record."""
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid:
        current = "invalid"
    if current == "none":
        enrol(examiner, config_path)
        return
    _confirm_new_key()
    if current == "invalid":  # set aside, then a new key
        pw = _new_passphrase(examiner)
        data = keys.new_credential(examiner, pw)
        found = _found_keys(examiner)  # these wait too, named as set aside
        _record_ledger_keys(examiner, data, held=found)
        _replace_credential(
            examiner,
            data,
            found,
            "set aside: the keys file was invalid",
            "The keys file that couldn't be read",
        )
        print(f"New signing key made for {examiner}.")
        _print_new_key(data)
        _say_found_keys_wait(examiner, data)
        return
    if current == "legacy":
        legacy = _legacy_entry(examiner, config_path)

        def same_as_0_6(pw: str) -> bool:
            return approval_auth.verify_password(config_path, examiner, pw) is not None

        pw = _new_passphrase(examiner, current_checks=[same_as_0_6] if legacy else [])
        data = keys.new_credential(examiner, pw)
        _replace_credential(
            examiner,
            data,
            _found_keys(examiner),
            "set aside at upgrade",
            "A signing-key file found beside your 0.6 passphrase",
        )
        print(f"New signing key made for {examiner}.")
        _print_new_key(data)
        return
    loaded = keys.load(examiner)
    assert loaded is not None
    old = keys.active(loaded)
    assert old is not None
    pw = _new_passphrase(
        examiner, current_checks=[lambda p: keys.check_password(loaded, p)]
    )
    new = keys.replace_key(loaded, examiner, pw, "forgotten-passphrase reset")
    keys.save(examiner, new)
    new_act = keys.active(new)
    assert new_act is not None
    old_fp, new_fp = keys.key_fingerprint(old), keys.key_fingerprint(new_act)
    print(f"Old signing key (retired): {old_fp}")
    print(f"New signing key:           {new_fp}")
    print(FINGERPRINT_NOTE)
    for case_id, last, head in _ledgers_signed_by(examiner, old["public_key"]):
        print(f"  Case {case_id}: the old key signed up to seq {last}.")
        print(
            "    Record this pin: vhir review --findings --verify "
            f"--expect-key {examiner}={old_fp}:1-{last}"
        )
        if head:
            print(
                f"    Current head: {ledger.format_head(case_id, head)}; record the head after your next approval."
            )


def merge_restored_keys(examiner: str, public_keys: list[str]) -> list[str]:
    """A restore's keys for `examiner`: each one the local keys file doesn't
    hold is appended as retired ("restored from a backup", no private key); a box with no
    credential gets a file of only those. A wrapped private key is never
    installed and a live credential never replaced. Returns the fingerprints
    added."""
    if not valid_name(examiner):
        return []
    data = keys.load(examiner) or keys.public_only()
    added: list[str] = []
    for pub in public_keys:
        try:
            if keys.add_retired(data, pub, "restored from a backup"):
                added.append(keys.fingerprint(keys.strict_unb64(pub, expected_len=32)))
        except (TypeError, ValueError):
            continue
    if added:
        keys.save(examiner, data)
    return added


def confirm_restored_key(examiner: str, config_path: Path) -> None:
    """`vhir config --confirm-key`: on a terminal only, the examiner confirms
    as their own a key restored from a backup, found only in this box's
    ledger, or from a keys file set aside."""
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid as e:
        raise CredentialError(
            f"The keys file doesn't load ({e}); nothing was changed."
        ) from e
    if current not in ACTIVE_SCHEMAS:
        raise CredentialError(
            "Confirming a key needs your own signing credential on this box "
            "(`vhir config --setup-password`, or `vhir config --upgrade-key` for a 0.6 "
            "passphrase). Nothing was changed."
        )
    loaded = keys.load(examiner)
    assert loaded is not None
    waiting = [
        k
        for k in loaded["keys"]
        if keys.held_once_confirmed(k) and not keys.held_here(k)
    ]
    if not waiting:
        raise CredentialError(
            f"{examiner} has no key waiting for confirmation. Nothing was changed."
        )
    print(
        f"Keys of {examiner} not yet confirmed as yours (restored from a backup, "
        "found in this box's ledger, or from a keys file set aside):"
    )
    for k in waiting:
        print(
            f"  retired {one_line(str(k.get('retired_at', '?')))} "
            f"({one_line(str(k.get('retired_reason', '')))})"
        )
        signed = _ledgers_signed_by(examiner, k["public_key"])
        for case_id, last, _ in signed:
            print(f"    signed in case {one_line(case_id)} up to seq {last}")
        if not signed:
            print("    signed in no ledger on this box")
    print(
        "Compare each with your own record (an earlier report, export or backup), "
        "then type the full fingerprint of the key you confirm as yours."
    )
    typed_fp = _tty_answer("Confirming a key", "Fingerprint (SHA256:...): ")
    entry = next((k for k in waiting if keys.key_fingerprint(k) == typed_fp), None)
    if entry is None:
        raise CredentialError(
            "That isn't the fingerprint of a key waiting for confirmation. "
            "Nothing was changed."
        )
    approval_auth._check_lockout(examiner)
    password = _prompt_or_cred_error("Your passphrase: ")
    path = keys.keys_path(examiner)
    try:  # read again: a reset or forgot meanwhile retires the passphrase typed
        raw = path.read_bytes()
        data = keys.parse(raw)
    except (OSError, ValueError):  # gone, unreadable or invalid
        raise CredentialError(
            "The keys file no longer loads. Nothing was changed."
        ) from None
    if not keys.check_password(data, password):
        approval_auth._record_failure(examiner)
        raise CredentialError("Incorrect passphrase. Nothing was changed.")
    entry = next(
        (
            k
            for k in data["keys"]
            if keys.key_fingerprint(k) == typed_fp
            and keys.held_once_confirmed(k)
            and not keys.held_here(k)
        ),
        None,
    )
    try:  # once more: a write during the check must not be overwritten
        unchanged = path.read_bytes() == raw
    except OSError:
        unchanged = False
    if entry is None or not unchanged:
        raise CredentialError(
            "That key no longer waits for confirmation, or another vhir command "
            "changed the keys file meanwhile. Nothing was changed."
        )
    entry["confirmed_by"] = examiner
    entry["confirmed_at"] = _now()
    keys.save(examiner, data)
    approval_auth._clear_failures(examiner)
    print(f"Confirmed as {examiner}'s: {typed_fp}. Its approvals verify as held here.")


# --- Signing commands ---------------------------------------------------------------------

FINISH_UPDATE = (
    "Finish the update: run `vhir update` once more "
    "(it creates /var/lib/vhir/keys and ledger)"
)


def signing_folders_problem() -> str:
    """Why this user can't sign here, or ""."""
    for folder in (keys.KEYS_DIR, ledger.LEDGER_DIR):
        if not folder.is_dir():
            return FINISH_UPDATE
    if IS_WINDOWS or not hasattr(os, "getuid"):
        for folder in (keys.KEYS_DIR, ledger.LEDGER_DIR):
            if not os.access(folder, os.W_OK | os.X_OK):
                return not_writable_text(folder)
        return ""
    my_uid = os.getuid()
    for folder in (keys.KEYS_DIR, ledger.LEDGER_DIR):
        try:
            uid = folder.stat().st_uid
        except OSError:
            return FINISH_UPDATE
        if uid not in (0, my_uid):
            return other_owner_text(folder)
        if uid == 0 or not os.access(folder, os.W_OK | os.X_OK):
            return not_writable_text(folder)
        try:
            roots = [
                e.path
                for e in os.scandir(folder)
                if e.stat(follow_symlinks=False).st_uid == 0
            ]
        except OSError:
            roots = []
        if roots:
            return not_writable_text(Path(sorted(roots)[0]))
    return ""


def _owner(path: Path) -> str:
    if IS_WINDOWS:
        return "another account"
    import pwd

    try:
        return pwd.getpwuid(path.stat().st_uid).pw_name
    except (OSError, KeyError):
        return "another account"


def not_writable_text(path: Path) -> str:
    import getpass

    user = getpass.getuser()
    return (
        f"{path} exists but {user} can't use it (it belongs to {_owner(path)}); "
        f"run `vhir update`, which gives it back to {user}"
    )


def other_owner_text(folder: Path) -> str:
    """The installer's refusal (setup-sift.sh), for a folder another account owns."""
    import getpass

    owner, user = _owner(folder), getpass.getuser()
    return (
        f"{folder}/ belongs to {owner}, not {user}: the ledger is theirs. One "
        f"examiner OS user per machine is supported; sign as {owner}."
    )


def on_signing_folders(path: str | bytes | os.PathLike[Any] | None) -> bool:
    """True for a path in (or of) the signing folders or their parent."""
    if not path:
        return False
    p = Path(os.fsdecode(path)) if not isinstance(path, Path) else path
    roots = {
        keys.KEYS_DIR,
        ledger.LEDGER_DIR,
        keys.KEYS_DIR.parent,
        ledger.LEDGER_DIR.parent,
    }
    return p in roots or any(r in p.parents for r in (keys.KEYS_DIR, ledger.LEDGER_DIR))


def preflight(examiner: str, config_path: Path) -> bool:
    """The checks that can fail, run before any item is displayed: a credential
    exists, no lockout is active, the keys file loads. A 0.6 credential is
    upgraded here, with its own prompts. Returns True when a new passphrase
    was set (the final prompt then says so)."""
    folders = signing_folders_problem()
    if folders:
        raise CredentialError(folders)
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid as e:
        raise CredentialError(
            f"KEYS_FILE_INVALID: {e}; run `vhir config --forgot-password`."
        ) from e
    if current == "none":
        raise CredentialError(
            "No passphrase configured. Set one with:\n  vhir config --setup-password"
        )
    approval_auth._check_lockout(examiner)
    if current == "legacy":
        return upgrade(examiner, config_path, _from_preflight=True)
    return False


def unlock(examiner: str, prompt: str) -> tuple[Ed25519PrivateKey, str]:
    """The final prompt: retried in place for the attempts the lockout leaves
    using a single KDF pass per attempt (`keys.unlock_active`).
    Returns `(private_key, public_key_b64)`. `KeyUnwrapFailed` (not counted) and
    `AttemptsExhausted` are for the caller, which saves the decisions unsigned."""
    data = keys.load(examiner)
    assert data is not None
    while True:
        if (
            approval_auth._recent_failure_count(examiner)
            >= approval_auth._MAX_PASSWORD_ATTEMPTS
        ):
            raise AttemptsExhausted()
        typed = approval_auth.getpass_prompt(prompt)
        ok, private = keys.unlock_active(data, examiner, typed)
        if not ok or private is None:
            approval_auth._record_failure(examiner)
            left = (
                approval_auth._MAX_PASSWORD_ATTEMPTS
                - approval_auth._recent_failure_count(examiner)
            )
            print(
                f"Incorrect passphrase. {max(left, 0)} attempt(s) remaining.",
                file=sys.stderr,
            )
            continue
        approval_auth._clear_failures(examiner)
        act = keys.active(data)
        assert act is not None
        return private, act["public_key"]


def retired_fingerprints(examiner: str) -> list[str]:
    """The examiner's retired keys, for `supersedes` on a new key's first line."""
    data = keys.load(examiner) or {"keys": []}
    return [
        keys.key_fingerprint(k) for k in data["keys"] if k.get("status") == "retired"
    ]


__all__ = [
    "ACTIVE_SCHEMAS",
    "AttemptsExhausted",
    "CredentialError",
    "FINGERPRINT_NOTE",
    "enrol",
    "forgot",
    "preflight",
    "reset",
    "retired_fingerprints",
    "state",
    "unlock",
    "upgrade",
]
