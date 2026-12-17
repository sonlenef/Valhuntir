"""Configuration management."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

from vhir_cli import approval_auth, atomic_io, credentials, keys
from vhir_cli.display import one_line

_SECRET_PARTS = ("token", "secret", "pass", "pin", "api_key", "apikey")


def _redact_config(obj):
    """Recursively redact tokens, passphrases, PINs, and secrets for --show."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key_low = str(k).lower()
            if any(part in key_low for part in _SECRET_PARTS):
                if isinstance(v, dict):
                    out[k] = {sub_k: "***REDACTED***" for sub_k in v}
                elif isinstance(v, str) and v.startswith("vhir_") and len(v) > 10:
                    out[k] = f"{v[:8]}***REDACTED***"
                elif v is not None and v != "":
                    out[k] = "***REDACTED***"
                else:
                    out[k] = v
            else:
                out[k] = _redact_config(v)
        return out
    if isinstance(obj, list):
        return [_redact_config(item) for item in obj]
    return obj


def _credential(action, name: str, config_path: Path, **kw) -> None:
    try:
        action(name, config_path, **kw)
    except (
        credentials.CredentialError,
        approval_auth.NoTerminal,
        keys.KeysFileInvalid,
    ) as e:
        msg = (
            f"Error: {one_line(str(e))}"
            if isinstance(e, keys.KeysFileInvalid)
            else str(e)
        )
        print(msg, file=sys.stderr)
        sys.exit(1)


def _refuse_invalid_name(name: str) -> None:
    """Exit 1, saying the rule, when `name` isn't a valid examiner name."""
    from vhir_cli.identity import valid_name

    if not valid_name(name):
        print(
            f"Invalid examiner name: {name!r} (lower-case letters, digits and hyphens, "
            "at most 20 characters)",
            file=sys.stderr,
        )
        sys.exit(1)


def cmd_enrol(args, identity: dict) -> None:
    """`vhir enrol --name NAME [--reset | --forgot | --upgrade]`: a LAN
    examiner's credential, set up at this terminal by the person named."""
    config_path = Path.home() / ".vhir" / "config.yaml"
    name = args.name
    _refuse_invalid_name(name)
    if args.reset:
        _credential(credentials.reset, name, config_path)
    elif args.forgot:
        _credential(credentials.forgot, name, config_path)
    elif args.upgrade:
        _credential(credentials.upgrade, name, config_path)
    else:
        _credential(credentials.enrol, name, config_path, by_name=True)


def cmd_config(args, identity: dict) -> None:
    """Configure Valhuntir settings."""
    config_path = Path.home() / ".vhir" / "config.yaml"
    examiner = identity["examiner"]

    if getattr(args, "setup_password", False):
        _credential(credentials.enrol, examiner, config_path)
        return
    if getattr(args, "reset_password", False):
        _credential(credentials.reset, examiner, config_path)
        return
    if getattr(args, "forgot_password", False):
        _credential(credentials.forgot, examiner, config_path)
        return
    if getattr(args, "upgrade_key", False):
        _credential(credentials.upgrade, examiner, config_path)
        return
    if getattr(args, "confirm_key", False):
        _credential(credentials.confirm_restored_key, examiner, config_path)
        return

    if args.show:
        if config_path.exists():
            try:
                content = config_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as e:
                print(
                    f"Failed to read configuration file {config_path}: {one_line(str(e))}",
                    file=sys.stderr,
                )
                sys.exit(1)
            try:
                parsed_cfg = yaml.safe_load(content)
            except yaml.YAMLError as e:
                reason = one_line(getattr(e, "problem", None) or "YAML syntax error")
                print(
                    f"Configuration file {config_path} contains invalid YAML ({reason}); "
                    "refusing to display raw unredacted contents.",
                    file=sys.stderr,
                )
                sys.exit(1)
            if parsed_cfg is None:
                print("{}")
            elif isinstance(parsed_cfg, dict):
                print(yaml.dump(_redact_config(parsed_cfg), default_flow_style=False))
            else:
                print(
                    f"Configuration file {config_path} is not a YAML mapping; "
                    "refusing to display raw unredacted contents.",
                    file=sys.stderr,
                )
                sys.exit(1)
        else:
            print("No configuration file found.")
            print(
                f"Current identity: {identity['examiner']} (source: {identity['examiner_source']})"
            )
        return

    examiner_val = getattr(args, "examiner", None)
    if examiner_val:
        _refuse_invalid_name(examiner_val)
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as e:
            print(
                f"Failed to create config directory {config_path.parent}: {e}",
                file=sys.stderr,
            )
            sys.exit(1)

        config: dict[str, object] = {}
        if config_path.exists():
            try:
                with open(config_path, encoding="utf-8") as f:
                    loaded = yaml.safe_load(f)
            except yaml.YAMLError as e:
                reason = one_line(getattr(e, "problem", None) or "YAML syntax error")
                print(
                    f"Error: existing configuration {config_path} is invalid YAML ({reason}); "
                    "refusing to overwrite.",
                    file=sys.stderr,
                )
                sys.exit(1)
            except (OSError, UnicodeDecodeError) as e:
                print(
                    f"Error: could not read existing configuration {config_path} ({one_line(str(e))}); "
                    "refusing to overwrite.",
                    file=sys.stderr,
                )
                sys.exit(1)
            if loaded is not None and not isinstance(loaded, dict):
                print(
                    f"Error: existing configuration {config_path} is not a YAML mapping; "
                    "refusing to overwrite.",
                    file=sys.stderr,
                )
                sys.exit(1)
            config = dict(loaded) if isinstance(loaded, dict) else {}

        config["examiner"] = examiner_val
        # Remove deprecated 'analyst' key if present
        config.pop("analyst", None)

        try:
            atomic_io.atomic_write_text(
                config_path,
                yaml.dump(config, default_flow_style=False),
                mode=0o600,
            )
        except (OSError, ValueError, yaml.YAMLError) as e:
            print(f"Failed to write configuration: {e}", file=sys.stderr)
            sys.exit(1)
        print(f"Examiner identity set to: {examiner_val}")
        return

    print(
        "Use --examiner <name> to set identity, --show to view config, --setup-password to set the signing passphrase."
    )
