"""Open the Examiner Portal in a browser."""

from __future__ import annotations

import ipaddress
import sys
import webbrowser
from pathlib import Path

import yaml


def _open_url(args, identity: dict, path: str, label: str) -> None:
    """Open a gateway URL in the browser."""
    vhir_dir = Path.home() / ".vhir"
    config_path = vhir_dir / "gateway.yaml"
    client_cfg_path = vhir_dir / "config.yaml"
    token: str | None = None

    if config_path.is_file():
        try:
            config = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError) as e:
            print(f"Error: Cannot read gateway config: {e}", file=sys.stderr)
            sys.exit(1)

        gw = config.get("gateway", {})
        host = str(gw.get("host", "127.0.0.1"))
        port = gw.get("port", 4508)
        tls = gw.get("tls", {})
        scheme = "https" if tls.get("certfile") else "http"

        try:
            addr = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
        except ValueError:
            addr = None  # a name
        # a bind on all addresses opens that family's loopback, which the gateway
        # listens on (all IPv6 addresses, in any form, listen on IPv6 only)
        if addr is not None and addr.is_unspecified:
            host = "127.0.0.1" if addr.version == 4 else "::1"
        # an IPv6 address in brackets (RFC 3986), so its colons aren't read as the port's
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"

        base_url = f"{scheme}://{host}:{port}{path}"
        api_keys = config.get("api_keys", {})
        if isinstance(api_keys, dict) and api_keys:
            examiner = identity.get("examiner", "")
            unassigned: str | None = None
            for key, info in api_keys.items():
                if isinstance(info, dict):
                    owner = info.get("examiner")
                    if owner == examiner:
                        token = str(key)
                        break
                    if not owner and unassigned is None:
                        unassigned = str(key)
            if token is None and unassigned is not None:
                token = unassigned
    elif client_cfg_path.is_file():
        try:
            client_cfg = (
                yaml.safe_load(client_cfg_path.read_text(encoding="utf-8")) or {}
            )
        except (yaml.YAMLError, OSError) as e:
            print(f"Error: Cannot read client config: {e}", file=sys.stderr)
            sys.exit(1)
        gw_url = str(client_cfg.get("gateway_url", "") or "").rstrip("/")
        if not gw_url:
            print(
                "Error: No gateway_url found in ~/.vhir/config.yaml.\n"
                "Run `vhir join` or `vhir setup client` to configure the gateway.",
                file=sys.stderr,
            )
            sys.exit(1)
        base_url = f"{gw_url}{path}"
        raw_tok = client_cfg.get("gateway_token")
        if isinstance(raw_tok, str) and raw_tok:
            token = raw_tok
    else:
        print(
            "Error: Gateway config not found (~/.vhir/gateway.yaml or ~/.vhir/config.yaml).\n"
            "Run `vhir setup client` or `vhir join` to configure the gateway.",
            file=sys.stderr,
        )
        sys.exit(1)

    no_token = bool(getattr(args, "no_token", False))
    use_token = bool(token and not no_token)
    # Never print raw bearer token on stdout (terminal scrollback / screen-share leak)
    shown_url = f"{base_url}#token=***REDACTED***" if use_token else base_url
    print(f"{label}: {shown_url}")

    browser_target = base_url
    if use_token and token is not None:
        import html
        import json

        from vhir_cli import atomic_io

        target_url = f"{base_url}#token={token}"
        redirect_html = (
            "<!doctype html><meta charset='utf-8'>"
            "<meta name='referrer' content='no-referrer'>"
            "<title>Opening Examiner Portal...</title>"
            f"<script>window.location.replace({json.dumps(target_url)});</script>"
            f"<noscript><a href='{html.escape(target_url, quote=True)}'>Open Portal</a></noscript>\n"
        )
        redirect_file = vhir_dir / ".portal-open.html"
        try:
            vhir_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_io.atomic_write_text(redirect_file, redirect_html, mode=0o600)
            browser_target = redirect_file.resolve().as_uri()
        except (OSError, ValueError):
            browser_target = base_url

    try:
        webbrowser.open(browser_target)
    except Exception:
        print("Could not open browser. Use the URL above.", file=sys.stderr)


def cmd_portal(args, identity: dict) -> None:
    """Open the Examiner Portal."""
    _open_url(args, identity, "/portal/", "Examiner Portal")


def cmd_dashboard(args, identity: dict) -> None:
    """The legacy dashboard is retired: say so, and open the Portal."""
    print("The legacy dashboard is retired; use `vhir portal`.")
    cmd_portal(args, identity)
