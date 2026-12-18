"""Service management for the Valhuntir gateway.

Talks to the gateway's REST API to list, start, stop, and restart
backend services. Reads gateway URL and token from:
  1. CLI flags (--gateway, --token)
  2. Environment variables (VHIR_GATEWAY_URL, VHIR_GATEWAY_TOKEN)
  3. ~/.vhir/config.yaml (gateway_url, gateway_token)
  4. ~/.vhir/gateway.yaml (api_keys dict for token, gateway.port for URL)
  5. Fallback: http://127.0.0.1:4508
"""

from __future__ import annotations

import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path


def cmd_service(args, identity: dict) -> None:
    """Route to the appropriate service subcommand."""
    action = getattr(args, "service_action", None)
    if action == "status":
        _service_status(args)
    elif action in ("start", "stop", "restart"):
        _service_action(args, action)
    else:
        print("Usage: vhir service {status|start|stop|restart}", file=sys.stderr)
        sys.exit(1)


def _resolve_gateway(args) -> tuple[str, str | None, ssl.SSLContext | None]:
    """Resolve gateway URL, token, and SSL context.

    Resolution order: CLI flags > env vars > config.yaml / gateway.yaml > fallback.

    Returns:
        (url, token, ssl_context) tuple. Token and ssl_context may be None.
    """
    import os
    from urllib.parse import urlsplit

    from vhir_cli._net_pin import validate_endpoint_url
    from vhir_cli.gateway import (
        GatewayCertError,
        get_local_gateway_url,
        get_local_ssl_context,
        remote_ssl_context,
    )

    url = getattr(args, "gateway", None)
    token = getattr(args, "token", None)

    if not url:
        url = os.environ.get("VHIR_GATEWAY_URL")
    if not token:
        token = os.environ.get("VHIR_GATEWAY_TOKEN")

    gw_file = Path.home() / ".vhir" / "gateway.yaml"
    has_local_gw = gw_file.is_file()
    client_cfg = _load_config("config.yaml")
    cfg_url = client_cfg.get("gateway_url")

    if not url:
        if isinstance(cfg_url, str) and cfg_url.strip():
            url = cfg_url.strip()
        elif has_local_gw:
            url = get_local_gateway_url()
        else:
            url = get_local_gateway_url()

    # Read token from config files if not already set. When talking to a
    # config.yaml remote gateway_url, prefer config.yaml's gateway_token first.
    if not token:
        search_order = (
            ("config.yaml", "gateway.yaml")
            if isinstance(cfg_url, str) and cfg_url.strip()
            else ("gateway.yaml", "config.yaml")
        )
        for config_name in search_order:
            config = _load_config(config_name)
            if not config:
                continue
            api_keys = config.get("api_keys", {})
            if isinstance(api_keys, dict) and api_keys:
                token = str(next(iter(api_keys)))
            if not token:
                raw_tok = config.get("gateway_token")
                if isinstance(raw_tok, str) and raw_tok:
                    token = raw_tok
            if token:
                break

    url = url.rstrip("/")
    try:
        validate_endpoint_url(url)
    except ValueError as e:
        print(f"ERROR: Invalid gateway URL {url!r}: {e}", file=sys.stderr)
        sys.exit(1)

    ssl_ctx: ssl.SSLContext | None = None
    if url.startswith("https"):
        host = (urlsplit(url).hostname or "").lower()
        is_local = (
            has_local_gw
            and not (isinstance(cfg_url, str) and cfg_url.strip())
            and host in ("127.0.0.1", "::1", "localhost")
        )
        if is_local:
            ssl_ctx = get_local_ssl_context()
        else:
            try:
                ssl_ctx = remote_ssl_context(getattr(args, "ca_cert", None))
            except GatewayCertError as e:
                print(
                    f"ERROR: Could not load gateway TLS certificate: {e}",
                    file=sys.stderr,
                )
                sys.exit(1)

    if not token:
        print(
            "Warning: No gateway token found. Check ~/.vhir/gateway.yaml",
            file=sys.stderr,
        )
    return url, token if token else None, ssl_ctx


def _load_config(filename: str = "config.yaml") -> dict:
    """Load ~/.vhir/{filename}, returning empty dict on failure."""
    config_file = Path.home() / ".vhir" / filename
    if not config_file.is_file():
        return {}
    try:
        import yaml

        loaded = yaml.safe_load(config_file.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


class _NoServiceRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so Bearer tokens are never forwarded across origins."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refusing HTTP redirect ({code}) on authenticated gateway request",
            headers,  # type: ignore[arg-type]
            fp,  # type: ignore[arg-type]
        )


def _api_request(
    url: str,
    token: str | None,
    method: str = "GET",
    ssl_context: ssl.SSLContext | None = None,
) -> dict | None:
    """Make an HTTP request to the gateway API with optional auth.

    Never follows HTTP redirects or environment HTTP proxies so Bearer tokens
    cannot leak to third-party endpoints.
    """
    try:
        req = urllib.request.Request(url, method=method)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        # POST requests need Content-Length
        if method == "POST":
            req.add_header("Content-Length", "0")
        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _NoServiceRedirect(),
        ]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        opener = urllib.request.build_opener(*handlers)
        with opener.open(req, timeout=10) as resp:
            parsed = json.loads(resp.read())
            return parsed if isinstance(parsed, dict) else None
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            print(
                f"ERROR: Refusing HTTP {e.code} redirect from {url}",
                file=sys.stderr,
            )
            return None
        try:
            raw_err = e.read() if e.fp else b""
            body = json.loads(raw_err)
            if isinstance(body, dict):
                return body
        except Exception:
            pass
        print(f"ERROR: HTTP {e.code} from {url}", file=sys.stderr)
        return None
    except OSError as e:
        print(f"ERROR: Cannot reach gateway at {url}: {e}", file=sys.stderr)
        return None


def _service_status(args) -> None:
    """GET /api/v1/services and display as a table."""
    url, token, ssl_ctx = _resolve_gateway(args)
    data = _api_request(f"{url}/api/v1/services", token, ssl_context=ssl_ctx)
    if data is None:
        sys.exit(1)

    from vhir_cli.commands.client_setup import _lc_shown

    if "error" in data:  # the gateway's text, each control character escaped
        print(f"ERROR: {_lc_shown(str(data['error']))}", file=sys.stderr)
        sys.exit(1)

    services = data.get("services", [])
    if not services:
        print("No services found.")
        return

    print(f"{'Service':<25s} {'Status':<12s} {'Type':<10s} Health")
    print("-" * 60)
    for s in services:
        stype = s.get("type", "")
        health = s.get("health", {}).get("status", "")
        if s.get("started"):
            status = "running"
        else:
            status = "starting" if health == "starting" else "stopped"
        # the gateway's text, each control character escaped
        name, stype, health = (_lc_shown(str(v)) for v in (s["name"], stype, health))
        print(f"{name:<25s} {status:<12s} {stype:<10s} {health}")


_RESTART_NOTE = (
    "Note: a backend that was already loaded keeps the settings the gateway "
    "loaded at its start. To apply a gateway.yaml change to it, restart the "
    "gateway: systemctl --user restart vhir-gateway"
)
_RESTART_NOTE_WIN = (
    "Note: a backend that was already loaded keeps the settings the gateway "
    "loaded at its start. To apply a gateway.yaml change to it, restart the "
    "gateway service on the SIFT workstation."
)


def _valid_backend_segment(name: str) -> bool:
    import re

    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name))


def _restart_note() -> str:
    return _RESTART_NOTE_WIN if sys.platform == "win32" else _RESTART_NOTE


def _service_action(args, action: str) -> None:
    """POST /api/v1/services/{name}/{action}."""
    from vhir_cli.commands.client_setup import _lc_shown

    url, token, ssl_ctx = _resolve_gateway(args)
    name = getattr(args, "backend_name", None)

    if name:
        if not isinstance(name, str) or not _valid_backend_segment(name):
            print(
                f"ERROR: Invalid backend name {_lc_shown(str(name))!r}",
                file=sys.stderr,
            )
            sys.exit(1)
        # Single backend
        data = _api_request(
            f"{url}/api/v1/services/{name}/{action}",
            token,
            method="POST",
            ssl_context=ssl_ctx,
        )
        if data is None:
            sys.exit(1)
        if "error" in data:  # the gateway's text, each control character escaped
            print(f"ERROR: {_lc_shown(str(data['error']))}", file=sys.stderr)
            sys.exit(1)
        status = _lc_shown(str(data.get("status", "unknown")))
        print(f"{_lc_shown(str(name))}: {status}")
        if action == "restart":
            print(_restart_note())
    else:
        # All backends: fetch list, then operate on each
        svc_data = _api_request(f"{url}/api/v1/services", token, ssl_context=ssl_ctx)
        if svc_data is None:
            sys.exit(1)
        services = svc_data.get("services", [])
        if not services:
            print("No services found.")
            return
        import urllib.parse

        errors = 0
        for s in services:
            sname = str(s.get("name", ""))
            quoted_name = urllib.parse.quote(sname, safe="")
            data = _api_request(
                f"{url}/api/v1/services/{quoted_name}/{action}",
                token,
                method="POST",
                ssl_context=ssl_ctx,
            )
            shown = _lc_shown(sname)  # the gateway's text, escaped
            if data and "error" not in data:
                print(f"{shown}: {_lc_shown(str(data.get('status', 'unknown')))}")
            else:
                err = data.get("error", "unknown error") if data else "no response"
                print(f"{shown}: FAILED ({_lc_shown(str(err))})", file=sys.stderr)
                errors += 1
        if action == "restart" and errors < len(services):
            print(_restart_note())
        if errors:
            sys.exit(1)
