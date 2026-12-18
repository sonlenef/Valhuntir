"""Valhuntir CLI entry point.

Human-only actions that the LLM orchestrator cannot bypass:
- approve/reject findings and timeline events (/dev/tty + password)
- evidence management (lock/unlock)
- forensic command execution with audit
- analyst identity configuration
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import argcomplete

from vhir_cli import __version__, cases
from vhir_cli.case_io import CaseError
from vhir_cli.commands.approve import cmd_approve, cmd_attest_peer
from vhir_cli.commands.audit_cmd import cmd_audit
from vhir_cli.commands.backup import cmd_backup, cmd_restore
from vhir_cli.commands.config import cmd_config, cmd_enrol
from vhir_cli.commands.dashboard import cmd_dashboard, cmd_portal
from vhir_cli.commands.evidence import (
    cmd_evidence,
    cmd_lock_evidence,
    cmd_register_evidence,
    cmd_unlock_evidence,
)
from vhir_cli.commands.execute import cmd_exec
from vhir_cli.commands.join import cmd_join
from vhir_cli.commands.migrate import cmd_migrate
from vhir_cli.commands.reject import cmd_reject
from vhir_cli.commands.report import cmd_report
from vhir_cli.commands.review import cmd_review
from vhir_cli.commands.service import cmd_service
from vhir_cli.commands.setup import cmd_setup
from vhir_cli.commands.sync import cmd_export, cmd_merge
from vhir_cli.commands.todo import cmd_todo
from vhir_cli.commands.update import cmd_update
from vhir_cli.identity import get_examiner_identity, warn_if_unconfigured


def _command(argv: list[str]) -> str:
    """The subcommand named on the command line, skipping root options."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--case":
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            return a
    return ""


class _Parser(argparse.ArgumentParser):
    """`vhir review` reports a usage error with exit 5, so that it can't read
    as a verification failure (exit 2); other commands keep argparse's 2."""

    def error(self, message: str):
        if _command(sys.argv[1:]) == "review":
            self.print_usage(sys.stderr)
            self.exit(5, f"{self.prog}: error: {message}\n")
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="vhir",
        description="Valhuntir — forensic investigation CLI",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--case", help="Case ID (overrides active case)")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # backup
    p_backup = sub.add_parser(
        "backup",
        help="Back up case data",
        epilog="Exit 1 (PARTIAL) when a part asked for, such as the OpenSearch indices, "
        "couldn't be included; the files backup is kept and valid without it.",
    )
    p_backup.add_argument("destination", nargs="?", help="Backup destination directory")
    p_backup.add_argument(
        "--case", default=argparse.SUPPRESS, help="Case ID (default: active case)"
    )
    p_backup.add_argument("--include-evidence", action="store_true")
    p_backup.add_argument("--include-extractions", action="store_true")
    p_backup.add_argument(
        "--all",
        action="store_true",
        help="Include evidence + extractions + OpenSearch (if available)",
    )
    p_backup.add_argument("--include-opensearch", action="store_true")
    p_backup.add_argument(
        "--skip-unreadable",
        action="store_true",
        help=(
            "Leave out paths that can't be read, found or followed, files that "
            "aren't regular (a named pipe, socket or device) and a case-root "
            "backup-manifest.json or .backup-in-progress; list them in the "
            "manifest. Without it, any of these stops the backup"
        ),
    )
    p_backup.add_argument(
        "--verify", metavar="BACKUP_PATH", help="Verify backup integrity"
    )

    # restore
    p_restore = sub.add_parser(
        "restore",
        help="Restore a case from backup",
        epilog="Nothing outside the case folder is written until every file has "
        "verified. Exit 1 (PARTIAL) when the files verified but a later step (the 0.6 "
        "records, the indices) failed: the folder keeps its .restore-in-progress "
        "marker, and a restore into it is refused; restore to another folder, or "
        "remove it and restore again.",
    )
    p_restore.add_argument("backup_path", help="Path to backup directory")
    p_restore.add_argument(
        "--skip-opensearch", action="store_true", help="Skip OpenSearch index restore"
    )
    p_restore.add_argument(
        "--skip-ledger",
        action="store_true",
        help="Skip restoring the case's 0.6 approval records to this box",
    )
    p_restore.add_argument(
        "--target",
        metavar="DIR",
        help="Folder to restore the case into, instead of being asked "
        "(required without a terminal)",
    )

    # approve
    p_approve = sub.add_parser(
        "approve", help="Approve staged findings/timeline events"
    )
    p_approve.add_argument(
        "ids",
        nargs="*",
        help="Finding/event IDs to approve (omit for interactive review)",
    )
    p_approve.add_argument(
        "--examiner", dest="examiner_override", help="Override examiner identity"
    )
    p_approve.add_argument(
        "--analyst", dest="examiner_override", help="(deprecated, use --examiner)"
    )
    p_approve.add_argument(
        "--note", help="Add examiner note when approving specific IDs"
    )
    p_approve.add_argument(
        "--edit", action="store_true", help="Open in $EDITOR before approving"
    )
    p_approve.add_argument("--interpretation", help="Override interpretation field")
    p_approve.add_argument(
        "--by", help="Filter items by creator examiner (interactive mode)"
    )
    p_approve.add_argument(
        "--findings-only", action="store_true", help="Review only findings"
    )
    p_approve.add_argument(
        "--timeline-only", action="store_true", help="Review only timeline events"
    )
    p_approve.add_argument(
        "--review",
        action="store_true",
        help="Apply pending Examiner Portal reviews from pending-reviews.json",
    )
    p_approve.add_argument(
        "--reattest",
        action="store_true",
        help="Sign a fresh approval of APPROVED items with no signed line (IDs or --all)",
    )
    p_approve.add_argument(
        "--all", action="store_true", help="With --reattest: every item it applies to"
    )
    p_approve.add_argument(
        "--show-signed",
        action="store_true",
        help="Also print each item's full signed view",
    )
    p_approve.add_argument(
        "--full-hash",
        action="store_true",
        help="Re-hash all cited evidence files bypassing stat cache",
    )
    p_approve.add_argument(
        "--tsa-url",
        default=None,
        help="RFC 3161 Time-Stamp Authority HTTP(S) URL",
    )
    p_approve.add_argument(
        "--tsa-ca-cert",
        default=None,
        help="Custom CA PEM bundle for RFC 3161 TSA verification",
    )
    p_approve.add_argument(
        "--anchor-out",
        default=None,
        help="Write detached offline/RFC 3161 head-anchor receipt JSON to PATH",
    )

    # attest-peer
    p_attest = sub.add_parser(
        "attest-peer",
        help="Co-sign already-approved items as a peer-reviewing examiner",
    )
    p_attest.add_argument(
        "ids",
        nargs="*",
        help="APPROVED item IDs to co-sign as peer reviewer",
    )
    p_attest.add_argument(
        "--case", default=argparse.SUPPRESS, help="Case ID (default: active case)"
    )
    p_attest.add_argument(
        "--item",
        action="append",
        help="APPROVED item ID to co-sign (repeatable)",
    )
    p_attest.add_argument(
        "--all",
        action="store_true",
        help="Co-sign all eligible APPROVED items signed by other examiners",
    )
    p_attest.add_argument(
        "--reason",
        default="",
        help="Peer review attestation note",
    )
    p_attest.add_argument(
        "--examiner", dest="examiner_override", help="Override examiner identity"
    )
    p_attest.add_argument(
        "--analyst", dest="examiner_override", help="(deprecated, use --examiner)"
    )
    p_attest.add_argument(
        "--show-signed",
        action="store_true",
        help="Also print each item's full signed view",
    )
    p_attest.add_argument(
        "--full-hash",
        action="store_true",
        help="Re-hash all cited evidence files bypassing stat cache",
    )
    p_attest.add_argument(
        "--tsa-url",
        default=None,
        help="RFC 3161 Time-Stamp Authority HTTP(S) URL",
    )
    p_attest.add_argument(
        "--tsa-ca-cert",
        default=None,
        help="Custom CA PEM bundle for RFC 3161 TSA verification",
    )
    p_attest.add_argument(
        "--anchor-out",
        default=None,
        help="Write detached offline/RFC 3161 head-anchor receipt JSON to PATH",
    )

    # reject
    p_reject = sub.add_parser("reject", help="Reject staged findings/timeline events")
    p_reject.add_argument("ids", nargs="*", help="Finding/event IDs to reject")
    p_reject.add_argument(
        "--reason", default="", help="Reason for rejection (optional)"
    )
    p_reject.add_argument(
        "--review",
        action="store_true",
        help="Interactive review: walk through DRAFT items",
    )
    p_reject.add_argument(
        "--examiner", dest="examiner_override", help="Override examiner identity"
    )
    p_reject.add_argument(
        "--show-signed",
        action="store_true",
        help="Also print each item's full signed view",
    )
    p_reject.add_argument(
        "--analyst", dest="examiner_override", help="(deprecated, use --examiner)"
    )
    p_reject.add_argument(
        "--full-hash",
        action="store_true",
        help="Re-hash all cited evidence files bypassing stat cache",
    )
    p_reject.add_argument(
        "--tsa-url",
        default=None,
        help="RFC 3161 Time-Stamp Authority HTTP(S) URL",
    )
    p_reject.add_argument(
        "--tsa-ca-cert",
        default=None,
        help="Custom CA PEM bundle for RFC 3161 TSA verification",
    )
    p_reject.add_argument(
        "--anchor-out",
        default=None,
        help="Write detached offline/RFC 3161 head-anchor receipt JSON to PATH",
    )

    # case (init, activate, close, migrate)
    p_case = sub.add_parser("case", help="Case management")
    case_sub = p_case.add_subparsers(dest="case_action", help="Case actions")

    p_case_init = case_sub.add_parser("init", help="Initialize a new case")
    p_case_init.add_argument("name", nargs="?", default=None, help="Case name")
    p_case_init.add_argument(
        "--case-id", default=None, help="Override auto-generated case ID"
    )
    p_case_init.add_argument("--description", default="", help="Case description")
    p_case_init.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_activate = case_sub.add_parser(
        "activate", help="Set active case for session"
    )
    p_case_activate.add_argument("case_id", help="Case ID to activate")
    p_case_activate.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_new_id = case_sub.add_parser(
        "new-identity", help="Give a copied case its own identity"
    )
    p_case_new_id.add_argument("case_id", help="Case ID of the copy")
    p_case_new_id.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_close = case_sub.add_parser("close", help="Close a case")
    p_case_close.add_argument("case_id", help="Case ID to close")
    p_case_close.add_argument("--summary", default="", help="Closing summary")
    p_case_close.add_argument(
        "--full-hash",
        action="store_true",
        help="Verify case and re-hash all registered evidence files before closing",
    )
    p_case_close.add_argument(
        "--tsa-url",
        default=None,
        help="RFC 3161 Time-Stamp Authority HTTP(S) URL",
    )
    p_case_close.add_argument(
        "--tsa-ca-cert",
        default=None,
        help="Custom CA PEM bundle for RFC 3161 TSA verification",
    )
    p_case_close.add_argument(
        "--anchor-out",
        default=None,
        help="Write detached offline/RFC 3161 head-anchor receipt JSON to PATH",
    )

    case_sub.add_parser("list", help="List available cases")
    case_sub.add_parser("status", help="Show active case summary")

    p_case_reopen = case_sub.add_parser("reopen", help="Reopen a closed case")
    p_case_reopen.add_argument("case_id", help="Case ID to reopen")

    p_case_migrate = case_sub.add_parser(
        "migrate", help="Migrate case from examiners/ to flat layout"
    )
    p_case_migrate.add_argument("--examiner", help="Primary examiner slug")
    p_case_migrate.add_argument(
        "--import-all", action="store_true", help="Re-ID and merge all examiners' data"
    )

    p_case_prune = case_sub.add_parser(
        "prune-ingest-manifests",
        help="Remove ingest manifests from evidence registry (clean up pollution)",
    )
    p_case_prune.add_argument(
        "case_id",
        nargs="?",
        default=None,
        help="Case ID to prune (default: active case)",
    )

    # review
    p_review = sub.add_parser("review", help="Review case status and audit trail")
    p_review.add_argument("--audit", action="store_true", help="Show audit log")
    p_review.add_argument(
        "--evidence", action="store_true", help="Show evidence integrity"
    )
    p_review.add_argument(
        "--findings", action="store_true", help="Show findings summary table"
    )
    p_review.add_argument(
        "--detail",
        action="store_true",
        help="Show full detail (with --findings or --timeline)",
    )
    p_review.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Verify every signed decision; no passphrase needed."
            " Exit 0: every approved item verifies, with no failure; 2: a failure;"
            " 3: no failure, but at least one item reads UNANCHORED; 5: a usage error"
        ),
    )
    p_review.add_argument(
        "--mine",
        action="store_true",
        help="With --verify, show only your items (the exit code covers the case)",
    )
    p_review.add_argument(
        "--expect-key",
        action="append",
        metavar="NAME=SHA256:<fingerprint>[:FROM-TO]",
        help="With --verify, a key you recorded off this machine (repeatable)",
    )
    p_review.add_argument(
        "--expect-head",
        action="append",
        metavar="[CHAIN@]SEQ:HASH",
        help="With --verify, a ledger head you recorded off this machine (repeatable)",
    )
    p_review.add_argument(
        "--ledger",
        action="append",
        metavar="PATH",
        help="With --verify, read this chain copy instead of the box's and the case's",
    )
    p_review.add_argument(
        "--tsa-ca-cert",
        default=None,
        metavar="PEM",
        help=(
            "With --verify, the TSA CA bundle RFC 3161 anchors are checked against "
            "(default: timestamping.ca_bundle in ~/.vhir/config.yaml)"
        ),
    )
    p_review.add_argument(
        "--iocs",
        action="store_true",
        help="IOC records grouped by status, then values no record holds",
    )
    p_review.add_argument(
        "--timeline", action="store_true", help="Show timeline events"
    )
    p_review.add_argument("--todos", action="store_true", help="Show TODO items")
    p_review.add_argument(
        "--withdrawn",
        action="store_true",
        help="Show candidate findings withdrawn after challenge, with the evidence",
    )
    p_review.add_argument(
        "--open", action="store_true", help="Show only open TODOs (with --todos)"
    )
    p_review.add_argument("--status", help="Filter by status (DRAFT/APPROVED/REJECTED)")
    p_review.add_argument(
        "--start", help="Start date filter (ISO format, e.g. 2026-01-01)"
    )
    p_review.add_argument(
        "--end",
        help="End date filter (ISO format, e.g. 2026-12-31; a date alone includes "
        "that whole day, UTC)",
    )
    p_review.add_argument("--type", help="Filter by event type (with --timeline)")
    p_review.add_argument("--limit", type=int, default=50, help="Limit entries shown")
    p_review.add_argument(
        "--full-hash",
        action="store_true",
        help="With --verify, re-hash all registered evidence files bypassing stat cache",
    )

    # exec
    p_exec = sub.add_parser("exec", help="Execute forensic command with audit trail")
    p_exec.add_argument(
        "--purpose",
        required=True,
        help="Why this command is being run (must appear BEFORE '--')",
    )
    p_exec.add_argument(
        "--sandbox",
        action="store_true",
        help="Run command inside kernel sandbox (bwrap / Landlock LSM); fails closed if unavailable",
    )
    p_exec.add_argument(
        "--allow-unsandboxed",
        action="store_true",
        help="With --sandbox, permit fallback execution when no kernel sandbox backend is available",
    )
    p_exec.add_argument(
        "cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)"
    )

    # lock-evidence / unlock-evidence
    sub.add_parser(
        "lock-evidence", help="Set evidence files and folders read-only (444/555)"
    )
    sub.add_parser("unlock-evidence", help="Unlock evidence directory for new files")

    # register-evidence
    p_reg = sub.add_parser(
        "register-evidence", help="Register evidence file (SHA-256 hash)"
    )
    p_reg.add_argument("path", help="Path to evidence file")
    p_reg.add_argument("--description", default="", help="Description of evidence")

    # todo
    p_todo = sub.add_parser("todo", help="Manage investigation TODOs")
    todo_sub = p_todo.add_subparsers(dest="todo_action", help="TODO actions")
    p_todo.add_argument(
        "--all", action="store_true", help="Show all TODOs including completed"
    )
    p_todo.add_argument("--assignee", default="", help="Filter by assignee")

    p_todo_add = todo_sub.add_parser("add", help="Add a new TODO")
    p_todo_add.add_argument("description", help="TODO description")
    p_todo_add.add_argument("--assignee", default="", help="Assign to analyst")
    p_todo_add.add_argument(
        "--priority", choices=["high", "medium", "low"], default="medium"
    )
    p_todo_add.add_argument(
        "--finding", action="append", help="Related finding ID (repeatable)"
    )

    p_todo_complete = todo_sub.add_parser("complete", help="Mark TODO as completed")
    p_todo_complete.add_argument("todo_id", help="TODO ID")

    p_todo_update = todo_sub.add_parser("update", help="Update a TODO")
    p_todo_update.add_argument("todo_id", help="TODO ID")
    p_todo_update.add_argument("--note", help="Add a note")
    p_todo_update.add_argument("--assignee", help="Reassign")
    p_todo_update.add_argument(
        "--priority", choices=["high", "medium", "low"], help="Change priority"
    )

    # join (top-level command for remote machines)
    p_join = sub.add_parser("join", help="Join a SIFT gateway from a remote machine")
    p_join.add_argument(
        "--sift",
        required=True,
        help="SIFT gateway address (e.g., 10.0.0.5 or 10.0.0.5:4508)",
    )
    p_join.add_argument(
        "--code", required=True, help="Join code from 'vhir setup join-code'"
    )
    p_join.add_argument(
        "--wintools", action="store_true", help="This is a wintools machine"
    )
    p_join.add_argument("--ca-cert", help="Path to CA certificate for TLS verification")
    p_join.add_argument(
        "--cert-sha256",
        dest="cert_sha256",
        default=None,
        help="Pinned SHA-256 fingerprint of gateway TLS leaf certificate",
    )
    p_join.add_argument(
        "--insecure",
        action="store_true",
        default=False,
        help="Disable TLS certificate verification (lab/testing only)",
    )
    p_join.add_argument(
        "--skip-setup", action="store_true", help="Skip client config generation"
    )
    p_join.add_argument(
        "--name",
        help="Examiner name to join as (default: this machine's host name, "
        "normalised); lower-case letters, digits and hyphens, at most 20",
    )

    # setup
    p_setup = sub.add_parser("setup", help="Configure LLM client and test connectivity")
    setup_sub = p_setup.add_subparsers(dest="setup_action")
    setup_sub.add_parser("test", help="Test connectivity to all detected MCP servers")

    p_client = setup_sub.add_parser(
        "client", help="Configure LLM client for Valhuntir endpoints"
    )
    client_arg = p_client.add_argument(
        "--client",
        choices=[
            "claude-code",
            "claude-desktop",
            "librechat",
            "other",
            "codex",
            "open-webui",
        ],
        metavar="{claude-code,codex,librechat}",
        help="Target LLM client (claude-code, codex, librechat)",
    )
    client_arg.completer = argcomplete.completers.ChoicesCompleter(  # type: ignore[attr-defined]
        ("claude-code", "codex", "librechat")
    )
    p_client.add_argument(
        "--sift", help="SIFT gateway URL (e.g., http://127.0.0.1:4508)"
    )
    p_client.add_argument(
        "--windows", help="Windows wintools-mcp endpoint (e.g., 192.168.1.20:4624)"
    )
    p_client.add_argument("--windows-token", help="Windows wintools-mcp bearer token")
    p_client.add_argument(
        "--remnux",
        nargs="?",
        const="",
        help="REMnux endpoint (e.g., 192.168.1.30:3000)",
    )
    p_client.add_argument("--remnux-token", help="REMnux bearer token")
    p_client.add_argument(
        "--add-remnux",
        nargs="?",
        const="",
        help="Add/update only the remnux-mcp entry in existing config",
    )
    p_client.add_argument("--examiner", help="Examiner identity")
    p_client.add_argument(
        "--no-mslearn", action="store_true", help="Exclude Microsoft Learn MCP"
    )
    p_client.add_argument(
        "-y", "--yes", action="store_true", help="Accept defaults, no prompts"
    )
    p_client.add_argument(
        "--ask-user-files",
        action="store_true",
        help="With -y, still ask (on a terminal) before changing your own "
        "Claude settings, rules or commands",
    )
    p_client.add_argument(
        "--remote",
        action="store_true",
        help="Remote setup mode (gateway on another host)",
    )
    p_client.add_argument(  # deploys failIfUnavailable: false, after a typed phrase
        "--allow-unsandboxed", action="store_true", help=argparse.SUPPRESS
    )
    p_client.add_argument("--token", help="Bearer token for gateway authentication")
    p_client.add_argument(
        "--ca-cert",
        default=None,
        help="Path to gateway CA certificate PEM for remote TLS verification",
    )
    p_client.add_argument(
        "--cert-sha256",
        default=None,
        help="Pinned SHA-256 fingerprint of remote gateway TLS leaf certificate",
    )
    p_client.add_argument(
        "--provider-url", help="Codex only: an open-weight server's /v1 URL"
    )
    p_client.add_argument(
        "--model",
        action="append",
        help="Codex only: a model the server serves (repeatable; the first is used)",
    )
    p_client.add_argument(
        "--model-context-window",
        action="append",
        metavar="MODEL=TOKENS",
        help="Codex only: a model's context window, when the server gives none",
    )
    p_client.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove Valhuntir forensic controls",
    )

    p_join_code = setup_sub.add_parser(
        "join-code", help="Generate a join code for remote machines"
    )
    p_join_code.add_argument("--expires", type=int, help="Expiry in hours (default: 2)")
    p_join_code.add_argument(
        "--revoke",
        action="store_true",
        help="End every unused join code, and do nothing else",
    )
    p_join_code.add_argument(
        "--name",
        help="Bind the code to this examiner name: the join gets that name and "
        "ends its earlier gateway tokens (for re-joining under one's own name)",
    )

    setup_sub.add_parser(
        "hayabusa",
        help="Install the current Hayabusa release into ~/.local (no sudo); "
        "the current SIFT release doesn't include Hayabusa",
    )

    # export
    p_export = sub.add_parser(
        "export",
        help="Export case data as bundle JSON, CASE/UCO 1.5.0 JSON-LD, or STIX 2.1",
    )
    p_export.add_argument("output", nargs="?", default=None, help="Output file path")
    p_export.add_argument(
        "--case", default=argparse.SUPPRESS, help="Case ID (default: active case)"
    )
    p_export.add_argument(
        "--file", required=False, default=None, help="Output file path"
    )
    p_export.add_argument(
        "--since",
        default="",
        help="Only export records modified after this ISO timestamp",
    )
    p_export.add_argument(
        "--format",
        choices=["bundle", "case-uco", "stix21"],
        default="bundle",
        help="Export format: bundle (default), case-uco, or stix21",
    )
    p_export.add_argument(
        "--include-verifier",
        action="store_true",
        help="Write standalone zero-dependency vhir-verify.py beside output file",
    )
    p_export.add_argument(
        "--tlp",
        choices=["clear", "green", "amber", "amber+strict", "red"],
        default="amber+strict",
        help="TLPv2 marking level for STIX 2.1 exports",
    )
    p_export.add_argument(
        "--include-private",
        action="store_true",
        help="Include RFC 1918 private IPs in STIX 2.1 exports",
    )

    # merge
    p_merge = sub.add_parser(
        "merge", help="Merge incoming JSON into local findings + timeline"
    )
    p_merge.add_argument("--file", required=True, help="Input file path")

    # config
    p_config = sub.add_parser("config", help="Configure Valhuntir settings")
    p_config.add_argument("--examiner", help="Set examiner identity")
    p_config.add_argument(
        "--analyst", dest="examiner", help="(deprecated, use --examiner)"
    )
    p_config.add_argument(
        "--show", action="store_true", help="Show current configuration"
    )
    p_config.add_argument(
        "--setup-password",
        action="store_true",
        help="Set up a passphrase and signing key (refused if one exists)",
    )
    p_config.add_argument(
        "--reset-password",
        action="store_true",
        help="Change the passphrase (requires the current one); the key is unchanged",
    )
    p_config.add_argument(
        "--forgot-password",
        action="store_true",
        help="Make a new signing key under a new passphrase; the old key is retired",
    )
    p_config.add_argument(
        "--upgrade-key",
        action="store_true",
        help="Make the signing key for a 0.6 passphrase (prints the fingerprint if done)",
    )
    p_config.add_argument(
        "--confirm-key",
        action="store_true",
        help="Confirm a key restored from a backup as yours (on a terminal only: "
        "its full fingerprint, then your passphrase)",
    )

    # enrol
    p_enrol = sub.add_parser(
        "enrol", help="Set up or change another examiner's signing credential, by name"
    )
    p_enrol.add_argument(
        "--name", required=True, help="Examiner name (as in the portal)"
    )
    enrol_mode = p_enrol.add_mutually_exclusive_group()
    enrol_mode.add_argument(
        "--reset", action="store_true", help="Change the passphrase"
    )
    enrol_mode.add_argument(
        "--forgot", action="store_true", help="Make a new signing key"
    )
    enrol_mode.add_argument(
        "--upgrade", action="store_true", help="Upgrade a 0.6 passphrase"
    )

    # report
    p_report = sub.add_parser("report", help="Generate case reports")
    p_report.add_argument("--full", action="store_true", help="Full case report (JSON)")
    p_report.add_argument(
        "--executive-summary", action="store_true", help="Executive summary"
    )
    p_report.add_argument(
        "--timeline",
        dest="report_timeline",
        action="store_true",
        help="Timeline report",
    )
    p_report.add_argument(
        "--from", dest="from_date", help="Start date filter (ISO format)"
    )
    p_report.add_argument(
        "--to",
        dest="to_date",
        help="End date filter (ISO format; a date alone includes that whole day, UTC)",
    )
    p_report.add_argument(
        "--ioc", action="store_true", help="IOC report: the approved IOC records"
    )
    p_report.add_argument(
        "--findings", dest="report_findings", help="Finding IDs (comma-separated)"
    )
    p_report.add_argument(
        "--status-brief", action="store_true", help="Quick status counts"
    )
    p_report.add_argument(
        "--save", help="Save output to file (relative paths use case_dir/reports/)"
    )

    # evidence (subcommand group)
    p_evidence = sub.add_parser("evidence", help="Evidence management")
    evidence_sub = p_evidence.add_subparsers(
        dest="evidence_action", help="Evidence actions"
    )

    p_ev_register = evidence_sub.add_parser(
        "register", help="Register evidence file (SHA-256 hash)"
    )
    p_ev_register.add_argument("path", help="Path to evidence file")
    p_ev_register.add_argument(
        "--description", default="", help="Description of evidence"
    )
    p_ev_register.add_argument(
        "--force-reregister",
        action="store_true",
        help="Re-register a file whose hash changed (keeps the prior hash)",
    )

    evidence_sub.add_parser("list", help="List registered evidence files")

    evidence_sub.add_parser(
        "verify", help="Re-hash registered evidence, report modifications"
    )

    p_ev_log = evidence_sub.add_parser("log", help="Show evidence access log")
    p_ev_log.add_argument("--path", dest="path_filter", help="Filter by path substring")

    evidence_sub.add_parser("lock", help="Set evidence directory to read-only")
    evidence_sub.add_parser("unlock", help="Unlock evidence directory for new files")

    # audit
    p_audit = sub.add_parser("audit", help="View audit trail")
    audit_sub = p_audit.add_subparsers(dest="audit_action", help="Audit actions")

    p_audit_log = audit_sub.add_parser("log", help="Show audit log entries")
    p_audit_log.add_argument(
        "--limit", type=int, default=50, help="Limit entries shown"
    )
    p_audit_log.add_argument("--mcp", help="Filter by MCP name")
    p_audit_log.add_argument("--tool", help="Filter by tool name")

    audit_sub.add_parser("summary", help="Audit summary: counts per MCP and tool")

    # service
    p_service = sub.add_parser("service", help="Manage gateway backend services")
    p_service.add_argument("--gateway", help="Gateway URL (overrides config)")
    p_service.add_argument("--token", help="Bearer token (overrides config)")
    service_sub = p_service.add_subparsers(dest="service_action")

    service_sub.add_parser("status", help="Show status of all backend services")

    p_svc_start = service_sub.add_parser("start", help="Start a backend service")
    p_svc_start.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to start (omit for all)",
    )

    p_svc_stop = service_sub.add_parser("stop", help="Stop a backend service")
    p_svc_stop.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to stop (omit for all)",
    )

    p_svc_restart = service_sub.add_parser("restart", help="Restart a backend service")
    p_svc_restart.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to restart (omit for all)",
    )

    # update
    p_update = sub.add_parser("update", help="Pull latest code and redeploy")
    p_update.add_argument(
        "--check",
        action="store_true",
        help="Check for updates without applying",
    )
    p_update.add_argument(
        "--no-restart",
        action="store_true",
        help="Skip gateway restart",
    )
    torch_build = p_update.add_mutually_exclusive_group()
    torch_build.add_argument(
        "--cpu",
        action="store_true",
        help="Install CPU PyTorch for knowledge search (~0.7 GB)",
    )
    torch_build.add_argument(
        "--gpu",
        action="store_true",
        help="Install GPU (CUDA) PyTorch for knowledge search (~5.4 GB)",
    )
    # Set by update itself, when it runs Steps 4.5-9 from the code it pulled
    p_update.add_argument("--after-pull", default=None, help=argparse.SUPPRESS)

    # portal / dashboard
    sub.add_parser("portal", help="Open the Examiner Portal in your browser")
    sub.add_parser(
        "dashboard", help="Retired: opens the Examiner Portal (use `vhir portal`)"
    )

    # Plugin discovery — external packages register subcommands without
    # shadowing built-in commands.
    from importlib.metadata import entry_points

    core_choices = dict(sub.choices)
    registered = set(core_choices.keys())
    for ep in entry_points(group="vhir.plugins"):
        try:
            register_fn = ep.load()
            if callable(register_fn):
                register_fn(sub, registered)
            for name, core_parser in core_choices.items():
                sub.choices[name] = core_parser
            registered.update(sub.choices.keys())
        except Exception as e:
            print(f"Warning: failed to load plugin {ep.name}: {e}", file=sys.stderr)

    return parser


def _warn_if_update_incomplete() -> None:
    """Warn when the installed code is newer than the last update that ran to
    the end (an older vhir update ran its own steps after pulling this code),
    or when the last update is pending: then its recorded reason and fix too."""
    import json

    vhir = Path.home() / ".vhir"
    try:
        manifest = json.loads((vhir / "manifest.json").read_text())
    except (OSError, ValueError):
        return
    if not isinstance(manifest, dict):
        return
    try:
        state = json.loads((vhir / "update-state.json").read_text())
    except (OSError, ValueError):
        state = None
    installed_at = str(manifest.get("installed_at", ""))
    if not isinstance(state, dict) or str(state.get("completed_at", "")) < installed_at:
        state = None  # setup-sift.sh ran since
    git = manifest.get("git")
    commit = git.get("vhir", "") if isinstance(git, dict) else ""
    detail = []
    run = "Run: vhir update"
    old = sys.version_info[:2] < (3, 11) or sys.version_info.releaselevel != "final"
    if old:  # vhir update refuses this environment: only setup-sift.sh moves it
        import platform

        from vhir_cli.commands.update import _setup_rerun

        # this is the new code on the old Python: the gateway starts its
        # backends on that Python, as needed, with no restart
        run = (
            f"Valhuntir's environment runs Python {platform.python_version()};"
            " this release needs a released Python 3.11 or later. Stop using"
            " Valhuntir until setup-sift.sh has run: its tools would start the new"
            " code on the old Python. Don't restart the gateway or reboot meanwhile."
            f" Run: {_setup_rerun(manifest)}"
        )
    if state is not None:
        pending = state.get("status") == "pending"  # the gateway check didn't pass
        if pending:
            from vhir_cli.display import one_line

            detail = [one_line(state[k]) for k in ("reason", "fix") if state.get(k)]
        stale = (
            pending
            or state.get("version") != __version__
            or state.get("vhir_commit") != commit
        )
        line = f"Your update to {__version__} didn't finish."
        # only vhir update clears the record: say so unless the fix already does
        if old or not (pending and "vhir update" in str(state.get("fix") or "")):
            line += f" {run}"
    else:
        # No record that counts: an updater before 0.6.4.1 wrote updated_at
        # and no record. (Every updater 0.6.0-0.6.4 writes updated_at.)
        stale = "updated_at" in manifest
        line = f"Your update to {__version__} has one step left. {run}"
    if stale:
        bar = "=" * 72
        body = "\n".join(f"  {text}" for text in [line, *detail])
        print(f"{bar}\n{body}\n{bar}", file=sys.stderr)


def _warn_if_unrecorded() -> None:
    """Tell the examiner how many actions were recorded outside any case
    since the last case activation (never stops the command)."""
    from vhir_cli.no_case_audit import notice

    try:
        text = notice()
    except Exception:  # a status line never costs the command
        return
    if text:
        bar = "=" * 72
        print(f"{bar}\n  {text}\n{bar}", file=sys.stderr)


def main() -> None:
    parser = build_parser()
    argcomplete.autocomplete(parser)
    args = parser.parse_args()

    _warn_if_unrecorded()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    # config is skipped too: setup-sift.sh runs `vhir config` mid-install,
    # before it rewrites the manifest, so the check would fire during a setup.
    if args.command not in ("update", "config"):
        _warn_if_update_incomplete()

    # Identity check on every command
    flag_override = getattr(args, "examiner_override", None)
    identity = get_examiner_identity(flag_override)
    warn_if_unconfigured(identity)

    dispatch = {
        "backup": cmd_backup,
        "restore": cmd_restore,
        "approve": cmd_approve,
        "attest-peer": cmd_attest_peer,
        "reject": cmd_reject,
        "review": cmd_review,
        "exec": cmd_exec,
        "lock-evidence": cmd_lock_evidence,
        "unlock-evidence": cmd_unlock_evidence,
        "register-evidence": cmd_register_evidence,
        "config": cmd_config,
        "enrol": cmd_enrol,
        "todo": cmd_todo,
        "setup": cmd_setup,
        "export": cmd_export,
        "merge": cmd_merge,
        "case": _cmd_case,
        "report": cmd_report,
        "evidence": cmd_evidence,
        "audit": cmd_audit,
        "service": cmd_service,
        "join": cmd_join,
        "update": cmd_update,
        "portal": cmd_portal,
        "dashboard": cmd_dashboard,
    }

    handler = dispatch.get(args.command)
    if handler:
        from vhir_cli.ledger import LockDirMissing

        try:
            handler(args, identity)
        except (CaseError, LockDirMissing) as e:  # one line, never a traceback
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        except PermissionError as e:
            from vhir_cli import credentials

            if not credentials.on_signing_folders(e.filename):
                raise
            print(  # never a traceback
                credentials.signing_folders_problem() or credentials.FINISH_UPDATE,
                file=sys.stderr,
            )
            sys.exit(1)
    elif hasattr(args, "func"):
        try:
            args.func(args, identity)
        except SystemExit:
            raise
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)


def _cmd_case(args, identity: dict) -> None:
    """Handle case subcommands."""
    action = getattr(args, "case_action", None)
    if action == "init":
        _case_init(args, identity)
    elif action == "activate":
        _case_activate(args, identity)
    elif action == "new-identity":
        _case_new_identity(args)
    elif action == "close":
        _case_close(args, identity)
    elif action == "reopen":
        _case_reopen(args, identity)
    elif action == "migrate":
        cmd_migrate(args, identity)
    elif action == "prune-ingest-manifests":
        from vhir_cli.commands.prune_manifests import cmd_prune_ingest_manifests

        cmd_prune_ingest_manifests(args, identity)
    elif action == "status":
        _case_status(args, identity)
    elif action == "list":
        _case_list(args, identity)
    else:
        print(
            "Usage: vhir case {init|activate|new-identity|close|reopen|status|list|migrate|prune-ingest-manifests}",
            file=sys.stderr,
        )
        sys.exit(1)


HOST_LIST_HINT = cases.HOST_LIST_HINT
_case_status_data = cases.case_status_data
_case_status = cases.case_status
_case_list_data = cases.case_list_data
_case_list = cases.case_list
_open_case_folders = cases.open_case_folders
_set_case_wintools_permissions = cases.set_case_wintools_permissions
_wintools_configured = cases.wintools_configured
_gateway_has_wintools = cases.gateway_has_wintools
_case_activate_data = cases.case_activate_data
_case_new_identity = cases.case_new_identity


def _case_init_data(
    name: str,
    examiner: str,
    description: str = "",
    cases_dir: Path | str | None = None,
    case_id: str | None = None,
) -> dict:
    """Forward case creation to `vhir_cli.cases.case_init_data` using `main.Path`."""
    return cases.case_init_data(
        name=name,
        examiner=examiner,
        description=description,
        cases_dir=cases_dir,
        case_id=case_id,
        path_cls=Path,
    )


def _share_active_case(case_dir: Path, case_id: str) -> None:
    """Move the wintools share to the case just made active, and tell wintools."""
    try:
        from vhir_cli.commands.join import (
            _repoint_samba_share,
            notify_wintools_case_activated,
            samba_include_check,
        )

        kind, text = samba_include_check()
        if kind == "warn":
            print(f"WARNING: {text}", file=sys.stderr)
        warning = _set_case_wintools_permissions(case_dir)
        _repoint_samba_share(case_dir)
        notify_wintools_case_activated(case_id)
        if warning:
            print(f"  WARNING: {warning}")
    except Exception as e:
        print(f"Warning: wintools share update failed: {e}", file=sys.stderr)


def _clear_case_wintools_share(
    case_dir: Path,
    cases_dir: Path,
    case_id: str,
    current: str,
    current_id: str,
    was_active: bool,
) -> None:
    """Clear the Samba share when closing the case that currently holds it."""
    import os
    import shlex

    import yaml

    try:
        from vhir_cli.commands.join import (
            _repoint_samba_share,
            notify_wintools_case_deactivated,
            share_targets,
        )

        samba = yaml.safe_load(
            (Path.home() / ".vhir" / "samba.yaml").read_text(encoding="utf-8")
        )
        here = os.path.realpath(case_dir)
        if was_active or any(os.path.realpath(t) == here for t in share_targets(samba)):
            _repoint_samba_share(None)
            if was_active or not current:
                notify_wintools_case_deactivated()
            else:
                again = ["vhir", "case", "activate", current_id]
                where = os.path.dirname(current) if os.path.isabs(current) else ""
                if where and os.path.realpath(where) != os.path.realpath(cases_dir):
                    again += ["--cases-dir", where]
                print(f"To share it with Windows again, run: {shlex.join(again)}")
    except Exception as e:
        print(f"Warning: failed to clear wintools share: {e}", file=sys.stderr)


def _case_init(args, identity: dict) -> None:
    """CLI wrapper — creates case and prints summary."""
    cases.case_init(
        args,
        identity,
        init_data_fn=_case_init_data,
        wintools_configured_fn=_wintools_configured,
        gateway_has_wintools_fn=_gateway_has_wintools,
        share_active_case_fn=_share_active_case,
    )


def _case_activate(args, identity: dict) -> None:
    """CLI wrapper — activates case and prints confirmation."""
    cases.case_activate(
        args,
        identity,
        activate_data_fn=_case_activate_data,
        wintools_configured_fn=_wintools_configured,
        share_active_case_fn=_share_active_case,
    )


def _case_close(args, identity: dict) -> None:
    """CLI wrapper — closes case, writes copies/anchors, and updates share."""
    cases.case_close(
        args,
        identity,
        wintools_configured_fn=_wintools_configured,
        clear_share_fn=_clear_case_wintools_share,
    )


def _case_reopen(args, identity: dict) -> None:
    """CLI wrapper — reopens closed case and updates share."""
    cases.case_reopen(
        args,
        identity,
        wintools_configured_fn=_wintools_configured,
        share_active_case_fn=_share_active_case,
    )


if __name__ == "__main__":
    main()
