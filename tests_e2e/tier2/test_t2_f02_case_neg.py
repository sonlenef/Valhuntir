"""Tier 2 (F02): Case Lifecycle Negative, Dot-Segment `SEC-11` & Non-TTY Refusals."""

from __future__ import annotations

import yaml

from tests_e2e.helpers import VhirEnv


def test_case_activate_rejects_single_dot_and_dotdot_case_ids(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case activate .` (`M-MED-08` / `SEC-11`) and `..` are rejected cleanly."""
    vhir_env.init_case("INC-2026-2201")
    active_file = vhir_env.home_dir / ".vhir" / "active_case"
    before = active_file.read_text(encoding="utf-8")

    for bad_id in (".", "..", "../cases", ".hidden"):
        res = vhir_env.run_cli("case", "activate", bad_id)
        assert res.returncode != 0, f"`case activate {bad_id!r}` should be refused"
        assert "Traceback" not in res.combined

    assert active_file.read_text(encoding="utf-8") == before


def test_case_init_rejects_invalid_and_traversal_case_ids(vhir_env: VhirEnv) -> None:
    """`vhir case init --case-id` refuses traversal, single-char, and leading-hyphen IDs."""
    for bad_id in (".", "..", "../escape", "a/b", "-bad-start", "x"):
        res = vhir_env.run_cli("case", "init", "Bad Case", "--case-id", bad_id)
        assert res.returncode != 0, f"`case init --case-id {bad_id!r}` must fail"
        assert "Traceback" not in res.combined


def test_case_init_rejects_duplicate_existing_case_directory(
    vhir_env: VhirEnv,
) -> None:
    """Re-running `vhir case init` on an existing `case_id` refuses without overwriting."""
    case_dir = vhir_env.init_case("INC-2026-2203", name="Original Investigation")
    orig_meta = (case_dir / "CASE.yaml").read_bytes()

    dup = vhir_env.run_cli(
        "case", "init", "Attacker Overwrite", "--case-id", "INC-2026-2203"
    )
    assert dup.returncode != 0
    assert (case_dir / "CASE.yaml").read_bytes() == orig_meta


def test_case_init_without_name_and_no_tty_exits_nonzero(vhir_env: VhirEnv) -> None:
    """`vhir case init` with no case name in a non-interactive shell exits `1`."""
    res = vhir_env.run_cli("case", "init")
    assert res.returncode != 0
    assert "case name required" in res.stderr.lower()


def test_case_close_without_terminal_eof_refuses_and_keeps_case_open(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case close` without terminal confirmation (`DEVNULL` EOF) refuses to close."""
    case_dir = vhir_env.init_case("INC-2026-2205")
    res = vhir_env.run_cli("case", "close", "INC-2026-2205")
    assert res.returncode != 0
    meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert meta["status"] == "open"


def test_case_reopen_nonexistent_case_exits_nonzero(vhir_env: VhirEnv) -> None:
    """`vhir case reopen` on a nonexistent `case_id` exits `1` cleanly."""
    res = vhir_env.run_cli("case", "reopen", "INC-2026-9999")
    assert res.returncode != 0
    assert "Case not found" in res.stderr
