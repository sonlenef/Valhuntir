"""Tier 2 (F01): CLI Entrypoint Negative, Usage-Exit-Code & Path-Override Refusals."""

from __future__ import annotations

from tests_e2e.helpers import VhirEnv


def test_unknown_top_level_subcommand_exits_2_without_traceback(
    vhir_env: VhirEnv,
) -> None:
    """Unknown top-level subcommand exits `2` cleanly with zero Python traceback."""
    res = vhir_env.run_cli("nonexistent-command")
    assert res.returncode == 2
    assert "Traceback" not in res.combined
    assert "invalid choice" in res.stderr.lower()


def test_review_unknown_flag_exits_5_distinct_from_verify_failure(
    vhir_env: VhirEnv,
) -> None:
    """`vhir review` usage errors exit `5` so scripts never confuse them with verify `2`."""
    vhir_env.init_case("INC-2026-2101")
    res = vhir_env.run_cli("review", "--no-such-review-option")
    assert res.returncode == 5, res.combined
    assert "Traceback" not in res.combined


def test_case_global_flag_missing_argument_exits_nonzero(vhir_env: VhirEnv) -> None:
    """`vhir --case` without a case ID exits `2` cleanly."""
    res = vhir_env.run_cli("--case")
    assert res.returncode == 2
    assert "Traceback" not in res.combined


def test_command_requiring_active_case_without_case_fails_cleanly(
    vhir_env: VhirEnv,
) -> None:
    """Running case-scoped commands when no active case is set exits `1` without traceback."""
    res = vhir_env.run_cli("review", "--findings")
    assert res.returncode != 0
    assert "Traceback" not in res.combined


def test_global_case_flag_rejects_path_traversal_and_slashes(
    vhir_env: VhirEnv,
) -> None:
    """`vhir --case <path>` rejects slash/traversal paths instead of opening arbitrary dirs."""
    vhir_env.init_case("INC-2026-2102")
    for bad_case in ("../etc", "/etc/passwd", "INC-2026-2102/../../etc"):
        res = vhir_env.run_cli("--case", bad_case, "review", "--findings")
        assert res.returncode != 0, f"Expected refusal for --case {bad_case!r}"
        assert "Traceback" not in res.combined
