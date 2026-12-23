"""`vhir update` and the AppArmor profile for bwrap.

The profile lets /usr/bin/bwrap create user namespaces without restriction,
and Ubuntu's stock `bwrap-userns-restrict` profile is turned off for it: a
host-wide change. It used to be made with no question, also on boxes where
bwrap already worked (the probe demanded a nested user namespace, which only
Codex needs), with the stock profile unloaded before the new one was written
and every return code ignored.
"""

from __future__ import annotations

import shutil
import types
from pathlib import Path

import pytest

from vhir_cli import human_steps
from vhir_cli.commands import update


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    apparmor = tmp_path / "apparmor.d"
    apparmor.mkdir()
    stock = apparmor / "bwrap-userns-restrict"
    stock.write_text("profile bwrap /usr/bin/bwrap flags=(unconfined) {}\n")
    monkeypatch.setattr(update, "_BWRAP_PROFILE_PATH", apparmor / "bwrap")
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda exe, *_a, **_k: f"/usr/bin/{exe}")
    human_steps._steps = []
    state = types.SimpleNamespace(
        apparmor=apparmor,
        stock=stock,
        target=apparmor / "zz-vhir-bwrap",
        disable_link=apparmor / "disable" / "bwrap-userns-restrict",
        cmds=[],
        fail=set(),
        probes={"basic": False, "nested": False},
        asked=[],
    )

    def probe(*, nested: bool = True) -> bool:
        return state.probes["nested" if nested else "basic"]

    def fake_run(cmd, **kw):
        cmd = list(cmd)
        if cmd[:2] == ["sysctl", "-n"]:
            return types.SimpleNamespace(returncode=0, stdout="1\n", stderr="")
        state.cmds.append(cmd)
        if any(" ".join(cmd).startswith(f) for f in state.fail):
            return types.SimpleNamespace(returncode=1, stdout="", stderr="boom")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(update, "_bwrap_probe_ok", probe)
    monkeypatch.setattr(update.subprocess, "run", fake_run)
    yield state
    human_steps._steps = None


def _answer(monkeypatch, state, *, terminal: bool, yes: bool) -> None:
    def may_ask(offer, subject, shown, taken="", flag_yes=False):
        state.asked.append(subject)
        if not terminal:
            human_steps.add(f"Not asked (no terminal): {offer}. {taken}")
        return terminal

    monkeypatch.setattr(update, "_may_ask", may_ask)
    monkeypatch.setattr(update, "_confirm", lambda *_a, **_k: yes)


def test_nothing_changes_when_bwrap_works_for_the_installed_clients(
    box, monkeypatch
) -> None:
    _answer(monkeypatch, box, terminal=True, yes=True)
    box.probes = {"basic": True, "nested": False}
    update._ensure_bwrap_profile(["claude-code"])
    assert box.cmds == [] and box.asked == []


def test_codex_alone_needs_nested_namespaces(box, monkeypatch) -> None:
    _answer(monkeypatch, box, terminal=True, yes=False)
    box.probes = {"basic": True, "nested": False}
    update._ensure_bwrap_profile(["claude-code", "codex"])
    assert box.asked == [[str(box.target), "nested"]]
    assert box.cmds == []  # declined: nothing is run


def test_without_a_terminal_nothing_is_changed_and_the_step_is_named(
    box, monkeypatch, capsys
) -> None:
    _answer(monkeypatch, box, terminal=False, yes=True)
    update._ensure_bwrap_profile(["claude-code"])
    assert box.cmds == []
    out = capsys.readouterr().out
    assert "any program on this machine" in out
    assert "bwrap-userns-restrict" in out
    assert any("apparmor_parser -rTW" in s for s in human_steps._steps)


def test_a_yes_installs_ours_first_then_sets_the_stock_profile_aside(
    box, monkeypatch, capsys
) -> None:
    _answer(monkeypatch, box, terminal=True, yes=True)
    box.probes = {"basic": False, "nested": False}

    def loaded(*, nested: bool = True) -> bool:
        return any(c[-1] == str(box.target) and "-rTW" in c for c in box.cmds)

    monkeypatch.setattr(update, "_bwrap_probe_ok", lambda **k: loaded(**k))
    update._ensure_bwrap_profile(["claude-code"])

    joined = [" ".join(c) for c in box.cmds]
    install = next(i for i, c in enumerate(box.cmds) if c[:2] == ["sudo", "install"]
                   and c[-1] == str(box.target))  # fmt: skip
    link = next(i for i, j in enumerate(joined) if " ln -s " in j)
    unload = joined.index(f"sudo apparmor_parser -R {box.stock}")
    load = joined.index(f"sudo apparmor_parser -rTW {box.target}")
    assert install < link < unload < load
    assert box.cmds[install][2:8] == ["-m", "0644", "-o", "root", "-g", "root"]
    assert not any(c[:2] == ["sudo", "tee"] for c in box.cmds)
    assert "sandbox working" in capsys.readouterr().out


def test_a_failed_load_restores_the_stock_profile_and_removes_ours(
    box, monkeypatch, capsys
) -> None:
    _answer(monkeypatch, box, terminal=True, yes=True)
    box.fail = {f"sudo apparmor_parser -rTW {box.target}"}
    update._ensure_bwrap_profile(["claude-code"])

    joined = [" ".join(c) for c in box.cmds]
    load = joined.index(f"sudo apparmor_parser -rTW {box.target}")
    after = joined[load + 1 :]
    assert after.index(f"sudo rm -f -- {box.disable_link}") < after.index(
        f"sudo apparmor_parser -r {box.stock}"
    )
    assert f"sudo rm -f -- {box.target}" in after
    assert "undone" in capsys.readouterr().out


def test_a_failed_install_changes_nothing_else(box, monkeypatch) -> None:
    _answer(monkeypatch, box, terminal=True, yes=True)
    box.fail = {"sudo install -m 0644"}
    update._ensure_bwrap_profile(["claude-code"])
    assert not any("ln" in c or "apparmor_parser" in c for c in box.cmds)


def test_only_vhirs_own_legacy_profile_is_moved_aside(box, monkeypatch) -> None:
    _answer(monkeypatch, box, terminal=True, yes=True)
    legacy = box.apparmor / "bwrap"
    legacy.write_text(
        "# someone else's bwrap profile\nprofile bwrap /usr/bin/bwrap {}\n"
    )
    update._ensure_bwrap_profile(["claude-code"])
    assert not any(str(legacy) in c for c in box.cmds)

    box.cmds.clear()
    box.target.unlink(missing_ok=True)
    legacy.write_text(update._BWRAP_PROFILE_CONTENT)
    update._ensure_bwrap_profile(["claude-code"])
    joined = [" ".join(c) for c in box.cmds]
    assert f"sudo mv -f -- {legacy} {legacy}.vhir-old" in joined
    assert f"sudo rm -f -- {legacy}.vhir-old" in joined
