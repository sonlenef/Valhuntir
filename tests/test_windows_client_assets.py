"""The Windows client fetches the same sift-mcp files the Linux client does.

sift-mcp moved claude-code/'s files into shared/ and full/; the Linux and macOS
scripts followed, the Windows one kept four old paths, which return 404, so a
Windows client never got CLAUDE.md, the discipline files or the audit hook.
Each script's map of destination file name -> sift-mcp path must match.
"""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def linux_assets(text: str) -> dict[str, str]:
    """fetch_sift_asset "<path>" "<dest>": dest's file name -> path.
    The skills, fetched as skills/MANIFEST lists them, aren't fixed files, and
    the Codex section's files are Codex's."""
    text = re.sub(r"# ---- Codex:.*?(?=# ---- Phase 6)", "", text, flags=re.S)
    out: dict[str, str] = {}
    for path, dest in re.findall(r'fetch_sift_asset\s+"([^"]+)"\s+"([^"]+)"', text):
        if path.startswith("skills/") or "$" in path:
            continue
        out[dest.rsplit("/", 1)[-1]] = path
    for loop_var, items_str, rel_prefix in re.findall(
        r"for\s+(\w+)\s+in\s+([^;]+);\s*do.*?fetch_sift_asset\s+\"([^\"]+)/\$\1\"",
        text,
        flags=re.S,
    ):
        _ = loop_var
        for item in items_str.split():
            out[item] = f"{rel_prefix}/{item}"
    return out


def windows_assets(text: str) -> dict[str, str]:
    """@{ Name = "<dest>"; Rel = "<path>"; ... }: name -> path."""
    return dict(re.findall(r'@\{\s*Name\s*=\s*"([^"]+)";\s*Rel\s*=\s*"([^"]+)"', text))


def test_the_windows_client_fetches_what_the_linux_client_fetches():
    linux = linux_assets((ROOT / "setup-client-linux.sh").read_text())
    windows = windows_assets((ROOT / "setup-client-windows.ps1").read_text())
    assert len(linux) == 8, (
        linux
    )  # CLAUDE, AGENTS, FORENSIC_DISCIPLINE, skeptic, 2 hooks, 2 sidecars
    assert windows == linux
