"""setup-client-macos.sh takes a gateway token of 1 to 256 characters.

macOS's regcomp refuses a repeat count over 255 (RE_DUP_MAX), so a pattern with
one never matches there. GNU's takes up to 32767, so running the script on Linux
can't show it: the counts are read from the script's text too."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "setup-client-macos.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")
RE_DUP_MAX = 255


def test_no_repeat_count_is_over_what_macos_takes():
    bounds = re.findall(r"(?<!\$)\{(\d+)(?:,(\d*))?\}", TEXT)
    assert bounds
    assert [b for b in bounds if any(n and int(n) > RE_DUP_MAX for n in b)] == []


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not installed")
@pytest.mark.parametrize(
    "token, taken",
    [
        ("a", True),
        ("vhir_gw_0123.ab:c-d", True),
        ("a" * 255, True),
        ("a" * 256, True),
        ("a" * 257, False),
        ("a b", False),
        ("a;b", False),
        ("a\nb", False),
        ("", False),
    ],
    ids=["one", "usual", "255", "256", "257", "space", "semicolon", "newline", "empty"],
)
def test_the_token_check_takes_1_to_256_plain_characters(token, taken):
    check = re.findall(r'^if (\[\[ -z "\$GATEWAY_TOKEN" .*); then$', TEXT, re.M)
    assert len(check) == 1, check
    run = subprocess.run(
        [
            "bash",
            "-c",
            f"set -euo pipefail\nif {check[0]}; then echo no; else echo ok; fi",
        ],
        env={"GATEWAY_TOKEN": token, "JOIN_RESPONSE": "{}", "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert (run.stdout.strip(), run.stderr) == ("ok" if taken else "no", "")
