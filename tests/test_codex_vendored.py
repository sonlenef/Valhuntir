"""The Codex files vendored in data/codex are upstream's bytes, unmodified:
LICENSE, NOTICE and codex-rs/models-manager/prompt.md at rust-v0.178.0
(1009efd55b938f3e7c7e04d2ca19e4e54b2d389d)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

import vhir_cli

CODEX = Path(vhir_cli.__file__).parent / "data" / "codex"
UPSTREAM_0178 = {
    "LICENSE": "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc",
    "NOTICE": "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915",
    "prompt.md": "ac8ae107a0d72fe3476b430afb161ea4e67da2e446d778aefc44828160559807",
}
UPSTREAM_0158 = UPSTREAM_0178


@pytest.mark.parametrize("name", sorted(UPSTREAM_0178))
def test_vendored_file_is_upstream_bytes(name):
    digest = hashlib.sha256((CODEX / name).read_bytes()).hexdigest()
    assert digest == UPSTREAM_0178[name]
