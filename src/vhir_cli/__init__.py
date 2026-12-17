"""Valhuntir CLI: human-in-the-loop forensic investigation management."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("vhir-cli")
except PackageNotFoundError:
    __version__ = "0.6.6.3"
