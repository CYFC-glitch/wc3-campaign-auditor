"""Static gameplay-logic and GameCache lineage auditors for Warcraft III maps and campaigns."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__version__ = "0.1.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "MPQ": (".mpq_reader", "MPQ"),
    "ArchiveReader": (".archive_io", "ArchiveReader"),
    "find_mpq_offset": (".archive_io", "find_mpq_offset"),
    "parse_wts": (".archive_io", "parse_wts"),
    "resolve_trigstr": (".archive_io", "resolve_trigstr"),
    "detect_mpq_offset": (".gameplay_logic_audit", "detect_mpq_offset"),
    "audit_map_jass": (".gameplay_logic_audit", "audit_map_jass"),
    "audit_w3n": (".gameplay_logic_audit", "audit_w3n"),
    "analyze_gamecache_lineage": (".gamecache_lineage", "analyze_gamecache_lineage"),
    "render_markdown_report": (".gamecache_lineage", "render_markdown_report"),
}

__all__ = ["__version__", *_LAZY_EXPORTS.keys()]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = import_module(mod_name, __name__)
    return getattr(mod, attr_name)
