# -*- coding: utf-8 -*-
"""WC3 Campaign GameCache Lineage & Engineering Audit Tool (wc3_gamecache_lineage.py).

Generic, zero-hardcoding static analyzer for ANY Warcraft III campaign archive (.w3n).
Extracts all GameCache API calls (Native & BJ), tracks MissionKey/Key lineage across all
embedded maps, decodes udg_* variable writers/consumers and rawcodes via merged W3Q/W3A/
W3U/W3T/WTS object tables, detects engineering anomalies with exact line-level evidence,
and emits:
  1. ``gamecache_lineage.json``
  2. ``gamecache_lineage_report.md`` (Chinese report with Mermaid MissionKey flow diagram)

Strictly read-only on source .w3n archives. Never launches WC3 or deploys files.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys
from typing import Any

from .archive_io import (
    ArchiveReader,
    parse_w3f,
    parse_wc3_obj_table,
    parse_wts,
    read_map_script,
    resolve_trigstr,
    sha256_file,
)

LINEAGE_SCHEMA_VERSION = "1.0"

# ---------------- Generic JASS Regexes (Zero Campaign Hardcoding) ----------------
RE_FUNC_START = re.compile(
    r"^\s*(?:constant\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s+takes\s+(.*?)\s+returns\s+([A-Za-z0-9_]+)\s*$"
)
RE_FUNC_END = re.compile(r"^\s*endfunction\s*$")
RE_SET_LHS = re.compile(r"^\s*set\s+([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*=\s*(.+)$")
RE_LOCAL_LHS = re.compile(r"^\s*local\s+[A-Za-z0-9_]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
RE_LAST_RESTORED_BIND = re.compile(
    r"^\s*set\s+([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*=\s*(?:GetLastRestoredUnitBJ\s*\(\s*\)|bj_lastLoadedUnit)\s*$"
)
RE_NEXT_LEVEL = re.compile(r'\bSetNextLevel(?:BJ)?\s*\(\s*"([^"]+)"', re.IGNORECASE)
RE_UDG_IDENT = re.compile(r"\b(udg_[A-Za-z0-9_]+)\b")
RE_RAWCODE = re.compile(r"'([A-Za-z0-9_]{4})'")
RE_COLOR_CODE = re.compile(r"\|c[0-9A-Fa-f]{8}|\|r|\|n")
RE_STRING_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')

# Broad detector for unmatched_gc_lines verification
RE_BROAD_GC_LINE = re.compile(
    r"(?:GameCache|Stored|RestoreUnit|Store(?:Integer|Real|Boolean|String|Unit)|Flush(?:GameCache|Stored)|SyncStored)"
)
RE_USER_TRIG_GC_TOKEN = re.compile(r"\b(?:InitTrig|Trig|gg_trg)_[A-Za-z0-9_]*GameCache[A-Za-z0-9_]*\b")
RE_NONCALL_GC_IDENT = re.compile(
    r"\b(?:udg_[A-Za-z0-9_]*|(?:Has|Get|Store|Restore|Flush|Sync)Stored[A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:GameCache|Stored)[A-Za-z0-9_]*)\b(?!\s*\()"
)
RE_GAMECACHE_DECL = re.compile(
    r"^\s*(?:(?:constant\s+)?(?:local\s+)?gamecache\b|globals\b|endglobals\b|function\b.*\btakes\b.*\bgamecache\b|function\b.*\breturns\s+gamecache\b)"
)

# All WC3 Native & BJ GameCache API calls
GC_CALL_NAMES: tuple[str, ...] = (
    # Init / Reload / Save
    "InitGameCacheBJ",
    "InitGameCache",
    "ReloadGameCachesFromDisk",
    "SaveGameCacheBJ",
    "SaveGameCache",
    # Store (BJ before Native for clarity; regex uses word boundaries anyway)
    "StoreIntegerBJ",
    "StoreRealBJ",
    "StoreBooleanBJ",
    "StoreStringBJ",
    "StoreUnitBJ",
    "StoreInteger",
    "StoreReal",
    "StoreBoolean",
    "StoreString",
    "StoreUnit",
    # GetStored
    "GetStoredIntegerBJ",
    "GetStoredRealBJ",
    "GetStoredBooleanBJ",
    "GetStoredStringBJ",
    "GetStoredUnitBJ",
    "GetStoredInteger",
    "GetStoredReal",
    "GetStoredBoolean",
    "GetStoredString",
    "GetStoredUnit",
    # RestoreUnit
    "RestoreUnitLocFacingAngleBJ",
    "RestoreUnitLocFacingPointBJ",
    "RestoreUnit",
    # HaveStored
    "HaveStoredValueBJ",
    "HaveStoredIntegerBJ",
    "HaveStoredRealBJ",
    "HaveStoredBooleanBJ",
    "HaveStoredStringBJ",
    "HaveStoredUnitBJ",
    "HaveStoredInteger",
    "HaveStoredReal",
    "HaveStoredBoolean",
    "HaveStoredString",
    "HaveStoredUnit",
    "HaveStoredValue",
    # Flush
    "FlushGameCacheBJ",
    "FlushGameCache",
    "FlushStoredMissionBJ",
    "FlushStoredMission",
    "FlushStoredIntegerBJ",
    "FlushStoredRealBJ",
    "FlushStoredBooleanBJ",
    "FlushStoredStringBJ",
    "FlushStoredUnitBJ",
    "FlushStoredInteger",
    "FlushStoredReal",
    "FlushStoredBoolean",
    "FlushStoredString",
    "FlushStoredUnit",
    # Sync
    "SyncStoredIntegerBJ",
    "SyncStoredRealBJ",
    "SyncStoredBooleanBJ",
    "SyncStoredStringBJ",
    "SyncStoredUnitBJ",
    "SyncStoredInteger",
    "SyncStoredReal",
    "SyncStoredBoolean",
    "SyncStoredString",
    "SyncStoredUnit",
    # Auxiliary GC helpers
    "GetLastCreatedGameCacheBJ",
    "GetLastRestoredUnitBJ",
)
RE_GC_CALL = re.compile(r"\b(" + "|".join(GC_CALL_NAMES) + r")\s*\(")

# Downstream consumer APIs for semantic decoding
CONSUMER_API_RE = re.compile(
    r"\b("
    r"SetPlayerTechResearchedSwap|SetPlayerTechResearched|AddPlayerTechResearched|"
    r"SetPlayerTechMaxAllowedSwap|SetPlayerTechMaxAllowed|"
    r"UnitAddAbility|UnitRemoveAbility|SetUnitAbilityLevel|SetUnitAbilityLevelSwapped|IncUnitAbilityLevel|"
    r"SetHeroAgi|SetHeroStr|SetHeroInt|ModifyHeroStat|SetHeroLevel|SetHeroLevelBJ|"
    r"SetPlayerStateBJ|SetPlayerState|AdjustPlayerStateBJ|AdjustPlayerStateSimpleBJ|"
    r"CreateUnit|CreateUnitAtLoc|CreateNUnitsAtLoc|CreateNUnitsAtLocFacingLocBJ|"
    r"UnitAddItemById|UnitAddItemByIdSwapped|CreateItem|CreateItemLoc|"
    r"SetUnitOwner|SetUnitMoveSpeed|SetUnitState|SetUnitLifePercentBJ|"
    r"StartCampaignAI|EnableTrigger|DisableTrigger|TriggerExecute|"
    r"DisplayTextToForce|DisplayTimedTextToForce|DisplayTextToPlayer|"
    r"QuestSetCompleted|QuestSetCompletedBJ|CreateQuestBJ|QuestMessageBJ|"
    r"TransmissionFromUnitWithNameBJ|TransmissionFromUnitTypeWithNameBJ|"
    r"DialogAddButtonBJ|DialogSetMessageBJ|DialogDisplayBJ|"
    r"SetGameDifficulty|SetPlayerHandicapBJ|SetPlayerHandicapXPBJ|"
    r"RemoveUnit|KillUnit|ShowUnit|ShowUnitHide|ShowUnitShow|"
    r"SetUnitInvulnerable|PauseUnitBJ|AddSpecialEffectTargetUnitBJ"
    r")\s*\("
)

EVENT_API_RE = re.compile(
    r"\b(TriggerRegister[A-Za-z0-9_]+)\s*\("
)
EVENT_CONST_RE = re.compile(r"\b(EVENT_[A-Z0-9_]+)\b")

# Common WC3 built-in rawcode fallback (only used when not overridden in w3u/w3a/w3t/w3q)
BUILTIN_RAWCODE_HINTS: dict[str, str] = {
    "Hpal": "圣骑士(暴雪原生)",
    "Hamg": "大法师(暴雪原生)",
    "Hmkg": "山丘之王(暴雪原生)",
    "Hblm": "血魔法师(暴雪原生)",
    "Hart": "阿尔萨斯(暴雪原生)",
    "Harf": "阿尔萨斯·霜之哀伤(暴雪原生)",
    "Hjai": "吉安娜(暴雪原生)",
    "Hmbr": "穆拉丁(暴雪原生)",
    "Huth": "乌瑟尔(暴雪原生)",
    "Udea": "死亡骑士(暴雪原生)",
    "Othr": "萨尔(暴雪原生)",
    "Ogrh": "格罗姆(暴雪原生)",
    "Ocbh": "凯恩(暴雪原生)",
}


def _clean_text(s: Any, max_len: int = 120) -> str:
    txt = RE_COLOR_CODE.sub(" ", str(s or "")).replace("\r", " ").replace("\n", " ")
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:max_len]


def _resolve(s: Any, wts: dict[int, str], fallback_wts: dict[int, str] | None = None) -> str:
    txt = str(s or "")
    if "TRIGSTR_" in txt:
        if wts:
            txt, _ = resolve_trigstr(txt, wts)
        if "TRIGSTR_" in txt and fallback_wts:
            txt, _ = resolve_trigstr(txt, fallback_wts)
    return txt


def _strip_jass_comment(line: str) -> str:
    """Strip // comment outside string literals."""
    in_str = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                return line[:idx]
    return line


def _extract_balanced_args(text: str, open_paren_idx: int) -> tuple[list[str], int]:
    """Extract top-level comma-separated args starting at '(' index.

    Returns ``(args_list, close_paren_idx)`` where ``close_paren_idx`` is -1 if unbalanced.
    """
    depth = 0
    in_str = False
    esc = False
    args: list[str] = []
    cur_start = open_paren_idx + 1
    for i in range(open_paren_idx, len(text)):
        ch = text[i]
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                seg = text[cur_start:i].strip()
                if seg or args:
                    args.append(seg)
                return args, i
        elif ch == "," and depth == 1:
            args.append(text[cur_start:i].strip())
            cur_start = i + 1
    return args, -1


def _unquote_jass_string(expr: str) -> tuple[str | None, bool]:
    """Return (string_value, is_literal). If expr is not a pure string literal, returns (None, False)."""
    e = expr.strip()
    if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
        # Ensure there's no unescaped quote inside (e.g., "a" + "b")
        inner = e[1:-1]
        in_esc = False
        for ch in inner:
            if in_esc:
                in_esc = False
                continue
            if ch == "\\":
                in_esc = True
            elif ch == '"':
                return None, False
        return inner, True
    return None, False


def _extract_simple_var(expr: str) -> str | None:
    e = expr.strip()
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?", e):
        if e in ("true", "false", "null"):
            return None
        return e
    return None


def _detect_enclosing_call(code: str, call_start: int) -> str | None:
    """Find the outermost enclosing function call or statement keyword wrapping call_start."""
    prefix = code[:call_start]
    # Walk backwards tracking paren depth to find enclosing call name
    depth = 0
    in_str = False
    outer_calls: list[str] = []
    i = len(prefix) - 1
    while i >= 0:
        ch = prefix[i]
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == ")":
                depth += 1
            elif ch == "(":
                if depth > 0:
                    depth -= 1
                else:
                    # Capture identifier right before '('
                    j = i - 1
                    while j >= 0 and prefix[j].isspace():
                        j -= 1
                    end = j + 1
                    while j >= 0 and (prefix[j].isalnum() or prefix[j] == "_"):
                        j -= 1
                    ident = prefix[j + 1 : end]
                    if ident:
                        outer_calls.append(ident)
        i -= 1
    if outer_calls:
        return outer_calls[-1]
    st = code.lstrip()
    for kw in ("if", "elseif", "return", "set", "local", "call"):
        if re.match(rf"^{kw}\b", st):
            return kw
    return None


def _parse_obj_table_names(
    raw: bytes | None,
    has_level: bool,
    kind: str,
    wts: dict[int, str],
    fallback_wts: dict[int, str] | None = None,
) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    if not raw:
        return out
    try:
        entries = parse_wc3_obj_table(raw, has_level=has_level)
    except Exception:
        return out
    name_fields = {
        "upgrade": ("gnam", "gtip"),
        "ability": ("anam", "atip"),
        "unit": ("unam", "upro", "utip"),
        "item": ("unam", "utip"),
    }.get(kind, ("unam", "anam", "gnam", "utip"))
    allowed_fields = set(name_fields)
    for obj in entries:
        oid = obj.get("object_id") or obj.get("new_id") or obj.get("orig_id")
        if not oid:
            continue
        fields: dict[str, str] = {}
        for mod in obj.get("mods", []):
            fid = mod.get("field_id")
            val = mod.get("value")
            if not fid or fid not in allowed_fields or not isinstance(val, str):
                continue
            if fid not in fields or mod.get("level", 0) in (0, 1):
                fields[fid] = _clean_text(_resolve(val, wts, fallback_wts), 80)
        best_name = ""
        for nf in name_fields:
            if fields.get(nf):
                best_name = fields[nf]
                break
        orig_id = str(obj.get("orig_id", oid))
        if not best_name and orig_id in BUILTIN_RAWCODE_HINTS:
            best_name = BUILTIN_RAWCODE_HINTS[orig_id]
        if best_name:
            out[oid] = {
                "name": best_name,
                "kind": kind,
                "orig_id": orig_id,
                "tip": fields.get(name_fields[1], "") if len(name_fields) > 1 else "",
            }
    return out


def _parse_func_params(params_str: str) -> list[tuple[str, str]]:
    """Parse JASS takes clause into [(type_name, param_name), ...]."""
    p = params_str.strip()
    if not p or p == "nothing":
        return []
    out: list[tuple[str, str]] = []
    for part in p.split(","):
        toks = part.strip().split()
        if len(toks) >= 2:
            out.append((toks[0], toks[1]))
    return out


def _classify_gc_call(func_name: str, args: list[str]) -> dict[str, Any] | None:
    """Decode any Native/BJ GameCache API call into a normalized event dict."""
    if func_name in ("GetLastCreatedGameCacheBJ", "GetLastRestoredUnitBJ"):
        return {"op": "aux", "api": func_name}

    if func_name in ("InitGameCache", "InitGameCacheBJ"):
        file_expr = args[0] if args else ""
        fname, is_lit = _unquote_jass_string(file_expr)
        return {
            "op": "init",
            "api": func_name,
            "is_bj": func_name.endswith("BJ"),
            "cache_file": fname if is_lit else file_expr,
            "is_dynamic_file": not is_lit,
        }

    if func_name == "ReloadGameCachesFromDisk":
        return {"op": "reload", "api": func_name, "is_bj": False}

    if func_name in ("SaveGameCache", "SaveGameCacheBJ"):
        return {
            "op": "save",
            "api": func_name,
            "is_bj": func_name.endswith("BJ"),
            "cache_expr": args[0] if args else "",
        }

    if func_name in ("FlushGameCache", "FlushGameCacheBJ"):
        return {
            "op": "flush_cache",
            "api": func_name,
            "is_bj": func_name.endswith("BJ"),
            "cache_expr": args[0] if args else "",
        }

    if func_name in ("FlushStoredMission", "FlushStoredMissionBJ"):
        is_bj = func_name.endswith("BJ")
        cat_expr = (args[0] if is_bj else args[1]) if len(args) >= 2 else ""
        cache_expr = (args[1] if is_bj else args[0]) if len(args) >= 2 else ""
        cat, cat_lit = _unquote_jass_string(cat_expr)
        return {
            "op": "flush_mission",
            "api": func_name,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "is_dynamic_category": not cat_lit,
            "cache_expr": cache_expr,
        }

    # Store*(...)
    m = re.fullmatch(r"Store(Integer|Real|Boolean|String|Unit)(BJ)?", func_name)
    if m:
        dtype = m.group(1).lower()
        is_bj = bool(m.group(2))
        if is_bj and len(args) >= 4:
            # Store*BJ(value, key, category, cache)
            val_expr, key_expr, cat_expr, cache_expr = args[0], args[1], args[2], args[3]
        elif (not is_bj) and len(args) >= 4:
            # Store*(cache, missionKey, key, value)
            cache_expr, cat_expr, key_expr, val_expr = args[0], args[1], args[2], args[3]
        else:
            return None
        cat, cat_lit = _unquote_jass_string(cat_expr)
        key, key_lit = _unquote_jass_string(key_expr)
        return {
            "op": "write",
            "api": func_name,
            "data_type": dtype,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "key": key if key_lit else key_expr,
            "is_dynamic_category": not cat_lit,
            "is_dynamic_key": not key_lit,
            "value_expr": val_expr,
            "bound_var": _extract_simple_var(val_expr),
            "cache_expr": cache_expr,
        }

    # GetStored*(...)
    m = re.fullmatch(r"GetStored(Integer|Real|Boolean|String|Unit)(BJ)?", func_name)
    if m:
        dtype = m.group(1).lower()
        is_bj = bool(m.group(2))
        if is_bj and len(args) >= 3:
            # GetStored*BJ(key, category, cache)
            key_expr, cat_expr, cache_expr = args[0], args[1], args[2]
        elif (not is_bj) and len(args) >= 3:
            # GetStored*(cache, missionKey, key)
            cache_expr, cat_expr, key_expr = args[0], args[1], args[2]
        else:
            return None
        cat, cat_lit = _unquote_jass_string(cat_expr)
        key, key_lit = _unquote_jass_string(key_expr)
        return {
            "op": "read",
            "api": func_name,
            "data_type": dtype,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "key": key if key_lit else key_expr,
            "is_dynamic_category": not cat_lit,
            "is_dynamic_key": not key_lit,
            "cache_expr": cache_expr,
        }

    # RestoreUnit*
    if func_name in ("RestoreUnitLocFacingAngleBJ", "RestoreUnitLocFacingPointBJ"):
        if len(args) >= 3:
            key_expr, cat_expr, cache_expr = args[0], args[1], args[2]
            cat, cat_lit = _unquote_jass_string(cat_expr)
            key, key_lit = _unquote_jass_string(key_expr)
            return {
                "op": "read",
                "api": func_name,
                "data_type": "unit",
                "is_bj": True,
                "category": cat if cat_lit else cat_expr,
                "key": key if key_lit else key_expr,
                "is_dynamic_category": not cat_lit,
                "is_dynamic_key": not key_lit,
                "cache_expr": cache_expr,
                "needs_unit_lookahead": True,
            }
        return None

    if func_name == "RestoreUnit":
        if len(args) >= 3:
            cache_expr, cat_expr, key_expr = args[0], args[1], args[2]
            cat, cat_lit = _unquote_jass_string(cat_expr)
            key, key_lit = _unquote_jass_string(key_expr)
            return {
                "op": "read",
                "api": func_name,
                "data_type": "unit",
                "is_bj": False,
                "category": cat if cat_lit else cat_expr,
                "key": key if key_lit else key_expr,
                "is_dynamic_category": not cat_lit,
                "is_dynamic_key": not key_lit,
                "cache_expr": cache_expr,
            }
        return None

    # HaveStored*
    if func_name == "HaveStoredValueBJ":
        # HaveStoredValueBJ(key, valueType, category, cache)
        if len(args) >= 4:
            key_expr, vtype_expr, cat_expr, cache_expr = args[0], args[1], args[2], args[3]
            cat, cat_lit = _unquote_jass_string(cat_expr)
            key, key_lit = _unquote_jass_string(key_expr)
            return {
                "op": "have",
                "api": func_name,
                "data_type": vtype_expr.lower(),
                "is_bj": True,
                "category": cat if cat_lit else cat_expr,
                "key": key if key_lit else key_expr,
                "is_dynamic_category": not cat_lit,
                "is_dynamic_key": not key_lit,
                "cache_expr": cache_expr,
            }
        return None

    m = re.fullmatch(r"HaveStored(Integer|Real|Boolean|String|Unit|Value)(BJ)?", func_name)
    if m:
        dtype = m.group(1).lower()
        is_bj = bool(m.group(2))
        if is_bj and len(args) >= 3:
            key_expr, cat_expr, cache_expr = args[0], args[1], args[2]
        elif (not is_bj) and len(args) >= 3:
            cache_expr, cat_expr, key_expr = args[0], args[1], args[2]
        else:
            return None
        cat, cat_lit = _unquote_jass_string(cat_expr)
        key, key_lit = _unquote_jass_string(key_expr)
        return {
            "op": "have",
            "api": func_name,
            "data_type": dtype,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "key": key if key_lit else key_expr,
            "is_dynamic_category": not cat_lit,
            "is_dynamic_key": not key_lit,
            "cache_expr": cache_expr,
        }

    # FlushStored*
    m = re.fullmatch(r"FlushStored(Integer|Real|Boolean|String|Unit)(BJ)?", func_name)
    if m:
        dtype = m.group(1).lower()
        is_bj = bool(m.group(2))
        if is_bj and len(args) >= 3:
            key_expr, cat_expr, cache_expr = args[0], args[1], args[2]
        elif (not is_bj) and len(args) >= 3:
            cache_expr, cat_expr, key_expr = args[0], args[1], args[2]
        else:
            return None
        cat, cat_lit = _unquote_jass_string(cat_expr)
        key, key_lit = _unquote_jass_string(key_expr)
        return {
            "op": "flush_key",
            "api": func_name,
            "data_type": dtype,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "key": key if key_lit else key_expr,
            "is_dynamic_category": not cat_lit,
            "is_dynamic_key": not key_lit,
            "cache_expr": cache_expr,
        }

    # SyncStored*
    m = re.fullmatch(r"SyncStored(Integer|Real|Boolean|String|Unit)(BJ)?", func_name)
    if m:
        dtype = m.group(1).lower()
        is_bj = bool(m.group(2))
        if is_bj and len(args) >= 3:
            key_expr, cat_expr, cache_expr = args[0], args[1], args[2]
        elif (not is_bj) and len(args) >= 3:
            cache_expr, cat_expr, key_expr = args[0], args[1], args[2]
        else:
            return None
        cat, cat_lit = _unquote_jass_string(cat_expr)
        key, key_lit = _unquote_jass_string(key_expr)
        return {
            "op": "sync",
            "api": func_name,
            "data_type": dtype,
            "is_bj": is_bj,
            "category": cat if cat_lit else cat_expr,
            "key": key if key_lit else key_expr,
            "is_dynamic_category": not cat_lit,
            "is_dynamic_key": not key_lit,
            "cache_expr": cache_expr,
        }

    return None


def _index_script_functions(lines: list[str]) -> dict[str, dict[str, Any]]:
    funcs: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    for idx, raw in enumerate(lines, start=1):
        code = _strip_jass_comment(raw)
        m = RE_FUNC_START.match(code)
        if m:
            cur = {
                "name": m.group(1),
                "params": _parse_func_params(m.group(2)),
                "returns": m.group(3),
                "start_line": idx,
                "end_line": idx,
                "lines": [],
            }
            funcs[m.group(1)] = cur
            continue
        if cur is not None:
            if RE_FUNC_END.match(code):
                cur["end_line"] = idx
                cur = None
            else:
                cur["lines"].append((idx, code, raw.strip()))
    return funcs


def _compute_function_reachability(
    script: str,
    funcs: dict[str, dict[str, Any]],
) -> dict[str, str]:
    """Classify each JASS function as 'active' or 'dead_uncalled'.

    Rule (zero hardcoding, safe for public libraries like horde_core):
    - Collect triggers with any event registration: TriggerRegister*(gg_trg_X, ...)
    - Collect triggers executed anywhere: TriggerExecute(gg_trg_X) / ConditionalTriggerExecute(gg_trg_X)
    - Map action functions bound via TriggerAddAction(gg_trg_X, function Fn) (or Trig_<X>_Actions when gg_trg_<X> exists)
    - Collect functions directly called via `call Fn(` or `ExecuteFunc("Fn")` outside InitTrig_* functions
    - If a function is bound to a trigger gg_trg_X:
        'active' iff gg_trg_X is registered or executed, OR Fn is directly called outside InitTrig_*;
        otherwise 'dead_uncalled'.
    - All ordinary / library / non-trigger functions (main, config, horde_core helpers, etc.) default to 'active'.
    """
    re_trig_reg = re.compile(r"\bTriggerRegister\w*\s*\(\s*(gg_trg_[A-Za-z0-9_]+)")
    re_trig_exec = re.compile(r"\b(?:TriggerExecute|ConditionalTriggerExecute)\s*\(\s*(gg_trg_[A-Za-z0-9_]+)")
    re_trig_act = re.compile(
        r"\bTriggerAddAction\s*\(\s*(gg_trg_[A-Za-z0-9_]+)\s*,\s*function\s+([A-Za-z0-9_]+)"
    )
    re_gg_trg = re.compile(r"\b(gg_trg_[A-Za-z0-9_]+)\b")
    re_direct_call = re.compile(r"\bcall\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    re_exec_func = re.compile(r'\bExecuteFunc\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')
    re_trig_action_name = re.compile(r"^Trig_(.+)_Actions$")

    registered_trgs: set[str] = set()
    executed_trgs: set[str] = set()
    fn_to_trgs: dict[str, set[str]] = defaultdict(set)
    all_gg_trgs: set[str] = set()
    directly_called_fns: set[str] = set()

    # Scan globals & top-level for all gg_trg_* declarations
    for raw in script.splitlines():
        code = _strip_jass_comment(raw)
        if not code.strip():
            continue
        for m in re_gg_trg.finditer(code):
            all_gg_trgs.add(m.group(1))
        for m in re_trig_reg.finditer(code):
            registered_trgs.add(m.group(1))
        for m in re_trig_exec.finditer(code):
            executed_trgs.add(m.group(1))
        for m in re_trig_act.finditer(code):
            fn_to_trgs[m.group(2)].add(m.group(1))

    # Scan non-InitTrig_* functions for direct calls to action functions
    for fname, fobj in funcs.items():
        if fname.startswith("InitTrig_"):
            continue
        for _ln, code, _raw in fobj["lines"]:
            for m in re_direct_call.finditer(code):
                directly_called_fns.add(m.group(1))
            for m in re_exec_func.finditer(code):
                directly_called_fns.add(m.group(1))

    live_trgs = registered_trgs | executed_trgs
    reach: dict[str, str] = {}
    for fname in funcs:
        bound_trgs = set(fn_to_trgs.get(fname, ()))
        ma = re_trig_action_name.match(fname)
        if ma:
            cand_trg = f"gg_trg_{ma.group(1)}"
            if cand_trg in all_gg_trgs:
                bound_trgs.add(cand_trg)
        if not bound_trgs:
            reach[fname] = "active"
        elif (bound_trgs & live_trgs) or (fname in directly_called_fns):
            reach[fname] = "active"
        else:
            reach[fname] = "dead_uncalled"
    return reach


def _parse_map_gc_events(
    map_path: str,
    script: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], dict[str, dict[str, Any]]]:
    """Parse all GameCache events, unmatched GC lines, SetNextLevel targets, and function index."""
    lines = script.splitlines()
    funcs = _index_script_functions(lines)
    func_reach = _compute_function_reachability(script, funcs)
    events: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []
    next_levels: list[str] = []

    # Map line_no -> enclosing function name
    line_to_func: dict[int, str] = {}
    for fname, fobj in funcs.items():
        for ln in range(fobj["start_line"], fobj["end_line"] + 1):
            line_to_func[ln] = fname

    for idx, raw in enumerate(lines, start=1):
        code = _strip_jass_comment(raw)
        stripped = code.strip()
        if not stripped:
            continue

        # Capture SetNextLevel transitions
        for nlm in RE_NEXT_LEVEL.finditer(code):
            nl = nlm.group(1).strip()
            if nl and nl not in next_levels:
                next_levels.append(nl)

        cur_func = line_to_func.get(idx, "<top>")

        # LHS detection
        lhs_var: str | None = None
        m_set = RE_SET_LHS.match(code)
        if m_set:
            lhs_var = m_set.group(1)
        else:
            m_loc = RE_LOCAL_LHS.match(code)
            if m_loc:
                lhs_var = m_loc.group(1)

        matched_any_on_line = False
        for cm in RE_GC_CALL.finditer(code):
            api_name = cm.group(1)
            open_idx = cm.end() - 1
            args, close_idx = _extract_balanced_args(code, open_idx)
            if close_idx < 0:
                continue
            ev = _classify_gc_call(api_name, args)
            if ev is None:
                continue
            matched_any_on_line = True
            if ev["op"] == "aux":
                continue

            ev["map_path"] = map_path
            ev["function"] = cur_func
            ev["trigger_reachability"] = func_reach.get(cur_func, "active")
            ev["line_no"] = idx
            ev["raw_line"] = stripped[:240]
            ev["lhs_var"] = lhs_var
            ev["enclosing_call"] = _detect_enclosing_call(code, cm.start())

            if ev["op"] == "read":
                if not ev.get("bound_var") and lhs_var:
                    ev["bound_var"] = lhs_var
                # Lookahead 1..3 non-empty lines for RestoreUnitLocFacing*BJ -> GetLastRestoredUnitBJ()
                if ev.pop("needs_unit_lookahead", False):
                    looked = 0
                    for j in range(idx, min(len(lines), idx + 8)):
                        nxt_code = _strip_jass_comment(lines[j]).strip()
                        if not nxt_code:
                            continue
                        if RE_FUNC_END.match(nxt_code):
                            break
                        looked += 1
                        mb = RE_LAST_RESTORED_BIND.match(nxt_code)
                        if mb:
                            ev["bound_var"] = mb.group(1)
                            ev["lhs_var"] = mb.group(1)
                            ev["lookahead_line_no"] = j + 1
                            break
                        if looked >= 3:
                            break
            events.append(ev)

        # Unmatched GC line check
        if not matched_any_on_line and RE_BROAD_GC_LINE.search(code):
            if RE_GAMECACHE_DECL.match(code):
                continue
            # Ignore lines where GC keyword only appears inside user trigger names or non-call identifiers
            sanitized = RE_USER_TRIG_GC_TOKEN.sub("", code)
            sanitized = RE_NONCALL_GC_IDENT.sub("", sanitized)
            if not RE_BROAD_GC_LINE.search(sanitized):
                continue
            unmatched.append({
                "map_path": map_path,
                "function": cur_func,
                "line_no": idx,
                "raw_line": stripped[:240],
            })

    # 1-hop helper parameter & local string template resolution
    # Handles both direct string params (e.g., RestoreUnit(gc, "Heroes", key, ...))
    # and local templates like: local string key = "L" + I2S(line)
    re_local_str_template = re.compile(
        r'^\s*local\s+string\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"\s*\+\s*I2S\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*$'
    )
    helper_dyn_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev["op"] in ("read", "write", "have", "flush_key", "sync") and (
            ev.get("is_dynamic_key") or ev.get("is_dynamic_category")
        ):
            fn = ev["function"]
            if fn in funcs:
                helper_dyn_events[fn].append(ev)

    resolved_extra: list[dict[str, Any]] = []
    if helper_dyn_events:
        for helper_name, dyn_evs in helper_dyn_events.items():
            params = funcs[helper_name]["params"]
            param_pos = {pname: i for i, (_, pname) in enumerate(params)}
            # Scan helper body for local string templates: local string v = "<pref>" + I2S(<param>)
            local_templates: dict[str, tuple[str, str]] = {}
            for _ln, hcode, _hraw in funcs[helper_name]["lines"]:
                mt = re_local_str_template.match(hcode)
                if mt and mt.group(3) in param_pos:
                    local_templates[mt.group(1)] = (mt.group(2), mt.group(3))

            call_re = re.compile(rf"\b{re.escape(helper_name)}\s*\(")
            for caller_name, fobj in funcs.items():
                if caller_name == helper_name:
                    continue
                for ln, code, raw_s in fobj["lines"]:
                    for cm in call_re.finditer(code):
                        cargs, close_idx = _extract_balanced_args(code, cm.end() - 1)
                        if close_idx < 0:
                            continue
                        for dev in dyn_evs:
                            new_cat = dev.get("category")
                            new_cat_dyn = dev.get("is_dynamic_category", False)
                            new_key = dev.get("key")
                            new_key_dyn = dev.get("is_dynamic_key", False)

                            def _resolve_arg(expr_name: str) -> tuple[str | None, bool]:
                                # Direct string parameter
                                if expr_name in param_pos and param_pos[expr_name] < len(cargs):
                                    return _unquote_jass_string(cargs[param_pos[expr_name]])
                                # Local template: "<pref>" + I2S(<param>)
                                if expr_name in local_templates:
                                    pref, pname = local_templates[expr_name]
                                    if param_pos[pname] < len(cargs):
                                        arg_val = cargs[param_pos[pname]].strip()
                                        if re.fullmatch(r"-?\d+", arg_val):
                                            return f"{pref}{arg_val}", True
                                # Inline expression: "<pref>" + I2S(<param>)
                                mi = re.fullmatch(r'"([^"]*)"\s*\+\s*I2S\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)', expr_name.strip())
                                if mi and mi.group(2) in param_pos and param_pos[mi.group(2)] < len(cargs):
                                    arg_val = cargs[param_pos[mi.group(2)]].strip()
                                    if re.fullmatch(r"-?\d+", arg_val):
                                        return f"{mi.group(1)}{arg_val}", True
                                return None, False

                            if new_cat_dyn and isinstance(new_cat, str):
                                lit, ok = _resolve_arg(new_cat)
                                if ok:
                                    new_cat, new_cat_dyn = lit, False
                            if new_key_dyn and isinstance(new_key, str):
                                lit, ok = _resolve_arg(new_key)
                                if ok:
                                    new_key, new_key_dyn = lit, False
                            if (not new_cat_dyn) and (not new_key_dyn):
                                bvar = dev.get("bound_var")
                                for ptype, pname in params:
                                    pidx = param_pos[pname]
                                    if pidx < len(cargs) and ptype in ("unit", "integer", "boolean", "real", "string"):
                                        sv = _extract_simple_var(cargs[pidx])
                                        if sv and sv.startswith("udg_"):
                                            bvar = sv
                                            break
                                cloned = dict(dev)
                                cloned["category"] = new_cat
                                cloned["key"] = new_key
                                cloned["is_dynamic_category"] = False
                                cloned["is_dynamic_key"] = False
                                cloned["bound_var"] = bvar
                                cloned["resolved_from_helper"] = helper_name
                                cloned["callsite_function"] = caller_name
                                cloned["trigger_reachability"] = func_reach.get(caller_name, "active")
                                cloned["callsite_line_no"] = ln
                                cloned["callsite_raw_line"] = raw_s[:200]
                                resolved_extra.append(cloned)
    events.extend(resolved_extra)
    return events, unmatched, next_levels, funcs


def _decode_rawcode_list(
    rawcodes: list[str],
    obj_lookup: dict[str, dict[str, str]],
) -> list[dict[str, str]]:
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for rc in rawcodes:
        if rc in seen:
            continue
        seen.add(rc)
        info = obj_lookup.get(rc)
        if info:
            out.append({"rawcode": rc, "name": info["name"], "kind": info["kind"]})
        elif rc in BUILTIN_RAWCODE_HINTS:
            out.append({"rawcode": rc, "name": BUILTIN_RAWCODE_HINTS[rc], "kind": "builtin"})
    return out


def _extract_var_semantics_in_map(
    map_path: str,
    target_vars: set[str],
    funcs: dict[str, dict[str, Any]],
    gc_lines_set: set[int],
    obj_lookup: dict[str, dict[str, str]],
    wts: dict[int, str],
    camp_wts: dict[int, str],
) -> dict[str, dict[str, Any]]:
    """Trace writer triggers & downstream consumer APIs/rawcodes for each udg_* variable."""
    if not target_vars:
        return {}

    # Pass 1: locate every function that writes or reads any target udg_* var
    var_writers: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    var_readers: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    func_udg_conds: dict[str, set[str]] = defaultdict(set)  # helper/condition func -> vars tested

    for fname, fobj in funcs.items():
        if fname == "InitGlobals":
            continue
        is_cond_helper = bool(
            re.search(r"_(?:Conditions|Func\d+(?:C|\d+))$", fname)
            and fobj.get("returns") == "boolean"
        )
        for ln, code, raw_s in fobj["lines"]:
            if ln in gc_lines_set:
                continue
            if not RE_UDG_IDENT.search(code):
                continue
            m_set = RE_SET_LHS.match(code)
            lhs_base = None
            rhs_part = code
            if m_set:
                lhs_base = m_set.group(1).split("[")[0]
                rhs_part = m_set.group(2)
                if lhs_base in target_vars:
                    var_writers[lhs_base].append((fname, ln, raw_s))
            for vm in RE_UDG_IDENT.finditer(rhs_part):
                v = vm.group(1)
                if v in target_vars:
                    var_readers[v].append((fname, ln, raw_s))
                    if is_cond_helper:
                        func_udg_conds[fname].add(v)

    # Pass 2: pre-map GUI condition helper calls inside *_Actions -> body snippet lines
    cond_to_then_blocks: dict[str, list[tuple[str, list[tuple[int, str, str]]]]] = defaultdict(list)
    if func_udg_conds:
        cond_names = set(func_udg_conds.keys())
        for fname, fobj in funcs.items():
            flines = fobj["lines"]
            # If fname is Trig_<Base>_Actions, check Trig_<Base>_Conditions
            if fname.endswith("_Actions"):
                base = fname[:-8]
                cond_fn = f"{base}_Conditions"
                if cond_fn in cond_names:
                    cond_to_then_blocks[cond_fn].append((fname, flines))
            for i, (ln, code, _raw_s) in enumerate(flines):
                if "if" not in code:
                    continue
                for cm in re.finditer(r"\b(Trig_[A-Za-z0-9_]+_Func\d+(?:C|\d+))\s*\(\s*\)", code):
                    cfn = cm.group(1)
                    if cfn not in cond_names:
                        continue
                    # Collect lines inside the 'then' branch until matching else/endif
                    block: list[tuple[int, str, str]] = []
                    depth = 1
                    for j in range(i + 1, min(len(flines), i + 45)):
                        bln, bcode, braw = flines[j]
                        bst = bcode.strip()
                        if re.match(r"^if\b", bst):
                            depth += 1
                        elif re.match(r"^endif\b", bst):
                            depth -= 1
                            if depth == 0:
                                break
                        elif depth == 1 and re.match(r"^(?:else|elseif)\b", bst):
                            break
                        block.append((bln, bcode, braw))
                    cond_to_then_blocks[cfn].append((fname, block))

    # Pass 3: assemble per-variable semantic profiles
    result: dict[str, dict[str, Any]] = {}
    for var in sorted(target_vars):
        writers_info: list[dict[str, Any]] = []
        consumers_info: list[dict[str, Any]] = []
        rawcodes_found: list[str] = []
        consumer_apis: Counter[str] = Counter()
        events_found: set[str] = set()
        text_hints: list[str] = []

        # Analyze writers
        seen_wfuncs: set[str] = set()
        for wfn, wln, wraw in var_writers.get(var, []):
            if wfn in seen_wfuncs:
                continue
            seen_wfuncs.add(wfn)
            w_rawcodes: list[str] = []
            w_apis: list[str] = []
            w_events: list[str] = []

            # Inspect writer function + sibling _Conditions + _Func* + InitTrig_*
            related_funcs = [wfn]
            if wfn.startswith("Trig_") and wfn.endswith("_Actions"):
                base = wfn[5:-8]
                for cand in (f"Trig_{base}_Conditions", f"InitTrig_{base}"):
                    if cand in funcs:
                        related_funcs.append(cand)
                prefix = f"Trig_{base}_Func"
                for fn_k in funcs:
                    if fn_k.startswith(prefix):
                        related_funcs.append(fn_k)

            for rfn in related_funcs:
                flines = funcs[rfn]["lines"]
                # For large switch/dispatch functions, scope rawcode scan to local if/elseif branch around wln
                if rfn == wfn and len(flines) > 35:
                    # Find index of wln inside flines
                    w_pos = next((k for k, (ln_k, _, _) in enumerate(flines) if ln_k == wln), -1)
                    if w_pos >= 0:
                        lo = w_pos
                        while lo > 0 and (w_pos - lo) < 10:
                            st_lo = flines[lo][1].strip()
                            if re.match(r"^(?:if|elseif)\b", st_lo):
                                break
                            lo -= 1
                        hi = min(len(flines), w_pos + 8)
                        for kk in range(w_pos + 1, hi):
                            st_hi = flines[kk][1].strip()
                            if re.match(r"^(?:elseif|else|endif)\b", st_hi):
                                hi = kk
                                break
                        scan_lines = flines[lo:hi]
                    else:
                        scan_lines = flines
                else:
                    scan_lines = flines
                for _ln, rcode, _rraw in scan_lines:
                    for rcm in RE_RAWCODE.finditer(rcode):
                        w_rawcodes.append(rcm.group(1))
                        rawcodes_found.append(rcm.group(1))
                    for am in CONSUMER_API_RE.finditer(rcode):
                        if am.group(1) not in w_apis:
                            w_apis.append(am.group(1))
                    for evm in EVENT_CONST_RE.finditer(rcode):
                        evc = evm.group(1)
                        events_found.add(evc)
                        if evc not in w_events:
                            w_events.append(evc)
                    for sm in RE_STRING_LIT.finditer(rcode):
                        sv = sm.group(1)
                        if "TRIGSTR_" in sv:
                            res_s = _clean_text(_resolve(sv, wts, camp_wts), 80)
                            if res_s and res_s not in text_hints and len(text_hints) < 4:
                                text_hints.append(res_s)

            writers_info.append({
                "map_path": map_path,
                "function": wfn,
                "line_no": wln,
                "expr": wraw[:160],
                "events": w_events[:4],
                "apis": w_apis[:6],
                "rawcodes": _decode_rawcode_list(w_rawcodes, obj_lookup)[:6],
            })

        # Analyze direct & indirect consumers (including JassHelper-inlined `if (var == ...)` blocks!)
        seen_cfuncs: set[str] = set()
        for rfn, rln, rraw in var_readers.get(var, []):
            # Indirect via condition helper -> then block
            if rfn in cond_to_then_blocks:
                for act_fn, blk in cond_to_then_blocks[rfn]:
                    c_key = f"{act_fn}:{rfn}"
                    if c_key in seen_cfuncs:
                        continue
                    seen_cfuncs.add(c_key)
                    c_apis: list[str] = []
                    c_rcs: list[str] = []
                    for _bln, bcode, _braw in blk:
                        for am in CONSUMER_API_RE.finditer(bcode):
                            api_n = am.group(1)
                            consumer_apis[api_n] += 1
                            if api_n not in c_apis:
                                c_apis.append(api_n)
                        for rcm in RE_RAWCODE.finditer(bcode):
                            c_rcs.append(rcm.group(1))
                            rawcodes_found.append(rcm.group(1))
                        for sm in RE_STRING_LIT.finditer(bcode):
                            sv = sm.group(1)
                            if "TRIGSTR_" in sv:
                                res_s = _clean_text(_resolve(sv, wts, camp_wts), 80)
                                if res_s and res_s not in text_hints and len(text_hints) < 4:
                                    text_hints.append(res_s)
                    if c_apis or c_rcs:
                        consumers_info.append({
                            "map_path": map_path,
                            "function": act_fn,
                            "via_condition": rfn,
                            "line_no": blk[0][0] if blk else rln,
                            "apis": c_apis[:6],
                            "rawcodes": _decode_rawcode_list(c_rcs, obj_lookup)[:6],
                        })
            else:
                if rfn in seen_cfuncs:
                    continue
                seen_cfuncs.add(rfn)
                c_apis = []
                c_rcs = []
                flines = funcs[rfn]["lines"]
                var_word_re = re.compile(rf"\b{re.escape(var)}\b")
                for li, (_ln, rcode, _rraw) in enumerate(flines):
                    if not var_word_re.search(rcode):
                        continue
                    # Direct consumer call on the same line
                    for am in CONSUMER_API_RE.finditer(rcode):
                        api_n = am.group(1)
                        consumer_apis[api_n] += 1
                        if api_n not in c_apis:
                            c_apis.append(api_n)
                    for rcm in RE_RAWCODE.finditer(rcode):
                        c_rcs.append(rcm.group(1))
                        rawcodes_found.append(rcm.group(1))
                    # Inline `if (...) then` / `elseif (...) then` branch governed by var
                    if re.match(r"^\s*(?:if|elseif)\b", rcode):
                        depth = 1
                        for lj in range(li + 1, min(len(flines), li + 30)):
                            _bln, bcode, _braw = flines[lj]
                            bst = bcode.strip()
                            if re.match(r"^if\b", bst):
                                depth += 1
                            elif re.match(r"^endif\b", bst):
                                depth -= 1
                                if depth == 0:
                                    break
                            elif depth == 1 and re.match(r"^(?:else|elseif)\b", bst):
                                break
                            for am in CONSUMER_API_RE.finditer(bcode):
                                api_n = am.group(1)
                                consumer_apis[api_n] += 1
                                if api_n not in c_apis:
                                    c_apis.append(api_n)
                            for rcm in RE_RAWCODE.finditer(bcode):
                                c_rcs.append(rcm.group(1))
                                rawcodes_found.append(rcm.group(1))
                            for sm in RE_STRING_LIT.finditer(bcode):
                                sv = sm.group(1)
                                if "TRIGSTR_" in sv:
                                    res_s = _clean_text(_resolve(sv, wts, camp_wts), 80)
                                    if res_s and res_s not in text_hints and len(text_hints) < 4:
                                        text_hints.append(res_s)
                if c_apis or c_rcs:
                    consumers_info.append({
                        "map_path": map_path,
                        "function": rfn,
                        "via_condition": None,
                        "line_no": rln,
                        "apis": c_apis[:6],
                        "rawcodes": _decode_rawcode_list(c_rcs, obj_lookup)[:6],
                    })

        result[var] = {
            "writers": writers_info[:8],
            "consumers": consumers_info[:10],
            "consumer_api_counts": dict(consumer_apis.most_common(10)),
            "resolved_rawcodes": _decode_rawcode_list(rawcodes_found, obj_lookup)[:12],
            "events": sorted(events_found)[:6],
            "text_hints": text_hints[:4],
        }
    return result


def _extract_var_stem(var_name: str) -> str:
    """Normalize udg_Foo01 -> foo for stem comparisons."""
    v = re.sub(r"^udg_", "", var_name or "")
    v = re.sub(r"\d+$", "", v)
    return v.lower()


def _group_prefix_families(bare_key_catalog: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Group bare keys generically into prefix-number families, suffix families, and singletons."""
    all_keys = sorted(bare_key_catalog.keys())
    assigned: set[str] = set()
    families: list[dict[str, Any]] = []

    # 1. Alpha-prefix + trailing digits (e.g., LME00..LME07, TJP01.., chenjiu1..3, Tech_01..)
    prefix_buckets: dict[str, list[str]] = defaultdict(list)
    for k in all_keys:
        m = re.fullmatch(r"([A-Za-z_]{2,20}?)(\d{1,3})", k)
        if m:
            prefix_buckets[m.group(1)].append(k)
    for pref, members in sorted(prefix_buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(members) >= 2:
            assigned.update(members)
            families.append({
                "family_id": pref,
                "pattern": f"{pref}<num>",
                "match_kind": "prefix_numbered",
                "keys": sorted(members),
            })

    # 2. Shared uppercase suffix of len 3..5 (e.g., *AGI, *BAG) among remaining keys
    for slen in (5, 4, 3):
        remaining = [k for k in all_keys if k not in assigned]
        suffix_buckets: dict[str, list[str]] = defaultdict(list)
        for k in remaining:
            if len(k) > slen and k[-slen:].isalpha() and k[-slen:].isupper():
                suffix_buckets[k[-slen:]].append(k)
        for suf, members in sorted(suffix_buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            if len(members) >= 2:
                assigned.update(members)
                families.append({
                    "family_id": f"*{suf}",
                    "pattern": f"<prefix>{suf}",
                    "match_kind": "suffix_family",
                    "keys": sorted(members),
                })

    # 3. Underscore prefix families (e.g., P17_*, Hero_*, Tech_*) among remaining keys
    remaining2 = [k for k in all_keys if k not in assigned]
    upref_buckets: dict[str, list[str]] = defaultdict(list)
    for k in remaining2:
        if "_" in k:
            up = k.split("_", 1)[0]
            if len(up) >= 2:
                upref_buckets[up].append(k)
    for up, members in sorted(upref_buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(members) >= 2:
            assigned.update(members)
            families.append({
                "family_id": f"{up}_*",
                "pattern": f"{up}_<name>",
                "match_kind": "underscore_prefix",
                "keys": sorted(members),
            })

    # 4. Remaining standalone keys grouped by data_type
    remaining3 = [k for k in all_keys if k not in assigned]
    by_dtype: dict[str, list[str]] = defaultdict(list)
    for k in remaining3:
        dts = bare_key_catalog[k].get("data_types", [])
        dt_label = dts[0] if len(dts) == 1 else ("mixed" if dts else "unknown")
        by_dtype[dt_label].append(k)
    for dt_label, members in sorted(by_dtype.items()):
        families.append({
            "family_id": f"standalone_{dt_label}",
            "pattern": f"<standalone:{dt_label}>",
            "match_kind": "standalone",
            "keys": sorted(members),
        })

    # Enrich every family with aggregated stats & decoded Chinese rawcodes
    enriched: list[dict[str, Any]] = []
    for fam in families:
        members = fam["keys"]
        types_c: Counter[str] = Counter()
        cats: set[str] = set()
        bvars: Counter[str] = Counter()
        w_trigs: Counter[str] = Counter()
        c_apis: Counter[str] = Counter()
        rc_map: dict[str, dict[str, str]] = {}
        key_summaries: list[dict[str, Any]] = []
        for k in members:
            rec = bare_key_catalog[k]
            for dt in rec.get("data_types", []):
                types_c[dt] += 1
            cats.update(rec.get("categories", []))
            for v in rec.get("bound_vars", []):
                bvars[v] += 1
            for wt in rec.get("writer_triggers", []):
                w_trigs[wt["function"]] += 1
            for api_n, cnt in rec.get("consumer_api_counts", {}).items():
                c_apis[api_n] += cnt
            for rc in rec.get("resolved_rawcodes", []):
                rc_map.setdefault(rc["rawcode"], rc)
            key_summaries.append({
                "key": k,
                "data_types": rec.get("data_types", []),
                "bound_vars": rec.get("bound_vars", [])[:4],
                "resolved_names": [r["name"] for r in rec.get("resolved_rawcodes", [])[:3]],
            })

        # Infer functional role purely from decoded APIs & data types
        inferred_role = _infer_family_role(types_c, c_apis, rc_map, members, bare_key_catalog)
        enriched.append({
            "family_id": fam["family_id"],
            "pattern": fam["pattern"],
            "match_kind": fam["match_kind"],
            "key_count": len(members),
            "data_types": sorted(types_c.keys()),
            "keys": members,
            "categories_count": len(cats),
            "sample_categories": sorted(cats)[:10],
            "bound_vars_sample": [v for v, _ in bvars.most_common(12)],
            "writer_triggers_top": [t for t, _ in w_trigs.most_common(8)],
            "consumer_apis_top": dict(c_apis.most_common(8)),
            "resolved_rawcodes": list(rc_map.values())[:16],
            "key_details": key_summaries,
            "inferred_role": inferred_role,
        })
    return enriched


def _infer_family_role(
    types_c: Counter[str],
    c_apis: Counter[str],
    rc_map: dict[str, dict[str, str]],
    members: list[str],
    bare_key_catalog: dict[str, dict[str, Any]],
) -> str:
    apis = set(c_apis.keys())
    kinds = Counter(r.get("kind", "") for r in rc_map.values())
    if apis & {"SetPlayerTechResearchedSwap", "SetPlayerTechResearched", "AddPlayerTechResearched"}:
        if kinds.get("upgrade", 0) > 0:
            return "科技/升级跨关持久化（SetPlayerTechResearched）"
        return "科技研究状态跨关持久化"
    if apis & {"SetPlayerTechMaxAllowedSwap", "SetPlayerTechMaxAllowed"}:
        return "兵种/建筑上限解锁状态"
    if apis & {"SetHeroAgi", "SetHeroStr", "SetHeroInt", "ModifyHeroStat"}:
        return "英雄属性累加/吃书跨关同步（ModifyHeroStat/SetHero*）"
    if apis & {"SetPlayerStateBJ", "SetPlayerState", "AdjustPlayerStateBJ", "AdjustPlayerStateSimpleBJ"}:
        return "军费/资源数值跨关继承"
    if apis & {"UnitAddAbility", "SetUnitAbilityLevel", "SetUnitAbilityLevelSwapped"}:
        return "英雄/单位技能或天赋跨关继承"
    if apis & {"SetGameDifficulty", "SetPlayerHandicapBJ", "StartCampaignAI"}:
        return "难度档位/AI强度跨关继承"
    if "unit" in types_c and len(types_c) == 1:
        return "英雄/储物单位实景跨关还原（Unit/Bag）"
    if apis & {"QuestSetCompleted", "QuestSetCompletedBJ", "CreateQuestBJ"}:
        return "任务/成就完成标记跨关继承"
    # Check if writer triggers mention research/upgrade
    w_events: set[str] = set()
    for k in members:
        w_events.update(bare_key_catalog[k].get("writer_events", []))
    if "EVENT_PLAYER_UNIT_RESEARCH_FINISH" in w_events:
        return "科技研究完成标记（EVENT_PLAYER_UNIT_RESEARCH_FINISH）"
    if "EVENT_DIALOG_BUTTON_CLICK" in w_events:
        return "对话框选择状态跨关继承（难度/路线/模式）"
    if apis & {"EnableTrigger", "TriggerExecute", "CreateUnit", "CreateNUnitsAtLoc"}:
        return "剧情分支/条件事件触发旗标"
    return "通用跨关状态变量"


def analyze_gamecache_lineage(w3n_path: Path, study_id: str | None = None) -> dict[str, Any]:
    w3n_path = w3n_path.resolve()
    eff_study_id = study_id or w3n_path.stem
    sha_full = sha256_file(w3n_path)

    with ArchiveReader(w3n_path) as arc:
        all_files = arc.list_files()
        file_ci: dict[str, str] = {}
        for f in all_files:
            low = f.lower()
            if low not in file_ci:
                file_ci[low] = f

        w3f_raw = arc.read("war3campaign.w3f")
        wts_raw = arc.read("war3campaign.wts")
        camp_wts = parse_wts(wts_raw) if wts_raw else {}
        w3f = parse_w3f(w3f_raw) if w3f_raw else {}

        camp_name = _clean_text(_resolve(w3f.get("name", w3n_path.stem), camp_wts), 80) or w3n_path.stem
        camp_author = _clean_text(_resolve(w3f.get("author", ""), camp_wts), 60)

        # Merge campaign-level custom object tables
        camp_obj_lookup: dict[str, dict[str, str]] = {}
        for fname, has_lvl, kind in (
            ("war3campaign.w3u", False, "unit"),
            ("war3campaign.w3t", False, "item"),
            ("war3campaign.w3a", True, "ability"),
            ("war3campaign.w3q", True, "upgrade"),
        ):
            camp_obj_lookup.update(_parse_obj_table_names(arc.read(fname), has_lvl, kind, camp_wts))

        # Ordered maps from war3campaign.w3f buttons (dedup case-insensitively), plus any non-button maps
        ordered_maps: list[dict[str, Any]] = []
        seen_low: set[str] = set()
        for btn in w3f.get("buttons", []):
            mp = str(btn.get("map_path", "")).strip()
            if not mp:
                continue
            low = mp.lower()
            if low in seen_low or low not in file_ci:
                continue
            seen_low.add(low)
            ordered_maps.append({
                "map_path": file_ci[low],
                "chapter_label": _clean_text(_resolve(btn.get("chapter", ""), camp_wts), 60),
                "title": _clean_text(_resolve(btn.get("title", ""), camp_wts), 80),
                "in_w3f": True,
            })
        for low, orig in sorted(file_ci.items()):
            if low.endswith((".w3x", ".w3m")) and low not in seen_low:
                seen_low.add(low)
                ordered_maps.append({
                    "map_path": orig,
                    "chapter_label": "",
                    "title": Path(orig).stem,
                    "in_w3f": False,
                })

        map_order_idx: dict[str, int] = {m["map_path"]: i for i, m in enumerate(ordered_maps)}
        map_low_to_canon: dict[str, str] = {m["map_path"].lower(): m["map_path"] for m in ordered_maps}

        # Per-map parsing
        all_events: list[dict[str, Any]] = []
        all_unmatched: list[dict[str, Any]] = []
        per_chapter_stats: list[dict[str, Any]] = []
        next_level_edges: set[tuple[str, str]] = set()
        var_semantics_by_map: dict[str, dict[str, dict[str, Any]]] = {}

        for order_idx, m_info in enumerate(ordered_maps):
            mp = m_info["map_path"]
            m_bytes = arc.read(mp)
            if not m_bytes:
                continue
            with ArchiveReader(m_bytes) as marc:
                script_res = read_map_script(marc)
                script = script_res[0] if isinstance(script_res, tuple) else (script_res or "")
                m_wts_raw = marc.read("war3map.wts")
                m_wts = parse_wts(m_wts_raw) if m_wts_raw else {}

                # Merge campaign + map object tables (map overrides campaign)
                map_obj_lookup = dict(camp_obj_lookup)
                for fname, has_lvl, kind in (
                    ("war3map.w3u", False, "unit"),
                    ("war3map.w3t", False, "item"),
                    ("war3map.w3a", True, "ability"),
                    ("war3map.w3q", True, "upgrade"),
                ):
                    map_obj_lookup.update(_parse_obj_table_names(marc.read(fname), has_lvl, kind, m_wts, camp_wts))

            events, unmatched, next_levels, funcs = _parse_map_gc_events(mp, script)
            all_events.extend(events)
            all_unmatched.extend(unmatched)

            for nl in next_levels:
                tgt = map_low_to_canon.get(nl.lower())
                if tgt:
                    next_level_edges.add((mp, tgt))

            # Collect udg_* vars touched by GC in this map for semantic tracing
            gc_vars: set[str] = set()
            gc_lines_set: set[int] = set()
            for ev in events:
                if not ev.get("resolved_from_helper"):
                    gc_lines_set.add(ev["line_no"])
                bv = ev.get("bound_var")
                if bv and bv.startswith("udg_"):
                    gc_vars.add(bv.split("[")[0])
                lv = ev.get("lhs_var")
                if lv and lv.startswith("udg_"):
                    gc_vars.add(lv.split("[")[0])

            var_semantics_by_map[mp] = _extract_var_semantics_in_map(
                mp, gc_vars, funcs, gc_lines_set, map_obj_lookup, m_wts, camp_wts
            )

            # Chapter summary stats (count non-helper-duplicated raw calls for op counts, plus resolved keys)
            raw_events = [e for e in events if not e.get("resolved_from_helper")]
            op_counts = Counter(e["op"] for e in raw_events)
            read_by_type = Counter(e["data_type"] for e in raw_events if e["op"] == "read")
            write_by_type = Counter(e["data_type"] for e in raw_events if e["op"] == "write")
            gc_files = sorted({e["cache_file"] for e in raw_events if e["op"] == "init" and e.get("cache_file")})

            cats_read = sorted({
                e["category"] for e in events
                if e["op"] == "read" and not e.get("is_dynamic_category")
            })
            cats_written = sorted({
                e["category"] for e in events
                if e["op"] == "write" and not e.get("is_dynamic_category")
            })
            keys_read = sorted({
                (e["category"], e["key"]) for e in events
                if e["op"] == "read" and not e.get("is_dynamic_category") and not e.get("is_dynamic_key")
            })
            keys_written = sorted({
                (e["category"], e["key"]) for e in events
                if e["op"] == "write" and not e.get("is_dynamic_category") and not e.get("is_dynamic_key")
            })

            per_chapter_stats.append({
                "order_idx": order_idx,
                "map_path": mp,
                "chapter_label": m_info["chapter_label"],
                "title": m_info["title"],
                "in_w3f": m_info["in_w3f"],
                "gc_files": gc_files,
                "init_count": op_counts["init"],
                "reload_count": op_counts["reload"],
                "save_count": op_counts["save"],
                "read_count": op_counts["read"],
                "write_count": op_counts["write"],
                "have_count": op_counts["have"],
                "flush_count": op_counts["flush_cache"] + op_counts["flush_mission"] + op_counts["flush_key"],
                "sync_count": op_counts["sync"],
                "read_by_type": dict(read_by_type),
                "write_by_type": dict(write_by_type),
                "categories_read": cats_read,
                "categories_written": cats_written,
                "unique_keys_read_count": len(keys_read),
                "unique_keys_written_count": len(keys_written),
                "next_levels": next_levels,
                "unmatched_count": len(unmatched),
            })

    # ---------------- Cross-Chapter Aggregation ----------------
    # Use literal events (including helper-resolved concrete events, excluding unexpanded dynamic templates if resolved)
    resolved_helpers = {(e["map_path"], e["resolved_from_helper"], e["line_no"]) for e in all_events if e.get("resolved_from_helper")}
    concrete_events = [
        e for e in all_events
        if e["op"] in ("read", "write", "have", "flush_key", "sync")
        and not e.get("is_dynamic_category")
        and not e.get("is_dynamic_key")
    ]

    cat_writers: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    cat_readers: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    cat_have_maps: dict[str, set[str]] = defaultdict(set)
    cat_dyn_writers: dict[str, set[str]] = defaultdict(set)
    cat_dyn_readers: dict[str, set[str]] = defaultdict(set)
    pair_writers: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pair_readers: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pair_haves: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for ev in all_events:
        if ev["op"] in ("write", "read") and not ev.get("is_dynamic_category") and ev.get("is_dynamic_key"):
            if ev["op"] == "write":
                cat_dyn_writers[ev["category"]].add(ev["map_path"])
            else:
                cat_dyn_readers[ev["category"]].add(ev["map_path"])

    for ev in concrete_events:
        cat = ev["category"]
        key = ev["key"]
        mp = ev["map_path"]
        if ev["op"] == "write":
            cat_writers[cat][mp].add(key)
            pair_writers[(cat, key)].append(ev)
        elif ev["op"] == "read":
            cat_readers[cat][mp].add(key)
            pair_readers[(cat, key)].append(ev)
        elif ev["op"] == "have":
            cat_have_maps[cat].add(mp)
            pair_haves[(cat, key)].append(ev)

    all_cats = sorted(
        set(cat_writers.keys()) | set(cat_readers.keys())
        | set(cat_dyn_writers.keys()) | set(cat_dyn_readers.keys())
    )

    # Classify categories & build category_graph
    categories_detail: dict[str, dict[str, Any]] = {}
    graph_edges: list[dict[str, Any]] = []
    global_shared_cats: set[str] = set()
    orphan_read_cats: set[str] = set()
    orphan_write_cats: set[str] = set()

    for cat in all_cats:
        w_maps = sorted(set(cat_writers[cat].keys()) | cat_dyn_writers[cat], key=lambda m: map_order_idx.get(m, 999))
        r_maps = sorted(set(cat_readers[cat].keys()) | cat_dyn_readers[cat], key=lambda m: map_order_idx.get(m, 999))
        w_keys_all = set().union(*cat_writers[cat].values()) if cat_writers[cat] else set()
        r_keys_all = set().union(*cat_readers[cat].values()) if cat_readers[cat] else set()
        shared_keys = w_keys_all & r_keys_all
        w_only = sorted(w_keys_all - r_keys_all)
        r_only = sorted(r_keys_all - w_keys_all)

        is_global_bus = len(w_maps) >= 3 and len(r_maps) >= 3
        if is_global_bus:
            global_shared_cats.add(cat)
            cat_role = "global_shared_channel"
        elif not w_maps and r_maps:
            orphan_read_cats.add(cat)
            cat_role = "orphan_read"
        elif w_maps and not r_maps:
            orphan_write_cats.add(cat)
            cat_role = "orphan_write"
        elif set(w_maps) == set(r_maps) and len(w_maps) == 1:
            cat_role = "self_persist"
        else:
            w_ords = [map_order_idx.get(m, 0) for m in w_maps]
            r_ords = [map_order_idx.get(m, 0) for m in r_maps]
            if min(w_ords) > min(r_ords):
                cat_role = "ngplus_backedge"
            elif max(r_ords) - min(w_ords) <= 1 or any((wm, rm) in next_level_edges for wm in w_maps for rm in r_maps):
                cat_role = "forward_mainline"
            else:
                cat_role = "side_branch"

        categories_detail[cat] = {
            "category": cat,
            "category_role": cat_role,
            "writers": [
                {"map_path": m, "order_idx": map_order_idx.get(m, -1), "keys_count": len(cat_writers[cat][m])}
                for m in w_maps
            ],
            "readers": [
                {"map_path": m, "order_idx": map_order_idx.get(m, -1), "keys_count": len(cat_readers[cat][m])}
                for m in r_maps
            ],
            "writer_keys_count": len(w_keys_all),
            "reader_keys_count": len(r_keys_all),
            "shared_keys_count": len(shared_keys),
            "writer_only_keys": w_only[:40],
            "reader_only_keys": r_only[:40],
        }

        if not w_maps and r_maps:
            for rm in r_maps:
                graph_edges.append({
                    "from_map": None,
                    "to_map": rm,
                    "category": cat,
                    "shared_keys_count": len(cat_readers[cat][rm]),
                    "edge_type": "orphan_read",
                })
        elif w_maps and not r_maps:
            for wm in w_maps:
                graph_edges.append({
                    "from_map": wm,
                    "to_map": None,
                    "category": cat,
                    "shared_keys_count": len(cat_writers[cat][wm]),
                    "edge_type": "orphan_write",
                })
        else:
            for wm in w_maps:
                for rm in r_maps:
                    sh = cat_writers[cat][wm] & cat_readers[cat][rm]
                    if not sh:
                        continue
                    wo = map_order_idx.get(wm, 0)
                    ro = map_order_idx.get(rm, 0)
                    if is_global_bus:
                        etype = "global_shared_channel"
                    elif wm == rm:
                        etype = "self_persist"
                    elif wo > ro:
                        etype = "ngplus_backedge"
                    elif (wm, rm) in next_level_edges or (ro - wo == 1):
                        etype = "forward_mainline"
                    else:
                        etype = "side_branch"
                    graph_edges.append({
                        "from_map": wm,
                        "to_map": rm,
                        "category": cat,
                        "shared_keys_count": len(sh),
                        "edge_type": etype,
                    })

    # ---------------- Bare Key Catalog ----------------
    bare_key_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in concrete_events:
        bare_key_events[ev["key"]].append(ev)

    bare_key_catalog: dict[str, dict[str, Any]] = {}
    for bkey in sorted(bare_key_events.keys()):
        evs = bare_key_events[bkey]
        dtypes = sorted({e.get("data_type", "") for e in evs if e.get("data_type")})
        cats = sorted({e["category"] for e in evs})
        w_maps = sorted({e["map_path"] for e in evs if e["op"] == "write"}, key=lambda m: map_order_idx.get(m, 999))
        r_maps = sorted({e["map_path"] for e in evs if e["op"] == "read"}, key=lambda m: map_order_idx.get(m, 999))
        has_have = any(e["op"] == "have" for e in evs)
        w_vars_c: Counter[str] = Counter()
        r_vars_c: Counter[str] = Counter()
        for e in evs:
            bv = e.get("bound_var")
            if bv:
                bbase = bv.split("[")[0]
                if e["op"] == "write":
                    w_vars_c[bbase] += 1
                elif e["op"] == "read":
                    r_vars_c[bbase] += 1
        all_bvars = [v for v, _ in (w_vars_c + r_vars_c).most_common()]

        # Aggregate semantics from var_semantics_by_map across maps where this key is used
        key_maps = set(w_maps) | set(r_maps)
        w_trigs: list[dict[str, Any]] = []
        c_funcs: list[dict[str, Any]] = []
        c_api_totals: Counter[str] = Counter()
        rc_merged: dict[str, dict[str, str]] = {}
        w_events_set: set[str] = set()
        text_hints: list[str] = []
        seen_wt: set[tuple[str, str]] = set()
        seen_cf: set[tuple[str, str]] = set()

        for mp in sorted(key_maps, key=lambda m: map_order_idx.get(m, 999)):
            mp_sem = var_semantics_by_map.get(mp, {})
            for bv in all_bvars:
                if not bv.startswith("udg_"):
                    continue
                vsem = mp_sem.get(bv)
                if not vsem:
                    continue
                for wt in vsem.get("writers", []):
                    tk = (wt["map_path"], wt["function"])
                    if tk not in seen_wt and len(w_trigs) < 8:
                        seen_wt.add(tk)
                        w_trigs.append(wt)
                for cf in vsem.get("consumers", []):
                    ck = (cf["map_path"], cf["function"])
                    if ck not in seen_cf and len(c_funcs) < 10:
                        seen_cf.add(ck)
                        c_funcs.append(cf)
                for an, cnt in vsem.get("consumer_api_counts", {}).items():
                    c_api_totals[an] += cnt
                for rc in vsem.get("resolved_rawcodes", []):
                    rc_merged.setdefault(rc["rawcode"], rc)
                w_events_set.update(vsem.get("events", []))
                for th in vsem.get("text_hints", []):
                    if th not in text_hints and len(text_hints) < 4:
                        text_hints.append(th)

        bare_key_catalog[bkey] = {
            "key": bkey,
            "data_types": dtypes,
            "categories": cats,
            "writer_maps": w_maps,
            "reader_maps": r_maps,
            "write_count": sum(1 for e in evs if e["op"] == "write"),
            "read_count": sum(1 for e in evs if e["op"] == "read"),
            "have_count": sum(1 for e in evs if e["op"] == "have"),
            "has_have_stored_guard": has_have,
            "bound_vars": all_bvars,
            "write_vars": dict(w_vars_c),
            "read_vars": dict(r_vars_c),
            "writer_triggers": w_trigs,
            "consumer_functions": c_funcs,
            "consumer_api_counts": dict(c_api_totals.most_common(10)),
            "resolved_rawcodes": list(rc_merged.values())[:10],
            "writer_events": sorted(w_events_set),
            "text_hints": text_hints,
        }

    prefix_family_summary = _group_prefix_families(bare_key_catalog)

    # ---------------- Generic Engineering Anomaly Detection ----------------
    anomalies: list[dict[str, Any]] = []

    def _pick_rep_event(ev_list: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
        """Prefer an active event if any exists in ev_list; return (rep_event, reachability)."""
        for e in ev_list:
            if e.get("trigger_reachability", "active") == "active":
                return e, "active"
        return ev_list[0], "dead_uncalled"

    # 1. ORPHAN_READ_CATEGORY
    for cat in sorted(orphan_read_cats):
        for rm in sorted(cat_readers[cat].keys(), key=lambda m: map_order_idx.get(m, 999)):
            sample_evs = [
                e for e in concrete_events
                if e["op"] == "read" and e["category"] == cat and e["map_path"] == rm
            ]
            ev0, reach_st = _pick_rep_event(sample_evs)
            anomalies.append({
                "anomaly_type": "ORPHAN_READ_CATEGORY",
                "severity": "high",
                "trigger_reachability": reach_st,
                "category": cat,
                "key": ev0["key"],
                "map_path": rm,
                "function": ev0["function"],
                "line_no": ev0["line_no"],
                "raw_line": ev0["raw_line"],
                "detail": (
                    f"MissionKey '{cat}' 在本战役任何地图中均无写入，但 {rm} 从中读取了 "
                    f"{len(cat_readers[cat][rm])} 个键（共 {len(sample_evs)} 次读取，如 '{ev0['key']}'），将始终返回默认值。"
                ),
            })

    # 2. ORPHAN_WRITE_CATEGORY
    for cat in sorted(orphan_write_cats):
        for wm in sorted(cat_writers[cat].keys(), key=lambda m: map_order_idx.get(m, 999)):
            sample_evs = [
                e for e in concrete_events
                if e["op"] == "write" and e["category"] == cat and e["map_path"] == wm
            ]
            ev0, reach_st = _pick_rep_event(sample_evs)
            anomalies.append({
                "anomaly_type": "ORPHAN_WRITE_CATEGORY",
                "severity": "medium",
                "trigger_reachability": reach_st,
                "category": cat,
                "key": ev0["key"],
                "map_path": wm,
                "function": ev0["function"],
                "line_no": ev0["line_no"],
                "raw_line": ev0["raw_line"],
                "detail": (
                    f"MissionKey '{cat}' 由 {wm} 写入了 {len(cat_writers[cat][wm])} 个键"
                    f"（共 {len(sample_evs)} 次写入），但本战役中没有任何地图读取该 MissionKey。"
                ),
            })

    # 3. VAR_KEY_MISMATCH (generic cross-key canonical variable collision + read/write var divergence)
    # Determine canonical udg_* variable for each bare key (prioritize write-consistent var if read diverges!)
    key_canon_var: dict[str, str] = {}
    key_write_canon: dict[str, str] = {}
    key_read_canon: dict[str, str] = {}
    var_to_canon_keys: dict[str, set[str]] = defaultdict(set)
    for bkey, rec in bare_key_catalog.items():
        wc = Counter({v: c for v, c in rec["write_vars"].items() if v.startswith("udg_")})
        rc = Counter({v: c for v, c in rec["read_vars"].items() if v.startswith("udg_")})
        if wc:
            wv, wcnt = wc.most_common(1)[0]
            if wcnt >= 2 and wcnt / sum(wc.values()) >= 0.7:
                key_write_canon[bkey] = wv
        if rc:
            rv, rcnt = rc.most_common(1)[0]
            if rcnt >= 2 and rcnt / sum(rc.values()) >= 0.7:
                key_read_canon[bkey] = rv
        vc = wc + rc
        if vc:
            # Prefer consistent write variable as ground-truth owner when read/write diverge
            if bkey in key_write_canon:
                key_canon_var[bkey] = key_write_canon[bkey]
                var_to_canon_keys[key_write_canon[bkey]].add(bkey)
            else:
                top_v, top_c = vc.most_common(1)[0]
                if top_c >= 2 and top_c / sum(vc.values()) >= 0.5:
                    key_canon_var[bkey] = top_v
                    var_to_canon_keys[top_v].add(bkey)

    # Also compute canonical variable stem per numbered prefix family
    family_canon_stem: dict[str, str] = {}
    key_to_family: dict[str, str] = {}
    for fam in prefix_family_summary:
        if fam["match_kind"] != "prefix_numbered":
            continue
        stems: Counter[str] = Counter()
        for k in fam["keys"]:
            key_to_family[k] = fam["family_id"]
            if k in key_canon_var:
                stems[_extract_var_stem(key_canon_var[k])] += 1
        if stems:
            top_s, top_sc = stems.most_common(1)[0]
            if top_sc >= 2 and top_sc / sum(stems.values()) >= 0.6:
                family_canon_stem[fam["family_id"]] = top_s

    seen_vkm: set[tuple[str, int, str, str]] = set()
    # Systemic read/write variable divergence (e.g., MDE12 writes udg_Madier12 but reads into udg_Madier11!)
    systemic_rw_reported: set[tuple[str, str]] = set()
    for bkey, wv in sorted(key_write_canon.items()):
        rv = key_read_canon.get(bkey)
        if rv and rv != wv:
            other_keys_real = {ok for ok in (var_to_canon_keys.get(rv, set()) - {bkey}) if ok.lower() != bkey.lower()}
            if other_keys_real:
                r_evs = [
                    e for e in concrete_events
                    if e["op"] == "read" and e["key"] == bkey and (e.get("bound_var") or "").split("[")[0] == rv
                ]
                if r_evs:
                    ev0, reach_st = _pick_rep_event(r_evs)
                    systemic_rw_reported.add((bkey, rv))
                    affected_maps = sorted({e["map_path"] for e in r_evs})
                    anomalies.append({
                        "anomaly_type": "VAR_KEY_MISMATCH",
                        "severity": "high",
                        "trigger_reachability": reach_st,
                        "category": ev0["category"],
                        "key": bkey,
                        "map_path": ev0["map_path"],
                        "function": ev0["function"],
                        "line_no": ev0["line_no"],
                        "raw_line": ev0["raw_line"],
                        "detail": (
                            f"系统性读写串变量：键 '{bkey}' 写入端始终绑定 {wv}，但读取端在 {len(affected_maps)} 张图"
                            f"（共 {len(r_evs)} 次，如 {ev0['map_path']}:L{ev0['line_no']}）均误读入 {rv}"
                            f"（{rv} 实为键 {sorted(other_keys_real)} 的主变量），导致原键数据丢失并覆盖邻键！"
                        ),
                    })

    for ev in concrete_events:
        if ev["op"] not in ("read", "write"):
            continue
        bv = ev.get("bound_var")
        if not bv or not bv.startswith("udg_"):
            continue
        bbase = bv.split("[")[0]
        k = ev["key"]
        if (k, bbase) in systemic_rw_reported:
            continue
        canon_v = key_canon_var.get(k)
        # Signal A: bbase != key's canonical var AND bbase is the canonical var of a DIFFERENT key
        other_keys = var_to_canon_keys.get(bbase, set()) - {k}
        other_keys_real = {ok for ok in other_keys if ok.lower() != k.lower()}
        if canon_v and bbase != canon_v and other_keys_real:
            sig = (ev["map_path"], ev["line_no"], k, bbase)
            if sig not in seen_vkm:
                seen_vkm.add(sig)
                anomalies.append({
                    "anomaly_type": "VAR_KEY_MISMATCH",
                    "severity": "high",
                    "trigger_reachability": ev.get("trigger_reachability", "active"),
                    "category": ev["category"],
                    "key": k,
                    "map_path": ev["map_path"],
                    "function": ev["function"],
                    "line_no": ev["line_no"],
                    "raw_line": ev["raw_line"],
                    "detail": (
                        f"键 '{k}'（常规绑定 {canon_v}）在 {ev['op']} 时误绑变量 {bbase}，"
                        f"而 {bbase} 实为键 {sorted(other_keys_real)} 的主绑定变量（典型复制粘贴串变量错误）。"
                    ),
                })
            continue
        # Signal B: key belongs to a numbered prefix family with a clear canonical var stem,
        # yet this event binds a var belonging to a DIFFERENT key's canonical var
        fam_id = key_to_family.get(k)
        if fam_id and fam_id in family_canon_stem:
            expected_stem = family_canon_stem[fam_id]
            actual_stem = _extract_var_stem(bbase)
            if actual_stem != expected_stem and other_keys_real:
                sig = (ev["map_path"], ev["line_no"], k, bbase)
                if sig not in seen_vkm:
                    seen_vkm.add(sig)
                    anomalies.append({
                        "anomaly_type": "VAR_KEY_MISMATCH",
                        "severity": "high",
                        "trigger_reachability": ev.get("trigger_reachability", "active"),
                        "category": ev["category"],
                        "key": k,
                        "map_path": ev["map_path"],
                        "function": ev["function"],
                        "line_no": ev["line_no"],
                        "raw_line": ev["raw_line"],
                        "detail": (
                            f"前缀族 '{fam_id}' 的键 '{k}'（同族常规变量词干 '{expected_stem}*'）"
                            f"在 {ev['op']} 时误绑了其他键 {sorted(other_keys_real)} 的变量 {bbase}。"
                        ),
                    })

    # 4. CASE_TYPO_KEY (keys differing only by ASCII casing; WC3 GameCache is case-sensitive)
    lower_key_groups: dict[str, Counter[str]] = defaultdict(Counter)
    for ev in concrete_events:
        if ev["op"] in ("read", "write"):
            lower_key_groups[ev["key"].lower()][ev["key"]] += 1
    for low_k, variants in sorted(lower_key_groups.items()):
        if len(variants) < 2:
            continue
        ordered_vars = variants.most_common()
        dominant_key = ordered_vars[0][0]
        for minor_key, cnt in ordered_vars[1:]:
            m_evs = [
                e for e in concrete_events
                if e["op"] in ("read", "write") and e["key"] == minor_key
            ]
            # Emit each distinct (map_path, op, category) occurrence so every typo site is pinpointed
            seen_site: set[tuple[str, str, str]] = set()
            for mev in m_evs:
                site = (mev["map_path"], mev["op"], mev["category"])
                if site in seen_site:
                    continue
                seen_site.add(site)
                anomalies.append({
                    "anomaly_type": "CASE_TYPO_KEY",
                    "severity": "high",
                    "trigger_reachability": mev.get("trigger_reachability", "active"),
                    "category": mev["category"],
                    "key": minor_key,
                    "map_path": mev["map_path"],
                    "function": mev["function"],
                    "line_no": mev["line_no"],
                    "raw_line": mev["raw_line"],
                    "detail": (
                        f"大小写拼写分裂：键 '{minor_key}'（出现 {cnt} 次）与主拼写 '{dominant_key}'"
                        f"（出现 {ordered_vars[0][1]} 次）仅差大小写；WC3 GameCache 键名区分大小写，读写将无法匹配。"
                    ),
                })

    # 5. GLOBAL_SLOT_POLLUTION
    for cat in sorted(global_shared_cats):
        w_maps = sorted(cat_writers[cat].keys(), key=lambda m: map_order_idx.get(m, 999))
        r_maps = sorted(cat_readers[cat].keys(), key=lambda m: map_order_idx.get(m, 999))
        rep_evs = [e for e in concrete_events if e["op"] == "write" and e["category"] == cat]
        if not rep_evs:
            rep_evs = [e for e in concrete_events if e["category"] == cat]
        if not rep_evs:
            continue
        active_w_maps = {
            e["map_path"] for e in concrete_events
            if e["op"] == "write" and e["category"] == cat and e.get("trigger_reachability", "active") == "active"
        }
        active_r_maps = {
            e["map_path"] for e in concrete_events
            if e["op"] == "read" and e["category"] == cat and e.get("trigger_reachability", "active") == "active"
        }
        if len(active_w_maps) < 4 or len(active_r_maps) < 4:
            g_reach = "dead_uncalled"
            dead_evs = [e for e in rep_evs if e.get("trigger_reachability") == "dead_uncalled"]
            ev0 = dead_evs[0] if dead_evs else rep_evs[0]
            g_detail = (
                f"MissionKey '{cat}' 静态统计遭 {len(w_maps)} 张图写入、{len(r_maps)} 张图读取"
                f"（涉及 {categories_detail[cat]['shared_keys_count']} 个共享键），但剔除死触发器后现役仅 "
                f"{len(active_w_maps)} 图写 / {len(active_r_maps)} 图读，主要由未调用模板死触发器造成。"
            )
        else:
            g_reach = "active"
            ev0, _ = _pick_rep_event(rep_evs)
            g_detail = (
                f"MissionKey '{cat}' 被当作全局共享槽位，遭 {len(w_maps)} 张图写入、{len(r_maps)} 张图读取"
                f"（现役 {len(active_w_maps)} 图写 / {len(active_r_maps)} 图读，涉及 "
                f"{categories_detail[cat]['shared_keys_count']} 个共享键）；重玩旧关或选关跳转会覆盖后续章节状态。"
            )
        anomalies.append({
            "anomaly_type": "GLOBAL_SLOT_POLLUTION",
            "severity": "medium",
            "trigger_reachability": g_reach,
            "category": cat,
            "key": ev0["key"],
            "map_path": ev0["map_path"],
            "function": ev0["function"],
            "line_no": ev0["line_no"],
            "raw_line": ev0["raw_line"],
            "detail": g_detail,
        })

    # 6. MISSING_FALLBACK_GUARD (per map that reads GC without any HaveStored* guard)
    for ch in per_chapter_stats:
        if ch["read_count"] > 0 and ch["have_count"] == 0:
            mp = ch["map_path"]
            map_reads = [e for e in all_events if e["map_path"] == mp and e["op"] == "read" and not e.get("resolved_from_helper")]
            if map_reads:
                first_r, reach_st = _pick_rep_event(map_reads)
                anomalies.append({
                    "anomaly_type": "MISSING_FALLBACK_GUARD",
                    "severity": "medium",
                    "trigger_reachability": reach_st,
                    "category": str(first_r.get("category", "")),
                    "key": str(first_r.get("key", "")),
                    "map_path": mp,
                    "function": first_r["function"],
                    "line_no": first_r["line_no"],
                    "raw_line": first_r["raw_line"],
                    "detail": (
                        f"地图 {mp} 共执行 {ch['read_count']} 次 GameCache 读取，但 HaveStored* 防护次数为 0；"
                        f"玩家选关直进或跨版本缓存缺失时将直接读到 0/false/null 导致缺英雄或零军费。"
                    ),
                })

    # 7. DEAD_KEY_NEVER_READ (inside live categories so we don't duplicate ORPHAN_WRITE_CATEGORY)
    for (cat, key), w_evs in sorted(pair_writers.items()):
        if cat in orphan_write_cats:
            continue
        if (cat, key) not in pair_readers:
            ev0, reach_st = _pick_rep_event(w_evs)
            anomalies.append({
                "anomaly_type": "DEAD_KEY_NEVER_READ",
                "severity": "low",
                "trigger_reachability": reach_st,
                "category": cat,
                "key": key,
                "map_path": ev0["map_path"],
                "function": ev0["function"],
                "line_no": ev0["line_no"],
                "raw_line": ev0["raw_line"],
                "detail": (
                    f"在活跃 MissionKey '{cat}' 中，键 '{key}' 被写入 {len(w_evs)} 次（如 {ev0['map_path']}），"
                    f"但在该 MissionKey 下从未被任何地图读取。"
                ),
            })

    # 8. PHANTOM_KEY_NEVER_WRITTEN (inside live categories without unexpanded dynamic writes)
    for (cat, key), r_evs in sorted(pair_readers.items()):
        if cat in orphan_read_cats:
            continue
        if (cat, key) not in pair_writers:
            if bool(cat_dyn_writers.get(cat)):
                # Category has dynamic writers; skip only if dynamic writes were NOT statically expanded
                if not any(e["op"] == "write" and e["category"] == cat and e.get("resolved_from_helper") for e in concrete_events):
                    continue
            ev0, reach_st = _pick_rep_event(r_evs)
            anomalies.append({
                "anomaly_type": "PHANTOM_KEY_NEVER_WRITTEN",
                "severity": "high",
                "trigger_reachability": reach_st,
                "category": cat,
                "key": key,
                "map_path": ev0["map_path"],
                "function": ev0["function"],
                "line_no": ev0["line_no"],
                "raw_line": ev0["raw_line"],
                "detail": (
                    f"在活跃 MissionKey '{cat}' 中，{ev0['map_path']} 读取了键 '{key}'（共 {len(r_evs)} 次），"
                    f"但本战役从未向 ({cat}, {key}) 写入过数据。"
                ),
            })

    # 9. NGPLUS_BACKEDGE (dedicated non-global category where later map writes and earlier map reads)
    seen_ng_cat: set[str] = set()
    for edge in graph_edges:
        if edge["edge_type"] != "ngplus_backedge":
            continue
        cat = edge["category"]
        if cat in seen_ng_cat:
            continue
        seen_ng_cat.add(cat)
        wm, rm = edge["from_map"], edge["to_map"]
        r_evs = [e for e in concrete_events if e["op"] == "read" and e["category"] == cat and e["map_path"] == rm]
        w_evs = [e for e in concrete_events if e["op"] == "write" and e["category"] == cat and e["map_path"] == wm]
        ref_ev = None
        reach_st = "active"
        if r_evs and w_evs:
            r0, r_st = _pick_rep_event(r_evs)
            _w0, w_st = _pick_rep_event(w_evs)
            ref_ev = r0
            reach_st = "active" if (r_st == "active" and w_st == "active") else "dead_uncalled"
        elif r_evs or w_evs:
            ref_ev, reach_st = _pick_rep_event(r_evs or w_evs)
        if ref_ev:
            anomalies.append({
                "anomaly_type": "NGPLUS_BACKEDGE",
                "severity": "info",
                "trigger_reachability": reach_st,
                "category": cat,
                "key": ref_ev["key"],
                "map_path": ref_ev["map_path"],
                "function": ref_ev["function"],
                "line_no": ref_ev["line_no"],
                "raw_line": ref_ev["raw_line"],
                "detail": (
                    f"二周目回边（NG+）：后置关卡 {wm}（序 #{map_order_idx.get(wm)}）写入 MissionKey '{cat}'，"
                    f"前置关卡 {rm}（序 #{map_order_idx.get(rm)}）读取其 {edge['shared_keys_count']} 个键"
                    f"（如 {ref_ev['key']} -> {ref_ev.get('bound_var') or '-'}）。"
                ),
            })

    # 10. W3F_NEXT_LEVEL_MISMATCH (verify war3campaign.w3f button order aligns with per-map SetNextLevelBJ)
    w3f_chapters = sorted([c for c in per_chapter_stats if c.get("in_w3f")], key=lambda c: int(c.get("order_idx", 0)))
    known_map_names = {Path(c["map_path"]).name.lower() for c in per_chapter_stats}
    for idx_c, ch in enumerate(w3f_chapters):
        nls = ch.get("next_levels") or []
        if not nls:
            continue
        if idx_c < len(w3f_chapters) - 1:
            expected_next = Path(w3f_chapters[idx_c + 1]["map_path"]).name
            if not any(Path(nl).name.lower() == expected_next.lower() for nl in nls):
                anomalies.append({
                    "anomaly_type": "W3F_NEXT_LEVEL_MISMATCH",
                    "severity": "high",
                    "trigger_reachability": "active",
                    "category": "SetNextLevel",
                    "key": expected_next,
                    "map_path": ch["map_path"],
                    "function": "SetNextLevelBJ",
                    "line_no": 0,
                    "raw_line": ", ".join(nls),
                    "detail": (
                        f"war3campaign.w3f 顺序指定 {ch['map_path']} 下一关为 {expected_next}，"
                        f"但地图内 SetNextLevel 实际指向 {nls}，两者不一致。"
                    ),
                })
        else:
            for nl in nls:
                if Path(nl).name.lower() not in known_map_names:
                    anomalies.append({
                        "anomaly_type": "W3F_NEXT_LEVEL_MISMATCH",
                        "severity": "high",
                        "trigger_reachability": "active",
                        "category": "SetNextLevel",
                        "key": str(nl),
                        "map_path": ch["map_path"],
                        "function": "SetNextLevelBJ",
                        "line_no": 0,
                        "raw_line": str(nl),
                        "detail": f"终章 {ch['map_path']} 仍调用无效或包外跳转 SetNextLevel({nl})。",
                    })

    # ---------------- Top-Level Summary ----------------
    raw_all_events = [e for e in all_events if not e.get("resolved_from_helper")]
    dead_events_cnt = sum(1 for e in raw_all_events if e.get("trigger_reachability") == "dead_uncalled")
    active_events_cnt = len(raw_all_events) - dead_events_cnt
    op_totals = Counter(e["op"] for e in raw_all_events)
    gc_files_used = sorted({e["cache_file"] for e in raw_all_events if e["op"] == "init" and e.get("cache_file")})
    maps_with_gc = sum(
        1 for c in per_chapter_stats
        if (c["read_count"] + c["write_count"] + c["init_count"] + c["save_count"]) > 0
    )
    maps_reading = sum(1 for c in per_chapter_stats if c["read_count"] > 0)
    maps_guarded = sum(1 for c in per_chapter_stats if c["read_count"] > 0 and c["have_count"] > 0)
    anom_counts = Counter(a["anomaly_type"] for a in anomalies)
    active_anoms = [a for a in anomalies if a.get("trigger_reachability", "active") == "active"]
    dead_anoms = [a for a in anomalies if a.get("trigger_reachability") == "dead_uncalled"]
    active_anom_counts = Counter(a["anomaly_type"] for a in active_anoms)

    summary = {
        "schema_version": LINEAGE_SCHEMA_VERSION,
        "study_id": eff_study_id,
        "w3n_source": str(w3n_path),
        "w3n_sha256": sha_full,
        "campaign_name": camp_name,
        "campaign_author": camp_author,
        "maps_total": len(per_chapter_stats),
        "maps_with_gc": maps_with_gc,
        "gc_files_used": gc_files_used,
        "total_gc_events": len(raw_all_events),
        "active_events_count": active_events_cnt,
        "dead_uncalled_events_count": dead_events_cnt,
        "counts_by_op": dict(op_counts_sorted(op_totals)),
        "total_categories": len(all_cats),
        "total_category_key_pairs": len(set(pair_writers.keys()) | set(pair_readers.keys())),
        "total_bare_keys": len(bare_key_catalog),
        "prefix_families_count": len(prefix_family_summary),
        "maps_reading_gc": maps_reading,
        "maps_with_have_stored_guard": maps_guarded,
        "have_stored_guard_ratio": round(maps_guarded / maps_reading, 4) if maps_reading else 1.0,
        "unmatched_gc_lines_count": len(all_unmatched),
        "anomaly_total": len(anomalies),
        "active_anomalies_count": len(active_anoms),
        "dead_uncalled_anomalies_count": len(dead_anoms),
        "anomaly_counts_by_type": dict(sorted(anom_counts.items())),
        "active_anomaly_counts_by_type": dict(sorted(active_anom_counts.items())),
        "w3f_next_level_chain_consistent": (anom_counts.get("W3F_NEXT_LEVEL_MISMATCH", 0) == 0),
    }

    return {
        "summary": summary,
        "per_chapter_stats": per_chapter_stats,
        "category_graph": {
            "nodes": [
                {
                    "order_idx": c["order_idx"],
                    "map_path": c["map_path"],
                    "chapter_label": c["chapter_label"],
                    "title": c["title"],
                }
                for c in per_chapter_stats
            ],
            "categories": categories_detail,
            "edges": graph_edges,
        },
        "bare_key_catalog": bare_key_catalog,
        "prefix_family_summary": prefix_family_summary,
        "engineering_anomalies": anomalies,
        "unmatched_gc_lines": all_unmatched,
    }


def op_counts_sorted(c: Counter[str]) -> list[tuple[str, int]]:
    order = ["init", "reload", "save", "write", "read", "have", "flush_cache", "flush_mission", "flush_key", "sync"]
    items = [(k, c.get(k, 0)) for k in order if c.get(k, 0) > 0]
    for k, v in sorted(c.items()):
        if k not in order and v > 0:
            items.append((k, v))
    return items


def _mermaid_safe_id(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not s or s[0].isdigit():
        s = "M_" + s
    return s


def render_markdown_report(doc: dict[str, Any]) -> str:
    s = doc["summary"]
    lines: list[str] = []
    lines.append(f"# GameCache 跨关继承血缘与工程审计报告：{s['campaign_name']}")
    lines.append("")
    lines.append(f"- **研究编号**：`{s['study_id']}`")
    lines.append(f"- **源战役包（只读）**：`{s['w3n_source']}`（SHA256 前16位：`{s['w3n_sha256'][:16]}`）")
    lines.append(f"- **地图总数 / 含 GameCache 地图**：{s['maps_total']} / {s['maps_with_gc']}")
    lines.append(f"- **缓存文件名（.w3v）**：{', '.join(f'`{x}`' for x in s['gc_files_used']) or '无'}")
    lines.append(
        f"- **总调用事件数**：{s['total_gc_events']}（现役 `{s.get('active_events_count', s['total_gc_events'])}` / "
        f"未调用死模板 `{s.get('dead_uncalled_events_count', 0)}`；明细：`{json.dumps(s['counts_by_op'], ensure_ascii=False)}`）"
    )
    lines.append(
        f"- **MissionKey 槽位数 / (槽位,键)对 / 去重裸键数**："
        f"{s['total_categories']} / {s['total_category_key_pairs']} / {s['total_bare_keys']}"
    )
    lines.append(
        f"- **HaveStored 防护覆盖率**：{s['maps_with_have_stored_guard']} / {s['maps_reading_gc']} "
        f"({s['have_stored_guard_ratio']*100:.1f}%)"
    )
    lines.append(f"- **未匹配 GC 可疑行（unmatched_gc_lines）**：`{s['unmatched_gc_lines_count']}`")
    if "w3f_next_level_chain_consistent" in s:
        lines.append(f"- **w3f 与 SetNextLevel 跳转链一致**：`{s['w3f_next_level_chain_consistent']}`")
    lines.append(
        f"- **工程异常总计**：{s['anomaly_total']} 条（现役 `{s.get('active_anomalies_count', s['anomaly_total'])}` / "
        f"未调用死模板 `{s.get('dead_uncalled_anomalies_count', 0)}`；"
        f"现役分类：`{json.dumps(s.get('active_anomaly_counts_by_type', {}), ensure_ascii=False)}`）"
    )
    lines.append("")

    # 1. Mermaid MissionKey flow diagram
    lines.append("## 1. MissionKey 跨关流向图（Mermaid）")
    lines.append("")
    lines.append("```mermaid")
    lines.append("flowchart LR")
    nodes = doc["category_graph"]["nodes"]
    for n in nodes:
        nid = _mermaid_safe_id(n["map_path"])
        lbl = f"#{n['order_idx']} {n['map_path']}"
        if n["title"]:
            lbl += f" ({n['title'][:14]})"
        lbl = lbl.replace('"', "'")
        lines.append(f'  {nid}["{lbl}"]')

    # Render non-global direct edges + summarize global buses as hub nodes to keep diagram readable
    cats = doc["category_graph"]["categories"]
    for cat_name, cinfo in cats.items():
        if cinfo["category_role"] == "global_shared_channel":
            cid = _mermaid_safe_id(f"BUS_{cat_name}")
            lines.append(f'  {cid}(("全局槽 {cat_name} | 共享{cinfo["shared_keys_count"]}键"))')
            for w in cinfo["writers"]:
                lines.append(f'  {_mermaid_safe_id(w["map_path"])} -.写{w["keys_count"]}.-> {cid}')
            for r in cinfo["readers"]:
                lines.append(f'  {cid} -.读{r["keys_count"]}.-> {_mermaid_safe_id(r["map_path"])}')

    for edge in doc["category_graph"]["edges"]:
        et = edge["edge_type"]
        if et == "global_shared_channel":
            continue
        cat_lbl = f"{edge['category']} ({edge['shared_keys_count']}键)"
        if et == "orphan_read":
            oid = _mermaid_safe_id(f"ORPHAN_R_{edge['category']}")
            lines.append(f'  {oid}["[孤儿读源] {edge["category"]}"]')
            lines.append(f'  {oid} -.读{edge["shared_keys_count"]}.-> {_mermaid_safe_id(edge["to_map"])}')
        elif et == "orphan_write":
            oid = _mermaid_safe_id(f"ORPHAN_W_{edge['category']}")
            lines.append(f'  {oid}["[孤儿写汇] {edge["category"]}"]')
            lines.append(f'  {_mermaid_safe_id(edge["from_map"])} -.写{edge["shared_keys_count"]}.-> {oid}')
        elif et == "ngplus_backedge":
            lines.append(
                f'  {_mermaid_safe_id(edge["from_map"])} == "NG+回边:{cat_lbl}" ==> {_mermaid_safe_id(edge["to_map"])}'
            )
        elif et == "self_persist":
            lines.append(
                f'  {_mermaid_safe_id(edge["from_map"])} -. "自持久化:{cat_lbl}" .-> {_mermaid_safe_id(edge["to_map"])}'
            )
        else:
            lines.append(
                f'  {_mermaid_safe_id(edge["from_map"])} --> |"{cat_lbl}"| {_mermaid_safe_id(edge["to_map"])}'
            )
    lines.append("```")
    lines.append("")

    # 2. Per-chapter stats table
    lines.append("## 2. 逐关 GameCache 调用统计表")
    lines.append("")
    lines.append("| 序 | 地图文件 | 章节/标题 | .w3v | Init | Reload | Save | 写(键) | 读(键) | Have | 写槽位 | 读槽位 | 漏行 |")
    lines.append("|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|---|---:|")
    for c in doc["per_chapter_stats"]:
        title_col = _clean_text(f"{c['chapter_label']} {c['title']}", 28)
        w3v_col = ", ".join(c["gc_files"]) or "-"
        wcats = ", ".join(c["categories_written"][:4]) + ("..." if len(c["categories_written"]) > 4 else "")
        rcats = ", ".join(c["categories_read"][:4]) + ("..." if len(c["categories_read"]) > 4 else "")
        lines.append(
            f"| {c['order_idx']} | `{c['map_path']}` | {title_col or '-'} | `{w3v_col}` | "
            f"{c['init_count']} | {c['reload_count']} | {c['save_count']} | "
            f"{c['write_count']}({c['unique_keys_written_count']}) | {c['read_count']}({c['unique_keys_read_count']}) | "
            f"{c['have_count']} | {wcats or '-'} | {rcats or '-'} | {c['unmatched_count']} |"
        )
    lines.append("")

    # 3. Prefix family decoding table
    lines.append("## 3. 键前缀族与下游语义自动解码表")
    lines.append("")
    lines.append("| 键族 | 形态 | 键数 | 类型 | 绑定变量示例 | 推断语义角色 | 解码中文科技/单位/技能样本 |")
    lines.append("|---|---|---:|---|---|---|---|")
    for fam in doc["prefix_family_summary"]:
        bvars = ", ".join(f"`{v}`" for v in fam["bound_vars_sample"][:4]) or "-"
        rc_names = "、".join(
            f"{r['name']}(`{r['rawcode']}`)" for r in fam["resolved_rawcodes"][:5]
        ) or "-"
        lines.append(
            f"| `{fam['family_id']}` | `{fam['pattern']}` | {fam['key_count']} | "
            f"{','.join(fam['data_types']) or '-'} | {bvars} | {fam['inferred_role']} | {rc_names} |"
        )
    lines.append("")

    # 3.1 Key-level details for key standalone/named families
    lines.append("### 3.1 重点键触发语义摘录")
    lines.append("")
    lines.append("| 裸键 | 类型 | 写图数/读图数 | 绑定变量 | 写入触发器 | 下游消费 API | 解码中文对象 |")
    lines.append("|---|---|---:|---|---|---|---|")
    for k, rec in sorted(
        doc["bare_key_catalog"].items(),
        key=lambda kv: (-(kv[1]["read_count"] + kv[1]["write_count"]), kv[0]),
    )[:50]:
        wt = ", ".join(f"`{w['function']}`" for w in rec["writer_triggers"][:2]) or "-"
        ca = ", ".join(f"`{a}`" for a in list(rec["consumer_api_counts"].keys())[:3]) or "-"
        rc = "、".join(f"{r['name']}(`{r['rawcode']}`)" for r in rec["resolved_rawcodes"][:3]) or "-"
        bv = ", ".join(f"`{v}`" for v in rec["bound_vars"][:3]) or "-"
        lines.append(
            f"| `{k}` | {','.join(rec['data_types'])} | {len(rec['writer_maps'])}/{len(rec['reader_maps'])} | "
            f"{bv} | {wt} | {ca} | {rc} |"
        )
    lines.append("")

    # 4. Engineering anomalies table
    lines.append("## 4. 工程缺陷与暗坑行级取证表")
    lines.append("")
    if not doc["engineering_anomalies"]:
        lines.append("未检测到工程异常。")
    else:
        lines.append("| 触发器状态 | 严重度 | 异常类型 | MissionKey | 键名 | 地图:行号 | 函数 | 说明与源码证据 |")
        lines.append("|---|---|---|---|---|---|---|---|")
        reach_rank = {"active": 0, "dead_uncalled": 1}
        sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_anoms = sorted(
            doc["engineering_anomalies"],
            key=lambda a: (
                reach_rank.get(a.get("trigger_reachability", "active"), 9),
                sev_rank.get(a["severity"], 9),
                a["anomaly_type"],
                a["map_path"],
                a["line_no"],
            ),
        )
        for a in sorted_anoms:
            raw_esc = a["raw_line"].replace("|", "\\|")[:100]
            det_esc = a["detail"].replace("|", "\\|")
            r_tag = a.get("trigger_reachability", "active")
            lines.append(
                f"| `{r_tag}` | `{a['severity']}` | `{a['anomaly_type']}` | `{a['category']}` | `{a['key']}` | "
                f"`{a['map_path']}:L{a['line_no']}` | `{a['function']}` | {det_esc} `<{raw_esc}>` |"
            )
    lines.append("")

    # 5. Unmatched GC lines
    if doc["unmatched_gc_lines"]:
        lines.append("## 5. 未识别 GameCache 可疑行清单")
        lines.append("")
        for u in doc["unmatched_gc_lines"][:50]:
            lines.append(f"- `{u['map_path']}:L{u['line_no']}` (`{u['function']}`): `{u['raw_line']}`")
        lines.append("")

    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyze WC3 campaign (.w3n) GameCache lineage & anomalies.")
    ap.add_argument("--w3n", type=Path, required=True, help="Path to source .w3n campaign archive (read-only).")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSON and Markdown report.")
    ap.add_argument("--study-id", type=str, default=None, help="Optional study identifier (default: w3n stem).")
    args = ap.parse_args()

    if not args.w3n.is_file():
        print(f"[ERROR] w3n file not found: {args.w3n}", file=sys.stderr)
        sys.exit(2)

    doc = analyze_gamecache_lineage(args.w3n, study_id=args.study_id)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "gamecache_lineage.json"
    md_path = args.out_dir / "gamecache_lineage_report.md"

    json_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(doc), encoding="utf-8")

    s = doc["summary"]
    print(
        f"[OK] {s['study_id']} | maps={s['maps_with_gc']}/{s['maps_total']} "
        f"| events={s['total_gc_events']}(active={s['active_events_count']},dead={s['dead_uncalled_events_count']}) "
        f"| cats={s['total_categories']} | pairs={s['total_category_key_pairs']} | bare_keys={s['total_bare_keys']} "
        f"| anomalies={s['anomaly_total']}(active={s['active_anomalies_count']},dead={s['dead_uncalled_anomalies_count']}) "
        f"| unmatched_gc_lines={s['unmatched_gc_lines_count']}"
    )
    print(f"     JSON: {json_path}")
    print(f"     MD:   {md_path}")


if __name__ == "__main__":
    main()
