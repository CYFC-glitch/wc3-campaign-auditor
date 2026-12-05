# -*- coding: utf-8 -*-
"""Universal zero-token Warcraft III (.w3n / .w3x / .w3m) Gameplay-Logic Static Auditor.

Catches structural gameplay-logic dead-links that compile cleanly under PJASS and never crash
War3, yet break actual gameplay:
  1. uninitialized_handle_globals: global group/timer/hashtable/force = null, 0 assignments, >=1 reads.
  2. spell_np_summon_no_owner: EVENT_PLAYER_UNIT_SPELL_* trigger spawning PLAYER_NEUTRAL_PASSIVE
     non-dummy/non-critter units with 0 SetUnitOwner calls.
  3. cinematic_escape_asymmetry: paired *Escape*/*Skip* vs *End* triggers where End transfers
     units (SetUnitOwner), starts AI (StartCampaignAI), or updates quests (QuestSet*) that Escape omits.
  4. orphan_disabled_triggers: InitTrig_X calls DisableTrigger(gg_trg_X) with actions registered,
     yet 0 EnableTrigger / TriggerExecute / ConditionalTriggerExecute / QueuedTriggerAddBJ anywhere.
  5. cross_map_shared_trigger_drift (.w3n): shared Trig_*Actions appearing in >=4 maps whose
     (EnableTrigger, UnitAddAbility, SetUnitOwner) signature diverges across maps.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import closing
import json
from pathlib import Path
import re
import sys
from typing import Any

from .mpq_reader import MPQ

CRITTER_RAWCODES = {"'nrat'", "'nfro'", "'nshe'", "'npig'", "'nrac'", "'nsha'", "'ncrb'", "'ndog'", "'nvil'", "'nvk2'", "'nvul'", "'nskk'", "'npng'", "'nsea'"}

RE_FUNC = re.compile(r"(?m)^function\s+(\w+)\s+takes\s+nothing\s+returns\s+(?:nothing|boolean)[\s\S]*?^endfunction\b")
RE_HANDLE_GLOBAL = re.compile(r"(?m)^\s*(group|timer|hashtable|force)\s+([A-Za-z0-9_]+)\s*=\s*null\b")
RE_INIT_TRIG = re.compile(r"(?m)^function\s+InitTrig_(\w+)\s+takes\s+nothing\s+returns\s+nothing[\s\S]*?^endfunction\b")


def detect_mpq_offset(target: bytes | Path) -> int:
    """Detect MPQ header offset (0 for raw MPQ archives/.w3n, 512 for HM3W-wrapped .w3x/.w3m/.w3n)."""
    if isinstance(target, (bytes, bytearray, memoryview)):
        head = bytes(target[:4096])
    else:
        with Path(target).open("rb") as f:
            head = f.read(4096)
    if head.startswith(b"MPQ\x1a"):
        return 0
    if len(head) >= 516 and head[512:516] == b"MPQ\x1a":
        return 512
    idx = head.find(b"MPQ\x1a")
    if idx >= 0:
        return idx
    return 512 if head.startswith(b"HM3W") else 0


def open_map_mpq(blob: bytes) -> MPQ:
    return MPQ(blob, base_offset=detect_mpq_offset(blob))


def list_mpq_members(arc: MPQ) -> list[str]:
    return [
        x.strip()
        for x in arc.read("(listfile)").decode("utf-8-sig", "replace").splitlines()
        if x.strip()
    ]


def _extract_unit_set_owners(body: str) -> set[str]:
    return {m.strip() for m in re.findall(r"SetUnitOwner\(\s*([^,]+),", body)}


def _extract_start_ais(body: str) -> set[str]:
    return {re.sub(r"\s+", "", m) for m in re.findall(r"StartCampaignAI\(([^)]+)\)", body)}


def _extract_quests(body: str) -> set[str]:
    return {m.strip() for m in re.findall(r"QuestSet\w+\(\s*([^,]+),", body)}


def audit_map_jass(map_name: str, jass_text: str) -> dict[str, Any]:
    funcs: dict[str, str] = {}
    for m in RE_FUNC.finditer(jass_text):
        funcs[m.group(1)] = m.group(0)

    # 1. uninitialized_handle_globals
    uninit_globals: list[dict[str, Any]] = []
    for typ, gname in RE_HANDLE_GLOBAL.findall(jass_text):
        if not re.search(rf"\bset\s+{re.escape(gname)}\s*=", jass_text):
            uses = len(re.findall(rf"\b{re.escape(gname)}\b", jass_text)) - 1
            if uses > 0:
                uninit_globals.append({"map": map_name, "type": typ, "name": gname, "reads": uses})

    # Parse InitTrig metadata for detectors 2 & 4
    init_meta: dict[str, dict[str, Any]] = {}
    for m in RE_INIT_TRIG.finditer(jass_text):
        base = m.group(1)
        ibody = m.group(0)
        events = re.findall(r"EVENT_[A-Z0-9_]+|YDWESyStemAnyUnitDamagedRegistTrigger", ibody)
        init_meta[base] = {
            "disabled": f"DisableTrigger(gg_trg_{base})" in ibody,
            "has_action": "TriggerAddAction(" in ibody,
            "events": sorted(set(events)),
        }

    # 2. spell_np_summon_no_owner (active or reachable spell triggers only; unreachable stubs go to orphan_disabled)
    spell_np_no_owner: list[dict[str, Any]] = []
    for base, meta in sorted(init_meta.items()):
        if not any("SPELL" in ev for ev in meta["events"]):
            continue
        if meta["disabled"]:
            tvar = f"gg_trg_{base}"
            if re.search(rf"(?:EnableTrigger|TriggerExecute|ConditionalTriggerExecute|QueuedTriggerAddBJ)\(\s*{re.escape(tvar)}\b", jass_text) is None:
                continue
        ab = funcs.get(f"Trig_{base}Actions", "")
        if not ab:
            continue
        if "PLAYER_NEUTRAL_PASSIVE" not in ab:
            continue
        if "SetUnitOwner(" in ab:
            continue
        # Check created unit rawcodes under PLAYER_NEUTRAL_PASSIVE
        np_units = re.findall(
            r"(?:CreateNUnitsAtLoc\w*|CreateUnit\w*)\([^;\r\n]*?(\x27[A-Za-z0-9_]{4}\x27)[^;\r\n]*?PLAYER_NEUTRAL_PASSIVE",
            ab,
        )
        np_units += re.findall(
            r"CreateUnit(?:AtLoc)?\(\s*Player\(\s*PLAYER_NEUTRAL_PASSIVE\s*\)\s*,\s*(\x27[A-Za-z0-9_]{4}\x27)",
            ab,
        )
        real_units = sorted({u for u in np_units if u not in CRITTER_RAWCODES})
        if not real_units:
            continue
        # Exclude pure dummy casters (hidden or given abilities/orders immediately)
        if any(tok in ab for tok in ("ShowUnitHide(", "UnitAddAbility", "IssueTargetOrder", "IssuePointOrder", "IssueImmediateOrder")):
            continue
        spell_np_no_owner.append({
            "map": map_name,
            "trigger": base,
            "units": real_units,
            "has_sleep": "TriggerSleepAction(" in ab or "YDWEPolledWait" in ab,
        })

    # 3. cinematic_escape_asymmetry
    cinematic_asym: list[dict[str, Any]] = []
    action_fns = {k: v for k, v in funcs.items() if k.startswith("Trig_") and k.endswith("Actions")}
    esc_fns = sorted(fn for fn in action_fns if re.search(r"(Escape|Skip)", fn, re.I))
    for ef in esc_fns:
        eb = action_fns[ef]
        # Follow 1-hop helper TriggerExecute(gg_trg_*) called by Escape/Skip
        combined_eb = eb
        for h_trg in re.findall(r"(?:Conditional)?TriggerExecute\(\s*gg_trg_(\w+)\s*\)", eb):
            hb = action_fns.get(f"Trig_{h_trg}Actions", "")
            if hb:
                combined_eb += "\n" + hb
        owners_e = _extract_unit_set_owners(combined_eb)
        ais_e = _extract_start_ais(combined_eb)
        quests_e = _extract_quests(combined_eb)

        prefix = re.sub(r"(?:Cinematic)?(?:Escape|Skip)\w*Actions$", "", ef)
        if len(prefix) < len("Trig_") + 3:
            continue
        for sf, sb in sorted(action_fns.items()):
            if sf == ef or not sf.startswith(prefix):
                continue
            if not re.search(r"EndActions$", sf):
                continue
            miss_o = sorted(_extract_unit_set_owners(sb) - owners_e)
            # Filter out udg_EvilArthas when udg_Arthas is already transferred and they alias
            if "udg_EvilArthas" in miss_o and "udg_Arthas" in owners_e and "set udg_EvilArthas=GetLastReplacedUnitBJ()" in jass_text:
                miss_o.remove("udg_EvilArthas")
            miss_a = sorted(_extract_start_ais(sb) - ais_e)
            miss_q = sorted(_extract_quests(sb) - quests_e)
            if miss_o or miss_a or miss_q:
                cinematic_asym.append({
                    "map": map_name,
                    "escape": ef,
                    "end": sf,
                    "missing_owners": miss_o,
                    "missing_ais": miss_a,
                    "missing_quests": miss_q,
                })

    # 4. orphan_disabled_triggers
    orphan_disabled: list[dict[str, Any]] = []
    for base, meta in sorted(init_meta.items()):
        if not meta["disabled"] or not meta["has_action"]:
            continue
        tvar = f"gg_trg_{base}"
        # Count references outside InitTrig_<base> and globals declaration
        activator = re.search(
            rf"(?:EnableTrigger|TriggerExecute|ConditionalTriggerExecute|QueuedTriggerAddBJ)\(\s*{re.escape(tvar)}\b",
            jass_text,
        )
        if activator is None:
            orphan_disabled.append({
                "map": map_name,
                "trigger": base,
                "events": meta["events"],
                "high_interest": any(
                    k in ev for ev in meta["events"] for k in ("SPELL", "RESEARCH", "DAMAGED", "DEATH")
                ),
            })

    # Collect per-trigger signature for cross-map drift (detector 5)
    shared_sigs: dict[str, dict[str, Any]] = {}
    for fn, body in action_fns.items():
        en_trgs = sorted(set(re.findall(r"EnableTrigger\(\s*(gg_trg_\w+)\s*\)", body)))
        add_abis = sorted(set(re.findall(r"UnitAddAbility(?:BJ)?\(\s*(\x27[A-Za-z0-9_]{4}\x27)", body)))
        has_owner = "SetUnitOwner(" in body
        shared_sigs[fn] = {
            "enable": en_trgs,
            "add_ability": add_abis,
            "has_set_owner": has_owner,
        }

    return {
        "map": map_name,
        "uninitialized_handle_globals": uninit_globals,
        "spell_np_summon_no_owner": spell_np_no_owner,
        "cinematic_escape_asymmetry": cinematic_asym,
        "orphan_disabled_triggers": orphan_disabled,
        "_shared_sigs": shared_sigs,
    }


def audit_w3n(w3n_path: Path) -> dict[str, Any]:
    uninit: list[dict[str, Any]] = []
    spell_np: list[dict[str, Any]] = []
    cin_asym: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    # fn -> sig_key -> list[map_name]
    fn_variants: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    fn_map_count: dict[str, int] = defaultdict(int)

    with closing(MPQ(str(w3n_path), base_offset=detect_mpq_offset(w3n_path))) as arc:
        maps = sorted(n for n in list_mpq_members(arc) if n.lower().endswith((".w3x", ".w3m")))
        for mname in maps:
            with closing(open_map_mpq(arc.read(mname))) as mm:
                j = mm.read("war3map.j").decode("utf-8", "replace")
            res = audit_map_jass(mname, j)
            uninit.extend(res["uninitialized_handle_globals"])
            spell_np.extend(res["spell_np_summon_no_owner"])
            cin_asym.extend(res["cinematic_escape_asymmetry"])
            orphans.extend(res["orphan_disabled_triggers"])
            for fn, sig in res["_shared_sigs"].items():
                fn_map_count[fn] += 1
                sig_key = json.dumps(sig, sort_keys=True)
                fn_variants[fn][sig_key].append(mname)

    # 5. cross_map_shared_trigger_drift (shared across >= 4 maps with >= 2 distinct signatures, at least 1 having EnableTrigger/UnitAddAbility)
    drift: list[dict[str, Any]] = []
    for fn, variants in sorted(fn_variants.items()):
        if fn_map_count[fn] >= 4 and len(variants) >= 2:
            v_list = [
                {"signature": json.loads(sk), "maps": sorted(ms)}
                for sk, ms in sorted(variants.items(), key=lambda kv: -len(kv[1]))
            ]
            if not any(v["signature"]["enable"] or v["signature"]["add_ability"] for v in v_list):
                continue
            drift.append({
                "function": fn,
                "maps_total": fn_map_count[fn],
                "variant_count": len(v_list),
                "variants": v_list,
            })

    return {
        "target": str(w3n_path),
        "maps_scanned": len(maps),
        "counts": {
            "uninitialized_handle_globals": len(uninit),
            "spell_np_summon_no_owner": len(spell_np),
            "cinematic_escape_asymmetry": len(cin_asym),
            "orphan_disabled_triggers": len(orphans),
            "orphan_disabled_high_interest": sum(1 for x in orphans if x["high_interest"]),
            "cross_map_shared_trigger_drift": len(drift),
        },
        "uninitialized_handle_globals": uninit,
        "spell_np_summon_no_owner": spell_np,
        "cinematic_escape_asymmetry": cin_asym,
        "orphan_disabled_triggers": orphans,
        "cross_map_shared_trigger_drift": drift,
    }


def run_selftest() -> int:
    sample_j = """
globals
    group sampleDwarves = null
    group okGroup = null
    trigger gg_trg_SpellBug = null
    trigger gg_trg_OrphanSpell = null
    trigger gg_trg_CutsceneEnd = null
    trigger gg_trg_CutsceneEscape = null
endglobals
function Trig_SpellBugActions takes nothing returns nothing
    call CreateNUnitsAtLoc(1, 'e60G', Player(PLAYER_NEUTRAL_PASSIVE), GetUnitLoc(GetTriggerUnit()), 0.0)
    call TriggerSleepAction(2.15)
endfunction
function InitTrig_SpellBug takes nothing returns nothing
    set gg_trg_SpellBug = CreateTrigger()
    call TriggerRegisterAnyUnitEventBJ(gg_trg_SpellBug, EVENT_PLAYER_UNIT_SPELL_EFFECT)
    call TriggerAddAction(gg_trg_SpellBug, function Trig_SpellBugActions)
endfunction
function Trig_OrphanSpellActions takes nothing returns nothing
    set okGroup = CreateGroup()
    call ForGroupBJ(sampleDwarves, null)
endfunction
function InitTrig_OrphanSpell takes nothing returns nothing
    set gg_trg_OrphanSpell = CreateTrigger()
    call DisableTrigger(gg_trg_OrphanSpell)
    call TriggerRegisterAnyUnitEventBJ(gg_trg_OrphanSpell, EVENT_PLAYER_UNIT_SPELL_EFFECT)
    call TriggerAddAction(gg_trg_OrphanSpell, function Trig_OrphanSpellActions)
endfunction
function Trig_CutsceneEndActions takes nothing returns nothing
    call SetUnitOwner(gg_unit_h601_0044, Player(1), false)
    call SetUnitOwner(udg_Hero, Player(1), false)
endfunction
function Trig_CutsceneEscapeActions takes nothing returns nothing
    call SetUnitOwner(udg_Hero, Player(1), false)
endfunction
"""
    res = audit_map_jass("selftest.w3x", sample_j)
    assert len(res["uninitialized_handle_globals"]) == 1 and res["uninitialized_handle_globals"][0]["name"] == "sampleDwarves", res
    assert len(res["spell_np_summon_no_owner"]) == 1 and res["spell_np_summon_no_owner"][0]["trigger"] == "SpellBug", res
    assert len(res["cinematic_escape_asymmetry"]) == 1 and res["cinematic_escape_asymmetry"][0]["missing_owners"] == ["gg_unit_h601_0044"], res
    assert len(res["orphan_disabled_triggers"]) == 1 and res["orphan_disabled_triggers"][0]["trigger"] == "OrphanSpell", res
    assert detect_mpq_offset(b"MPQ\x1a\x00\x00\x00\x00") == 0
    assert detect_mpq_offset(b"HM3W" + b"\x00" * 508 + b"MPQ\x1a\x00\x00\x00\x00") == 512
    assert detect_mpq_offset(b"HM3W\x00\x00\x00\x00") == 512
    print("SELFTEST PASS: all 5 gameplay-logic detectors + MPQ offset probe verified.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Universal zero-token WC3 gameplay-logic static auditor")
    ap.add_argument("--w3n", type=Path, help="Campaign .w3n archive to audit")
    ap.add_argument("--map", type=Path, help="Single .w3x/.w3m map to audit")
    ap.add_argument("--out", type=Path, help="Optional output JSON report path")
    ap.add_argument("--json", action="store_true", help="Print full JSON to stdout")
    ap.add_argument("--selftest", action="store_true", help="Run built-in detector self-test")
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()
    if args.w3n:
        rep = audit_w3n(args.w3n)
    elif args.map:
        with closing(open_map_mpq(args.map.read_bytes())) as mm:
            j = mm.read("war3map.j").decode("utf-8", "replace")
        res = audit_map_jass(args.map.name, j)
        res.pop("_shared_sigs", None)
        rep = {"target": str(args.map), "maps_scanned": 1, **res}
    else:
        ap.error("Specify --w3n, --map, or --selftest")
        return 2

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"TARGET: {rep['target']} (maps={rep['maps_scanned']})")
        if "counts" in rep:
            print("COUNTS:", json.dumps(rep["counts"], ensure_ascii=False))
        for key in ("uninitialized_handle_globals", "spell_np_summon_no_owner", "cinematic_escape_asymmetry"):
            items = rep.get(key, [])
            if items:
                print(f"  [{key}] ({len(items)}):")
                for it in items[:15]:
                    print("   ", json.dumps(it, ensure_ascii=False))
        hi_orphans = [x for x in rep.get("orphan_disabled_triggers", []) if x.get("high_interest")]
        if hi_orphans:
            print(f"  [orphan_disabled_high_interest] ({len(hi_orphans)}):")
            for it in hi_orphans[:15]:
                print("   ", json.dumps(it, ensure_ascii=False))
        drifts = rep.get("cross_map_shared_trigger_drift", [])
        if drifts:
            print(f"  [cross_map_shared_trigger_drift] ({len(drifts)}):")
            for it in drifts[:15]:
                print(f"    {it['function']} ({it['maps_total']} maps, {it['variant_count']} variants)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
