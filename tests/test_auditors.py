import os
import unittest
from unittest.mock import patch

from wc3_campaign_auditor import archive_io, gamecache_lineage, gameplay_logic_audit


class TestGameplayLogicAuditor(unittest.TestCase):
    def test_builtin_selftest(self) -> None:
        self.assertEqual(gameplay_logic_audit.run_selftest(), 0)

    def test_detect_mpq_offset(self) -> None:
        self.assertEqual(gameplay_logic_audit.detect_mpq_offset(b"MPQ\x1a\x00\x00\x00\x00"), 0)
        self.assertEqual(
            gameplay_logic_audit.detect_mpq_offset(b"HM3W" + b"\x00" * 508 + b"MPQ\x1a\x00\x00\x00\x00"),
            512,
        )
        self.assertEqual(gameplay_logic_audit.detect_mpq_offset(b"HM3W\x00\x00\x00\x00"), 512)


class TestArchiveIOHelpers(unittest.TestCase):
    def test_parse_wts_and_resolve_trigstr(self) -> None:
        wts_raw = (
            "STRING 1\r\n"
            "{\r\n"
            "Arthas\r\n"
            "}\r\n\r\n"
            "STRING 42\n"
            "{\n"
            "Frostmourne\n"
            "}\n"
        ).encode("utf-8")
        table = archive_io.parse_wts(wts_raw)
        self.assertEqual(table, {1: "Arthas", 42: "Frostmourne"})

        resolved, missing = archive_io.resolve_trigstr("Hero TRIGSTR_001 wields TRIGSTR_042 and TRIGSTR_099", table)
        self.assertEqual(resolved, "Hero Arthas wields Frostmourne and TRIGSTR_099")
        self.assertEqual(missing, [99])

    def test_stormlib_bridge_requires_env_var(self) -> None:
        with patch.object(archive_io, "_RO_BRIDGE_EXE", None):
            with patch.dict(os.environ, {"WC3_STORMLIB_DLL": ""}, clear=False):
                with self.assertRaises(RuntimeError):
                    archive_io.get_storm_ro_bridge()


class TestGameCacheLineageParser(unittest.TestCase):
    def test_parse_synthetic_jass_gc_events(self) -> None:
        jass = """
globals
    gamecache udg_CampaignCache = null
    integer udg_GoldSaved = 0
endglobals

function Trig_Save_Actions takes nothing returns nothing
    set udg_CampaignCache = InitGameCacheBJ("DemoCampaign.w3v")
    call StoreIntegerBJ(udg_GoldSaved, "Gold", "Chapter01", udg_CampaignCache)
    call StoreUnitBJ(gg_unit_Hpal_0001, "Hero", "Chapter01", udg_CampaignCache)
    call SaveGameCacheBJ(udg_CampaignCache)
    call SetNextLevelBJ("Maps\\Chapter02.w3x")
endfunction

function InitTrig_Save takes nothing returns nothing
    local trigger t = CreateTrigger()
    call TriggerAddAction(t, function Trig_Save_Actions)
endfunction
"""
        events, unmatched, next_levels, _funcs = gamecache_lineage._parse_map_gc_events("Chapter01.w3x", jass)
        self.assertEqual(unmatched, [])
        self.assertEqual(next_levels, ["Maps\\Chapter02.w3x"])
        ops = [e["op"] for e in events]
        apis = [e["api"] for e in events]
        self.assertEqual(ops, ["init", "write", "write", "save"])
        self.assertIn("InitGameCacheBJ", apis)
        self.assertIn("StoreIntegerBJ", apis)
        self.assertIn("StoreUnitBJ", apis)
        self.assertIn("SaveGameCacheBJ", apis)


if __name__ == "__main__":
    unittest.main()
