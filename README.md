# wc3-campaign-auditor

Zero-dependency static analysis toolkit for **Warcraft III** maps and campaigns (`.w3n` / `.w3x` / `.w3m`). Reads archives strictly read-only without launching Warcraft III or the World Editor, catching structural bugs that compile cleanly under PJASS and never crash—yet break real gameplay.

零外部依赖的《魔兽争霸3》地图与战役（`.w3n` / `.w3x` / `.w3m`）静态体检工具箱。纯只读解析档案，**无需启动游戏或地图编辑器**，专门抓出“PJASS 编译全绿、进游戏也不崩、但实战剧情/技能/跨关存档偷偷失效”的隐蔽暗坑。

---

## Included Auditors / 内置两大审计器

### 1. `logic` — Gameplay-Logic Static Auditor / 玩法逻辑静态审计器

Scans JASS trigger scripts across single maps (`.w3x`/`.w3m`) or entire campaigns (`.w3n`) for 5 classes of dead-links:

1. `uninitialized_handle_globals`: Global `group` / `timer` / `hashtable` / `force` declared as `= null` with 0 assignments and >= 1 reads.
2. `spell_np_summon_no_owner`: Spell triggers (`EVENT_PLAYER_UNIT_SPELL_*`) spawning `PLAYER_NEUTRAL_PASSIVE` non-dummy/non-critter units with 0 `SetUnitOwner` calls.
3. `cinematic_escape_asymmetry`: Paired `*Escape*` / `*Skip*` vs `*End*` triggers where normal completion transfers units (`SetUnitOwner`), starts AI (`StartCampaignAI`), or updates quests (`QuestSet*`), while skipping the cutscene omits them.
4. `orphan_disabled_triggers`: Triggers initialized with `DisableTrigger(gg_trg_X)` that have actions registered yet 0 `EnableTrigger` / `TriggerExecute` / `ConditionalTriggerExecute` / `QueuedTriggerAddBJ` calls anywhere.
5. `cross_map_shared_trigger_drift` (`.w3n` only): Shared `Trig_*Actions` functions across >= 4 campaign maps whose `(EnableTrigger, UnitAddAbility, SetUnitOwner)` signatures diverge across maps.

### 2. `gamecache` — Campaign GameCache Lineage & Anomaly Auditor / 战役跨关缓存血缘审计器

Zero-hardcoding analyzer for any `.w3n` campaign archive. Extracts all Native & BJ `GameCache` calls, decodes `udg_*` bindings and rawcodes via W3Q/W3A/W3U/W3T/WTS tables, distinguishes `active` vs `dead_uncalled` triggers, checks `war3map.w3f` vs `SetNextLevel` order, and emits `gamecache_lineage.json` + a line-level Markdown report (`gamecache_lineage_report.md`) with a Mermaid flow diagram.

Detects engineering anomalies including:
- `CASE_TYPO_KEY` / `VAR_KEY_MISMATCH`: Key casing splits or variable-to-slot binding drift across maps
- `ORPHAN_WRITE_CATEGORY` / `ORPHAN_READ_CATEGORY`: MissionKeys written without readers or read without writers
- `DEAD_KEY_NEVER_READ` / `PHANTOM_KEY_NEVER_WRITTEN`: Stored keys never read, or read keys never stored
- `MISSING_FALLBACK_GUARD`: Reads lacking `HaveStored*` guards
- `GLOBAL_SLOT_POLLUTION`: Multiple variables colliding on shared slots
- `NGPLUS_BACKEDGE` / `W3F_NEXT_LEVEL_MISMATCH`: Reverse chapter transitions or campaign `.w3f` order mismatches

Sample Mermaid output inside `gamecache_lineage_report.md`:

```mermaid
flowchart LR
  M1["Chapter01.w3x"] -->|"StoreIntegerBJ: Chapter01/Gold"| M2["Chapter02.w3x"]
  M1 -->|"StoreUnitBJ: Chapter01/Hero"| M2
```

---

## Installation / 安装与零依赖运行

Requires **Python 3.10+**. Standard library only — no `pip` dependencies required.

```bash
# Run directly from the repository root
python -B -X utf8 -m wc3_campaign_auditor --help

# Or install locally in editable mode to get the `wc3-audit` command
pip install -e . --no-build-isolation
```

### Optional `StormLib.dll` Fallback (Windows) / 可选 StormLib 回退

The built-in pure-Python `mpq_reader` handles standard MPQ v0 archives out of the box. For legacy TFT archives using implode/CRC sectors, you may optionally point `WC3_STORMLIB_DLL` to your own local x86/x64 `StormLib.dll` on Windows (never bundled in this repo):

```powershell
$env:WC3_STORMLIB_DLL = "C:\path\to\StormLib.dll"
```

---

## Usage / 使用示例

```bash
# 1. Run built-in detector self-test
python -B -X utf8 -m wc3_campaign_auditor logic --selftest

# 2. Audit a single map (.w3x / .w3m)
python -B -X utf8 -m wc3_campaign_auditor logic --map path/to/map.w3x --out logic_report.json

# 3. Audit an entire campaign (.w3n)
python -B -X utf8 -m wc3_campaign_auditor logic --w3n path/to/campaign.w3n --out logic_report.json

# 4. Run GameCache lineage & Mermaid report on a campaign (.w3n)
python -B -X utf8 -m wc3_campaign_auditor gamecache --w3n path/to/campaign.w3n --out-dir ./audit_out
```

---

## Testing / 运行测试

```bash
python -B -X utf8 -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
