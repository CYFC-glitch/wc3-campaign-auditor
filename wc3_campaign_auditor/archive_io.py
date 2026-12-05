# -*- coding: utf-8 -*-
"""Unified read-only WC3 archive (MPQ/W3N/W3X/W3M) & binary format I/O helper.

Features:
- Auto-detects MPQ header offset by scanning first 4096 bytes for b'MPQ\\x1a' (covers 0 and 512 HM3W).
- Uses pure-Python P12 ``mpq_reader.MPQ`` as fast primary reader, with transparent read-only
  x86 ``StormLib.dll`` C# bridge fallback (compiled once into ``.cache/``) for TFT/implode/CRC sectors.
- Never modifies any source MPQ or campaign file.
- Provides exact binary codecs for WTS, W3U/W3T/W3A/W3Q, W3F, W3R, DOO, and map scripts (JASS/Lua).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

CACHE_DIR = Path(tempfile.gettempdir()) / "wc3_campaign_auditor_cache"


def _resolve_stormlib_dll() -> Path | None:
    env_path = os.environ.get("WC3_STORMLIB_DLL", "").strip()
    if not env_path:
        return None
    return Path(env_path)


from .mpq_reader import MPQ  # noqa: E402

TRIGSTR_RE = re.compile(r"TRIGSTR_(\d+)", re.IGNORECASE)
WTS_BLOCK_RE = re.compile(
    r"STRING\s+(\d+)\s*(?://[^\r\n]*)?\r?\n\s*\{(.*?)\r?\n\s*\}",
    re.DOTALL,
)

CS_STORMLIB_RO = r"""
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

class StormRoBridge {
    [DllImport("StormLib.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileOpenArchive(string path, uint pri, uint flags, out IntPtr h);

    [DllImport("StormLib.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileCloseArchive(IntPtr h);

    [DllImport("StormLib.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileOpenFileEx(IntPtr h, string name, uint scope, out IntPtr f);

    [DllImport("StormLib.dll", SetLastError = true)]
    static extern uint SFileGetFileSize(IntPtr f, out uint hi);

    [DllImport("StormLib.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileReadFile(IntPtr f, byte[] buf, uint len, out uint got, IntPtr ov);

    [DllImport("StormLib.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileCloseFile(IntPtr f);

    [DllImport("StormLib.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool SFileHasFile(IntPtr h, string name);

    static byte[] ReadMember(IntPtr h, string name) {
        IntPtr f;
        if (!SFileOpenFileEx(h, name, 0, out f)) return null;
        try {
            uint hi;
            uint sz = SFileGetFileSize(f, out hi);
            if (sz == 0xFFFFFFFFu) return null;
            byte[] buf = new byte[sz];
            if (sz > 0) {
                uint got;
                if (!SFileReadFile(f, buf, sz, out got, IntPtr.Zero)) return null;
                if (got != sz) {
                    byte[] shrunk = new byte[got];
                    Array.Copy(buf, shrunk, got);
                    return shrunk;
                }
            }
            return buf;
        } finally {
            SFileCloseFile(f);
        }
    }

    static int Main(string[] args) {
        if (args.Length < 3) {
            Console.Error.WriteLine("Usage: StormRoBridge <archive> <mode:extract_batch> <manifest_in> [out_dir]");
            return 2;
        }
        string archive = args[0];
        string mode = args[1];
        IntPtr h;
        // 0x100 = STREAM_FLAG_READ_ONLY
        if (!SFileOpenArchive(archive, 0, 0x100u, out h)) {
            Console.Error.WriteLine("SFileOpenArchive failed Win32=" + Marshal.GetLastWin32Error());
            return 1;
        }
        try {
            if (mode == "extract_one") {
                string inner = args[2];
                string outFile = args[3];
                byte[] data = ReadMember(h, inner);
                if (data == null) return 3;
                Directory.CreateDirectory(Path.GetDirectoryName(outFile));
                File.WriteAllBytes(outFile, data);
                return 0;
            } else if (mode == "extract_batch") {
                string manifestPath = args[2];
                string outDir = args[3];
                Directory.CreateDirectory(outDir);
                string[] lines = File.ReadAllLines(manifestPath, Encoding.UTF8);
                int idx = 0;
                foreach (string raw in lines) {
                    string name = raw.Trim();
                    if (string.IsNullOrEmpty(name)) continue;
                    string outPath = Path.Combine(outDir, idx.ToString("D5") + ".bin");
                    byte[] data = ReadMember(h, name);
                    if (data != null) {
                        File.WriteAllBytes(outPath, data);
                        Console.WriteLine("OK\t" + idx + "\t" + data.Length + "\t" + name);
                    } else {
                        Console.WriteLine("MISS\t" + idx + "\t0\t" + name);
                    }
                    idx++;
                }
                return 0;
            }
            return 2;
        } finally {
            SFileCloseArchive(h);
        }
    }
}
"""

_RO_BRIDGE_EXE: Path | None = None


def get_storm_ro_bridge() -> Path:
    """Compile (once) and return cached x86 StormLib read-only bridge exe."""
    global _RO_BRIDGE_EXE
    if _RO_BRIDGE_EXE is not None and _RO_BRIDGE_EXE.is_file():
        return _RO_BRIDGE_EXE

    stormlib_dll = _resolve_stormlib_dll()
    if stormlib_dll is None or not stormlib_dll.is_file():
        raise RuntimeError(
            "StormLib fallback requires WC3_STORMLIB_DLL to point to a valid StormLib.dll file."
        )

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    exe_path = CACHE_DIR / "StormRoBridge.exe"
    dll_copy = CACHE_DIR / "StormLib.dll"
    cs_path = CACHE_DIR / "StormRoBridge.cs"

    if not dll_copy.is_file() or dll_copy.stat().st_size != stormlib_dll.stat().st_size:
        shutil.copy2(stormlib_dll, dll_copy)

    src_hash = hashlib.sha256(CS_STORMLIB_RO.encode("utf-8")).hexdigest()[:16]
    hash_file = CACHE_DIR / "StormRoBridge.sha"
    if exe_path.is_file() and hash_file.is_file() and hash_file.read_text(encoding="utf-8").strip() == src_hash:
        _RO_BRIDGE_EXE = exe_path
        return exe_path

    pe = stormlib_dll.read_bytes()
    pe_off = struct.unpack_from("<I", pe, 60)[0]
    machine = struct.unpack_from("<H", pe, pe_off + 4)[0]
    arch = {0x14C: "x86", 0x8664: "x64"}[machine]
    fw = "Framework" if arch == "x86" else "Framework64"
    csc = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET" / fw / "v4.0.30319" / "csc.exe"
    if not csc.is_file():
        raise RuntimeError(f"Missing csc.exe at {csc}")

    cs_path.write_text(CS_STORMLIB_RO, encoding="utf-8")
    proc = subprocess.run(
        [str(csc), "/nologo", "/target:exe", f"/platform:{arch}", f"/out:{exe_path}", str(cs_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        creationflags=0x08000000,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"csc compile StormRoBridge failed: {proc.stdout}\n{proc.stderr}")
    hash_file.write_text(src_hash, encoding="utf-8")
    _RO_BRIDGE_EXE = exe_path
    return exe_path


def find_mpq_offset(source: Path | bytes | bytearray) -> int:
    """Scan first 4096 bytes for b'MPQ\\x1a' (covers offset 0 and HM3W offset 512)."""
    if isinstance(source, (bytes, bytearray)):
        head = bytes(source[:4096])
    else:
        with open(source, "rb") as f:
            head = f.read(4096)
    idx = head.find(b"MPQ\x1a")
    if idx < 0:
        raise ValueError(f"MPQ header magic not found in first 4096 bytes of {source if not isinstance(source, (bytes, bytearray)) else '<bytes>'}")
    return idx


def sha256_file(path: Path, prefix_len: int | None = None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    dig = h.hexdigest()
    return dig[:prefix_len] if prefix_len else dig


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ArchiveReader:
    """Read-only MPQ/W3N/W3X/W3M reader with transparent StormLib x86 fallback."""

    def __init__(self, source: Path | str | bytes | bytearray):
        self._is_bytes = isinstance(source, (bytes, bytearray))
        self._raw_bytes: bytes | None = bytes(source) if self._is_bytes else None
        self.path: Path | None = None if self._is_bytes else Path(source)
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._materialized_path: Path | None = None
        self.base_offset: int = find_mpq_offset(self._raw_bytes if self._is_bytes else self.path)  # type: ignore[arg-type]
        self._mpq: MPQ | None = None
        self.used_python: bool = False
        self.used_stormlib: bool = False
        try:
            src = self._raw_bytes if self._is_bytes else str(self.path)
            self._mpq = MPQ(src, base_offset=self.base_offset)
        except Exception:
            self._mpq = None

    @property
    def backend_name(self) -> str:
        if self.used_python and self.used_stormlib:
            return "mpq_reader+stormlib_x86"
        if self.used_stormlib:
            return "stormlib_x86"
        return "mpq_reader"

    def _ensure_file_path(self) -> Path:
        if self.path is not None:
            return self.path
        if self._materialized_path is None:
            self._tmp_dir = tempfile.TemporaryDirectory(prefix="wc3_ro_")
            p = Path(self._tmp_dir.name) / "mem.mpq"
            assert self._raw_bytes is not None
            p.write_bytes(self._raw_bytes)
            self._materialized_path = p
        return self._materialized_path

    def _storm_extract_batch(self, names: list[str]) -> dict[str, bytes]:
        exe = get_storm_ro_bridge()
        arch_path = self._ensure_file_path()
        out: dict[str, bytes] = {}
        with tempfile.TemporaryDirectory(prefix="storm_ro_") as td:
            tdir = Path(td)
            manifest = tdir / "manifest.txt"
            manifest.write_text("\n".join(names) + "\n", encoding="utf-8")
            out_dir = tdir / "out"
            proc = subprocess.run(
                [str(exe), str(arch_path), "extract_batch", str(manifest), str(out_dir)],
                cwd=str(exe.parent),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=0x08000000,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"StormRoBridge failed ({proc.returncode}): {proc.stderr.strip()}")
            for line in proc.stdout.splitlines():
                parts = line.split("\t", 3)
                if len(parts) == 4 and parts[0] == "OK":
                    idx = int(parts[1])
                    name = parts[3]
                    fp = out_dir / f"{idx:05d}.bin"
                    if fp.is_file():
                        out[name] = fp.read_bytes()
        self.used_stormlib = True
        return out

    def has(self, name: str) -> bool:
        if self._mpq is not None and self._mpq.has(name):
            return True
        return False

    def block(self, name: str):
        if self._mpq is not None:
            return self._mpq.block(name)
        return None

    def read(self, name: str) -> bytes | None:
        """Read a member by archive path. Returns None if not found."""
        if self._mpq is not None:
            if not self._mpq.has(name):
                # Some archives have weird hash collisions or StormLib-only paths; fall back only if mpq failed to open
                return None
            try:
                data = self._mpq.read(name)
                self.used_python = True
                return data
            except Exception:
                pass
        # Fallback to x86 StormLib read-only extraction
        try:
            got = self._storm_extract_batch([name])
            return got.get(name)
        except Exception:
            return None

    def read_many(self, names: list[str]) -> dict[str, bytes]:
        """Read multiple members efficiently, batching any StormLib fallbacks into one subprocess call."""
        result: dict[str, bytes] = {}
        fallback: list[str] = []
        for nm in names:
            if self._mpq is not None:
                if not self._mpq.has(nm):
                    continue
                try:
                    result[nm] = self._mpq.read(nm)
                    self.used_python = True
                    continue
                except Exception:
                    fallback.append(nm)
            else:
                fallback.append(nm)
        if fallback:
            try:
                got = self._storm_extract_batch(fallback)
                result.update(got)
            except Exception:
                pass
        return result

    def list_files(self) -> list[str]:
        raw = self.read("(listfile)")
        if not raw:
            return []
        txt = raw.decode("utf-8", errors="replace")
        seen: set[str] = set()
        out: list[str] = []
        for line in txt.splitlines():
            s = line.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def close(self) -> None:
        if self._mpq is not None:
            try:
                self._mpq.close()
            finally:
                self._mpq = None
        if self._tmp_dir is not None:
            try:
                self._tmp_dir.cleanup()
            finally:
                self._tmp_dir = None
                self._materialized_path = None

    def __enter__(self) -> "ArchiveReader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


# ---------------------------------------------------------------------------
# WC3 Format Parsers (WTS, W3U/W3T/W3A/W3Q, W3F, W3R, DOO, Scripts)
# ---------------------------------------------------------------------------
def parse_wts(data: bytes) -> dict[int, str]:
    text = data.decode("utf-8-sig", errors="replace")
    result: dict[int, str] = {}
    for m in WTS_BLOCK_RE.finditer(text):
        sid = int(m.group(1))
        body = m.group(2)
        if body.startswith("\r\n"):
            body = body[2:]
        elif body.startswith("\n"):
            body = body[1:]
        result[sid] = body
    return result


def resolve_trigstr(text: str, wts_map: dict[int, str]) -> tuple[str, list[int]]:
    missing: list[int] = []

    def repl(match: re.Match[str]) -> str:
        sid = int(match.group(1))
        if sid in wts_map:
            return wts_map[sid]
        missing.append(sid)
        return match.group(0)

    return TRIGSTR_RE.sub(repl, text), missing


def read_map_script(reader: ArchiveReader) -> tuple[str, str]:
    """Probe war3map.j / scripts\\war3map.j / war3map.lua / scripts\\war3map.lua."""
    candidates = (
        ("war3map.j", "jass"),
        (r"scripts\war3map.j", "jass"),
        ("war3map.lua", "lua"),
        (r"scripts\war3map.lua", "lua"),
    )
    for inner, kind in candidates:
        raw = reader.read(inner)
        if raw is not None:
            return raw.decode("utf-8-sig", errors="replace"), kind
    return "", "none"


def parse_wc3_obj_table(data: bytes, has_level: bool) -> list[dict[str, Any]]:
    """Parse WC3 binary object data (w3u/w3t: has_level=False; w3a/w3q: has_level=True).

    Handles both classic v1/v2 and Reforged v3 (extra 4-byte unknown/set-count prefix per object).
    """
    n = len(data)
    if n < 12:
        return []
    version = struct.unpack_from("<I", data, 0)[0]
    pos = 4
    objects: list[dict[str, Any]] = []

    for table_kind in ("original", "custom"):
        if pos + 4 > n:
            break
        obj_count = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if obj_count > 50000:
            break
        for _ in range(obj_count):
            if pos + 12 > n:
                break
            orig_id = data[pos : pos + 4].decode("latin1")
            new_id = data[pos + 4 : pos + 8].decode("latin1")
            pos += 8
            if version >= 3:
                # Reforged v3 object table has set_count (u32) + set_count * (set_flag: u32, mod_count: u32, mods...)
                if pos + 4 > n:
                    break
                set_count = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                if set_count > 1024:
                    return objects
                mods_all: list[dict[str, Any]] = []
                for _s in range(set_count):
                    if pos + 8 > n:
                        return objects
                    _set_flag, mod_count = struct.unpack_from("<II", data, pos)
                    pos += 8
                    if mod_count > 16384:
                        return objects
                    for _m in range(mod_count):
                        mod, pos = _read_one_mod(data, pos, n, has_level)
                        if mod is None:
                            return objects
                        mods_all.append(mod)
                obj_id = new_id if new_id != "\x00\x00\x00\x00" else orig_id
                objects.append({
                    "table": table_kind,
                    "orig_id": orig_id,
                    "new_id": new_id if new_id != "\x00\x00\x00\x00" else "",
                    "object_id": obj_id,
                    "mods": mods_all,
                })
                continue

            mod_count = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if mod_count > 4096:
                break
            mods: list[dict[str, Any]] = []
            for _m in range(mod_count):
                mod, pos = _read_one_mod(data, pos, n, has_level)
                if mod is None:
                    return objects
                mods.append(mod)
            obj_id = new_id if new_id != "\x00\x00\x00\x00" else orig_id
            objects.append({
                "table": table_kind,
                "orig_id": orig_id,
                "new_id": new_id if new_id != "\x00\x00\x00\x00" else "",
                "object_id": obj_id,
                "mods": mods,
            })
    return objects


def _read_one_mod(data: bytes, pos: int, n: int, has_level: bool) -> tuple[dict[str, Any] | None, int]:
    if pos + 8 > n:
        return None, pos
    field_id = data[pos : pos + 4].decode("latin1")
    var_type = struct.unpack_from("<I", data, pos + 4)[0]
    pos += 8
    level = 0
    data_ptr = 0
    if has_level:
        if pos + 8 > n:
            return None, pos
        level, data_ptr = struct.unpack_from("<II", data, pos)
        pos += 8
    if var_type == 0:
        if pos + 4 > n:
            return None, pos
        val: Any = struct.unpack_from("<i", data, pos)[0]
        pos += 4
    elif var_type in (1, 2):
        if pos + 4 > n:
            return None, pos
        val = struct.unpack_from("<f", data, pos)[0]
        pos += 4
    elif var_type == 3:
        nul = data.find(b"\x00", pos)
        if nul == -1:
            raw_str = data[pos:]
            pos = n
        else:
            raw_str = data[pos:nul]
            pos = nul + 1
        val = raw_str.decode("utf-8", errors="replace")
    else:
        return None, pos
    if pos + 4 > n:
        return None, pos
    pos += 4  # end_id
    return {
        "field_id": field_id,
        "var_type": var_type,
        "level": level,
        "data_ptr": data_ptr,
        "value": val,
    }, pos


def pack_wc3_obj_table(objects: list[dict[str, Any]], has_level: bool, version: int = 2) -> bytes:
    """Pack structured object list back into WC3 classic v2 binary format (w3u/w3t/w3a/w3q)."""
    orig = [o for o in objects if o.get("table") == "original"]
    cust = [o for o in objects if o.get("table") != "original"]
    buf = bytearray()
    buf += struct.pack("<I", version)
    for grp, is_cust in ((orig, False), (cust, True)):
        buf += struct.pack("<I", len(grp))
        for obj in grp:
            orig_id = str(obj["orig_id"]).encode("latin1")[:4].ljust(4, b"\x00")
            if is_cust:
                nid_s = obj.get("new_id") or obj.get("object_id") or ""
                new_id = str(nid_s).encode("latin1")[:4].ljust(4, b"\x00")
            else:
                new_id = b"\x00\x00\x00\x00"
            mods = obj.get("mods") or []
            buf += orig_id + new_id + struct.pack("<I", len(mods))
            end_id = new_id if is_cust else orig_id
            for m in mods:
                fid = str(m["field_id"]).encode("latin1")[:4].ljust(4, b"\x00")
                vt = int(m["var_type"])
                buf += fid + struct.pack("<I", vt)
                if has_level:
                    buf += struct.pack("<II", int(m.get("level", 0)), int(m.get("data_ptr", 0)))
                val = m["value"]
                if vt == 0:
                    buf += struct.pack("<i", int(val))
                elif vt in (1, 2):
                    buf += struct.pack("<f", float(val))
                else:
                    buf += str(val).encode("utf-8") + b"\x00"
                buf += end_id
    return bytes(buf)


def parse_w3f(data: bytes) -> dict[str, Any]:
    """Parse war3campaign.w3f binary header, cover background, and chapter list (v1/v2/v3+)."""
    pos = 0
    n = len(data)
    if n < 48:
        raise ValueError(f"war3campaign.w3f too short: {n} bytes")

    max_entries = 4096

    def read_cstr(field: str = "cstr") -> str:
        nonlocal pos
        if pos >= n:
            raise ValueError(f"war3campaign.w3f truncated before {field} at {pos}/{n}")
        nul = data.find(b"\x00", pos)
        if nul == -1:
            raise ValueError(f"war3campaign.w3f unterminated {field} (missing NUL) at {pos}/{n}")
        s = data[pos:nul].decode("utf-8", errors="replace")
        pos = nul + 1
        return s

    ver, saves, editor_ver = struct.unpack_from("<III", data, pos)
    pos += 12
    name = read_cstr("name")
    difficulty = read_cstr("difficulty")
    author = read_cstr("author")
    description = read_cstr("description")
    if pos + 8 > n:
        raise ValueError("war3campaign.w3f truncated before flags/bg_idx")
    flags = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    bg_idx = struct.unpack_from("<i", data, pos)[0]
    pos += 4
    bg_path = read_cstr("bg_path")
    minimap_path = read_cstr("minimap_path")
    if pos + 4 > n:
        raise ValueError("war3campaign.w3f truncated before snd_idx")
    snd_idx = struct.unpack_from("<i", data, pos)[0]
    pos += 4
    snd_path = read_cstr("snd_path")
    if pos + 24 > n:
        raise ValueError("war3campaign.w3f truncated before fog/ui_race")
    fog_style = struct.unpack_from("<i", data, pos)[0]
    pos += 4
    fog_start, fog_end, fog_density = struct.unpack_from("<fff", data, pos)
    pos += 12
    fog_rgba = list(data[pos : pos + 4])
    pos += 4
    ui_race = struct.unpack_from("<i", data, pos)[0]
    pos += 4

    # Version-specific header tail between ui_race (cursor) and button count:
    # - v1 (Classic): 0 extra bytes
    # - v2 (Reforged 1.32-2.0.4): 1 extra int32 (4 bytes)
    # - v3+ (Reforged Campaign Editor): 5 floats + 2 int32s (28 bytes)
    if ver == 2:
        if pos + 4 > n:
            raise ValueError(f"war3campaign.w3f v2 truncated in version tail at {pos}/{n}")
        pos += 4
    elif ver >= 3:
        if pos + 28 > n:
            raise ValueError(f"war3campaign.w3f v{ver} truncated in version tail at {pos}/{n}")
        pos += 28

    if pos + 4 > n:
        raise ValueError(f"war3campaign.w3f truncated before btn_count at {pos}/{n}")
    btn_count = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    if btn_count > max_entries or btn_count * 7 > n - pos:
        raise ValueError(f"war3campaign.w3f invalid btn_count={btn_count} (remaining {n - pos}B)")

    buttons = []
    for _ in range(btn_count):
        if pos + 4 > n:
            raise ValueError(f"war3campaign.w3f truncated in button entry at {pos}/{n}")
        visible = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        chap = read_cstr("button.chapter")
        title = read_cstr("button.title")
        mpath = read_cstr("button.map_path")
        buttons.append({"visible": visible, "chapter": chap, "title": title, "map_path": mpath})

    if pos + 4 > n:
        raise ValueError(f"war3campaign.w3f truncated before map_count at {pos}/{n}")
    map_count = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    if map_count > max_entries or map_count * 2 > n - pos:
        raise ValueError(f"war3campaign.w3f invalid map_count={map_count} (remaining {n - pos}B)")

    maps = []
    for _ in range(map_count):
        if pos >= n:
            raise ValueError(f"war3campaign.w3f truncated in map entry at {pos}/{n}")
        if ver >= 3:
            unk_str = read_cstr("map.flag")
            mpath = read_cstr("map.map_path")
            maps.append({"flag": unk_str if unk_str else 0, "map_path": mpath})
        else:
            unk = data[pos]
            pos += 1
            mpath = read_cstr("map.map_path")
            maps.append({"flag": unk, "map_path": mpath})

    return {
        "version": ver,
        "saves": saves,
        "editor_ver": editor_ver,
        "name": name,
        "difficulty": difficulty,
        "author": author,
        "description": description,
        "flags": flags,
        "bg_idx": bg_idx,
        "bg_path": bg_path,
        "minimap_path": minimap_path,
        "snd_idx": snd_idx,
        "snd_path": snd_path,
        "fog_style": fog_style,
        "fog_params": [fog_start, fog_end, fog_density],
        "fog_rgba": fog_rgba,
        "ui_race": ui_race,
        "buttons": buttons,
        "maps": maps,
    }


def parse_w3r_count(data: bytes) -> int:
    """Return region count from war3map.w3r header."""
    if len(data) < 8:
        return 0
    _ver, cnt = struct.unpack_from("<II", data, 0)
    return int(cnt) if cnt < 100000 else 0


def parse_w3i_size_hint(data: bytes) -> str:
    """Extract map width/height hint from war3map.w3i if parseable."""
    if len(data) < 32:
        return "unknown"
    try:
        # Try scanning null-terminated strings in header (4 strings: name, author, desc, players)
        ver = struct.unpack_from("<I", data, 0)[0]
        pos = 12  # ver, saves, editor_ver
        if ver >= 28:
            pos += 16  # Reforged 4x u32 game version
        for _ in range(4):
            nul = data.find(b"\x00", pos)
            if nul == -1:
                return "unknown"
            pos = nul + 1
        # camera bounds (8 floats = 32B) + complements (4 ints = 16B) + playable width, height (2 ints = 8B)
        if pos + 56 > len(data):
            return "unknown"
        pw, ph = struct.unpack_from("<II", data, pos + 48)
        if 16 <= pw <= 512 and 16 <= ph <= 512:
            return f"{pw}x{ph}"
    except Exception:
        pass
    return "unknown"


def count_doo_records(data: bytes) -> tuple[int, dict[str, int]]:
    """Count total doodads and per-type counts in war3map.doo (classic & Reforged)."""
    try:
        from doodads import parse_doodads
        parsed = parse_doodads(data)
        counts: dict[str, int] = {}
        for rec in parsed["records"]:
            tid = rec["type_id"]
            counts[tid] = counts.get(tid, 0) + 1
        return int(parsed["count"]), counts
    except Exception:
        if len(data) >= 16 and data[:4] == b"W3do":
            _m, _v, _sv, cnt = struct.unpack_from("<4sIII", data, 0)
            return int(cnt) if cnt < 200000 else 0, {}
        return 0, {}
