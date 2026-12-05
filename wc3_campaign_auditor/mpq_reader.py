"""Read-only Warcraft III MPQ v0 archive parser.

Pure-Python read-only MPQ v0 reader (StormLib-compatible).
Writes no archive bytes. Supports compressed MPQ v0 maps and campaigns.
"""
import struct
import zlib

def _crypt_table():
    table = [0] * 0x500
    seed = 0x00100001
    for index1 in range(0x100):
        index2 = index1
        for _ in range(5):
            seed = (seed * 125 + 3) % 0x2AAAAB
            temp1 = (seed & 0xFFFF) << 16
            seed = (seed * 125 + 3) % 0x2AAAAB
            temp2 = seed & 0xFFFF
            table[index2] = (temp1 | temp2) & 0xFFFFFFFF
            index2 += 0x100
    return table


_CRYPT = _crypt_table()
_HASH_FILE_KEY = 3


def hash_string(text: str, hash_type: int) -> int:
    seed1, seed2 = 0x7FED7FED, 0xEEEEEEEE
    for ch in text.upper():
        c = ord(ch)
        seed1 = (_CRYPT[(hash_type << 8) + c] ^ ((seed1 + seed2) & 0xFFFFFFFF)) & 0xFFFFFFFF
        seed2 = (c + seed1 + seed2 + (seed2 << 5) + 3) & 0xFFFFFFFF
    return seed1


def decrypt(data: bytes, key: int) -> bytes:
    seed = 0xEEEEEEEE
    # StormLib's DecryptMpqBlock processes only complete DWORDs (dwLength
    # is rounded down by shifting right two bits). Any 1-3 trailing bytes
    # are stored unchanged and must remain unchanged here.
    out = bytearray(data)
    for i in range(0, len(data) & ~3, 4):
        seed = (seed + _CRYPT[0x400 + (key & 0xFF)]) & 0xFFFFFFFF
        chunk = int.from_bytes(data[i:i + 4], 'little')
        chunk = (chunk ^ ((key + seed) & 0xFFFFFFFF)) & 0xFFFFFFFF
        out[i:i + 4] = chunk.to_bytes(4, 'little')
        key = ((((~key & 0xFFFFFFFF) << 0x15) & 0xFFFFFFFF) + 0x11111111) | (key >> 0x0B)
        key &= 0xFFFFFFFF
        seed = (chunk + seed + (seed << 5) + 3) & 0xFFFFFFFF
    return bytes(out)


def _decompress(chunk: bytes) -> bytes:
    if not chunk:
        return b''
    # MPQ sector compression normally starts with a compression-method mask
    # (0x02 = zlib). Some legacy files also expose a bare zlib stream, so
    # retain that fallback only for callers that have already established
    # that the stored sector is shorter than its uncompressed size.
    if chunk[0] & 0x02:
        try:
            return zlib.decompress(chunk[1:])
        except zlib.error:
            pass
    try:
        return zlib.decompress(chunk)
    except zlib.error:
        pass
    return chunk


class MPQ:
    """Read-only MPQ v0 reader (StormLib-compatible)."""

    def __init__(self, source, *, base_offset=0):
        # Classic Warcraft W3X/W3N files can prepend a 512-byte HM3W
        # envelope. Seek to the MPQ without reading the entire source into
        # memory: production campaigns can exceed 100 MiB. Offset zero keeps
        # existing callers and raw MPQ fixtures unchanged.
        if type(base_offset) is not int or base_offset < 0:
            raise ValueError('MPQ base_offset must be a nonnegative integer')
        if isinstance(source, (bytes, bytearray)):
            import io
            self.f = io.BytesIO(bytes(source))
            self.path = '<bytes>'
        else:
            self.f = open(source, 'rb')
            self.path = str(source)
        try:
            end = self.f.seek(0, 2)
            if base_offset > end - 32:
                raise ValueError('MPQ base_offset exceeds source size')
            self.base_offset = base_offset
            self.size = end - base_offset
            head = self._at(0, 32)
            magic, _hs, _as, fmt, sector_shift = struct.unpack_from('<4sIIHH', head, 0)
            if magic != b'MPQ\x1a':
                raise ValueError(f'{self.path}: not an MPQ ({magic!r})')
            hash_pos, block_pos, hash_entries, block_entries = struct.unpack_from('<IIII', head, 16)
            # A forged table count/offset must not trigger an unbounded
            # allocation or a blind seek into unrelated envelope contents.
            if (fmt != 0 or sector_shift > 16
                    or hash_entries < 2 or hash_entries > 131072
                    or hash_entries & (hash_entries-1)
                    or block_entries < 1 or block_entries > 131072
                    or hash_pos < 32 or block_pos < 32
                    or hash_pos+hash_entries*16 > self.size
                    or block_pos+block_entries*16 > self.size):
                raise ValueError('MPQ v0 hash/block table bounds unsupported')
            self.format_version = fmt
            self.sector_shift = sector_shift
            self.hash_table_entries = hash_entries
            self.block_table_entries = block_entries
            self.hash_table = decrypt(self._at(hash_pos, hash_entries * 16), hash_string('(hash table)', _HASH_FILE_KEY))
            self.block_table = decrypt(self._at(block_pos, block_entries * 16), hash_string('(block table)', _HASH_FILE_KEY))
        except BaseException:
            self.f.close()
            raise

    def _at(self, offset, length):
        self.f.seek(self.base_offset + offset)
        return self.f.read(length)

    def _lookup(self, name):
        a, b = hash_string(name, 1), hash_string(name, 2)
        index = hash_string(name, 0) & (self.hash_table_entries - 1)
        for _ in range(self.hash_table_entries):
            e = struct.unpack_from('<IIHHI', self.hash_table, index * 16)
            if e[0] == a and e[1] == b and e[4] != 0xFFFFFFFE and e[4] < self.block_table_entries:
                return e
            if e[2] == 0xFFFF and e[4] == 0xFFFFFFFF:
                return None
            index = (index + 1) & (self.hash_table_entries - 1)
        return None

    def block(self, name):
        e = self._lookup(name)
        if not e:
            return None
        off, csize, fsize, flags = struct.unpack_from('<IIII', self.block_table, e[4] * 16)
        return off, csize, fsize, flags, e[2]

    def has(self, name):
        return self.block(name) is not None

    def read(self, name):
        blk = self.block(name)
        if not blk:
            raise KeyError(f'{self.path}: member not found: {name}')
        off, csize, fsize, flags, _locale = blk
        if not 0 <= off <= self.size or csize > self.size - off:
            raise ValueError(f'{self.path}: MPQ member bounds exceeded: {name}')
        # StormLib compact can leave an unused one-dword payload for an
        # empty compressed multisector member. There are no sectors to read.
        if fsize == 0 and (csize == 0 or (csize == 4 and flags & 0x00000200
                                       and not flags & 0x01000000)):
            return b''
        raw = self._at(off, csize)
        if len(raw) != csize:
            raise ValueError(f'{self.path}: truncated MPQ member: {name}')
        encrypted = bool(flags & 0x00010000)
        compressed = bool(flags & 0x00000200)
        single_unit = bool(flags & 0x01000000)
        if flags & 0x00000100:
            raise ValueError(f'{self.path}: MPQ implode compression unsupported: {name}')
        if flags & 0x04000000:
            raise ValueError(f'{self.path}: MPQ sector CRC layout unsupported: {name}')
        key = None
        if encrypted:
            key = hash_string(name, 3)
            if flags & 0x00020000:  # MPQ_FILE_FIX_KEY
                key = (((key + off) & 0xFFFFFFFF) ^ fsize) & 0xFFFFFFFF
        if flags & 0x01000000:
            unit = decrypt(raw, key) if encrypted else raw
            if compressed and len(raw) < fsize:
                decoded = _decompress(unit)
                if len(decoded) != fsize:
                    raise ValueError(f'{self.path}: compressed MPQ member size mismatch: {name}')
                return decoded
            if len(unit) < fsize:
                raise ValueError(f'{self.path}: truncated MPQ single-unit member: {name}')
            return unit[:fsize]
        if not compressed and not encrypted:
            # Ordinary uncompressed, unencrypted members have no sector
            # offset table; their bytes are stored contiguously.
            if len(raw) < fsize:
                raise ValueError(f'{self.path}: truncated MPQ member: {name}')
            return raw[:fsize]
        sector = 512 << self.sector_shift
        n = (fsize + sector - 1) // sector
        offset_bytes = 4 * (n + 1)
        if len(raw) < offset_bytes:
            raise ValueError(f'{self.path}: truncated MPQ sector-offset table: {name}')
        offset_raw = raw[:offset_bytes]
        if encrypted:
            offset_raw = decrypt(offset_raw, (key - 1) & 0xFFFFFFFF)
        offsets = struct.unpack_from(f'<{n + 1}I', offset_raw, 0)
        if offsets[0] < offset_bytes or offsets[-1] > len(raw):
            raise ValueError(f'{self.path}: invalid MPQ sector-offset bounds: {name}')
        out = bytearray()
        for i in range(n):
            start, end = offsets[i], offsets[i + 1]
            if start > end or end > len(raw):
                raise ValueError(f'{self.path}: invalid MPQ sector offsets: {name}')
            chunk = raw[start:end]
            if encrypted:
                chunk = decrypt(chunk, (key + i) & 0xFFFFFFFF)
            expected = min(sector, fsize - i * sector)
            # MPQ stores an individual sector uncompressed when its stored
            # size is >= its expected decoded size. Do not guess from the
            # bytes: raw terrain/script data can coincidentally start with a
            # valid zlib-looking sequence (0x78 0x9c). Trying to decompress
            # such a raw sector can silently return same-sized corrupt bytes.
            if len(chunk) >= expected:
                decoded = chunk[:expected]
            elif compressed:
                decoded = _decompress(chunk)
            else:
                decoded = chunk
            if len(decoded) != expected:
                raise ValueError(f'{self.path}: MPQ sector decoded-size mismatch: {name} sector {i}')
            out += decoded
        return bytes(out[:fsize])

    def member_sizes(self):
        out = {}
        for slot in range(self.hash_table_entries):
            e = struct.unpack_from('<IIHHI', self.hash_table, slot * 16)
            if e[4] == 0xFFFFFFFE or e[4] >= self.block_table_entries:
                continue
            off, csize, fsize, flags = struct.unpack_from('<IIII', self.block_table, e[4] * 16)
            if not flags & 0x80000000:
                continue
            out[e[4]] = (off, csize, fsize, flags)
        return out

    def close(self):
        self.f.close()


