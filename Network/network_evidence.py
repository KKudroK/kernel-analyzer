"""Single-file KernelDump network evidence analyzer.

Requires Python 3.10+ only; all imports are from the standard library.
No local Python modules, color renderer, HTML assets or live server are needed.
Input: KernelDump schema 2 collection and exact local kernel ISF.
"""
from __future__ import annotations

import argparse
import bisect
import base64
import codecs
import collections
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import hmac
import ipaddress
from itertools import islice
import json
import logging
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import unicodedata
from types import SimpleNamespace

BASE = Path(__file__).resolve().parent
LABELS = {'decrypted': '복호화 성공', 'plaintext': '평문 후보', 'ciphertext': '미복호화 TLS 후보'}



# 1. Collection integrity and physical memory coverage

class EvidenceError(Exception):
    """Invalid input, unsupported input, or unavailable evidence."""


@dataclass(frozen=True)
class Range:
    start: int
    end: int  # Exclusive, unlike the inclusive end in a LiME header.
    status: str
    header_offset: int | None = None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def uint(value, name: str) -> int:
    require(type(value) is int and 0 <= value < 2**64, f"Invalid {name}")
    return value


class DumpCase:
    """Immutable input paths plus a validated physical coverage index.

    Integrity checks establish agreement with the supplied manifest, not its
    authenticity or an atomic snapshot. PFN classification is not re-executed.
    """

    def __init__(self, directory: Path):
        self.directory = directory.resolve(strict=True)
        manifest_path = self.directory / "manifest.json"
        require(manifest_path.stat().st_size <= 16 * 1024 * 1024, "Manifest too large")
        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        m = self.manifest
        require(isinstance(m, dict) and m.get("schema") == 2, "KernelDump schema 2 required")
        require(m.get("tool") == "kerneldump", "Not a KernelDump manifest")
        require(m.get("scope") in ("kernel-focused", "full-ram"), "Unsupported scope")
        require(m.get("status") in ("complete_for_policy", "partial", "failed"), "Invalid capture status")
        require(m.get("artifact") in ("memory.lime", "memory.lime.partial"), "Invalid image name")
        self.image = (self.directory / m["artifact"]).resolve(strict=True)
        self.ledger = (self.directory / "ranges.jsonl").resolve(strict=True)
        require(self.image.parent == self.directory and self.ledger.parent == self.directory,
                "Evidence files must stay in the collection directory")
        require(sha256_file(self.image) == m.get("lime_sha256"), "LiME SHA256 mismatch")
        require(sha256_file(self.ledger) == m.get("ranges_sha256"), "Ledger SHA256 mismatch")
        self.manifest_sha256 = sha256_file(manifest_path)
        self.ranges: list[Range] = []
        self._validate_ranges()
        self.starts = [r.start for r in self.ranges]

    def _validate_ranges(self) -> None:
        m = self.manifest
        ram = m.get("ram_ranges")
        require(isinstance(ram, list) and bool(ram), "Missing RAM ranges")
        previous = 0
        for pair in ram:
            require(isinstance(pair, list) and len(pair) == 2, "Invalid RAM range")
            a, b = (uint(pair[0], "RAM start"), uint(pair[1], "RAM end"))
            require(previous <= a < b and a % 4096 == b % 4096 == 0, "Invalid RAM ordering/alignment")
            previous = b
        chunk_bound = uint(m.get("chunk_bytes"), "chunk_bytes")
        require(0 < chunk_bound <= 16 * 1024 * 1024, "Invalid chunk bound")
        ram_index, cursor, file_offset = 0, ram[0][0], 0
        totals = {"selected": 0, "policy_excluded": 0, "unsafe_pfn": 0, "unmapped": 0}
        with self.ledger.open("rb") as ledger, self.image.open("rb") as image:
            while raw := ledger.readline(1024 * 1024 + 1):
                require(len(raw) <= 1024 * 1024 and raw.endswith(b"\n"), "Oversized/truncated ledger line")
                row = json.loads(raw)
                require(isinstance(row, dict), "Invalid ledger record")
                a, size = uint(row.get("physical_start"), "physical_start"), uint(row.get("bytes"), "bytes")
                while ram_index < len(ram) and cursor == ram[ram_index][1]:
                    ram_index += 1
                    if ram_index < len(ram):
                        cursor = ram[ram_index][0]
                require(ram_index < len(ram) and a == cursor and 0 < size <= chunk_bound
                        and size % 4096 == 0 and a + size <= ram[ram_index][1],
                        "Coverage gap, overlap, or out-of-RAM ledger entry")
                status = row.get("status")
                require(status in totals, "Unknown ledger status")
                header_offset = None
                if status == "selected":
                    require(row.get("file_offset") == file_offset, "LiME ledger offset mismatch")
                    header = image.read(32)
                    require(len(header) == 32, "Truncated LiME header")
                    require(struct.unpack("<IIQQQ", header) == (0x4C694D45, 1, a, a + size - 1, 0),
                            "LiME header mismatch")
                    body = image.read(size)
                    require(len(body) == size, "Truncated LiME payload")
                    require(hashlib.sha256(body).hexdigest() == row.get("sha256"), "Range SHA256 mismatch")
                    header_offset = file_offset
                    file_offset += 32 + size
                elif status == "policy_excluded":
                    require(m["scope"] == "kernel-focused", "Exclusion in full-RAM image")
                self.ranges.append(Range(a, a + size, status, header_offset))
                totals[status] += size
                cursor = a + size
            require(image.read(1) == b"", "Unaccounted LiME bytes")
        expected = sum(b - a for a, b in ram)
        accounted = sum(totals.values())
        counters = {"file_bytes": file_offset, "payload_bytes": totals["selected"],
                    "policy_excluded_bytes": totals["policy_excluded"],
                    "unavailable_bytes": totals["unsafe_pfn"] + totals["unmapped"],
                    "ranges": len(self.ranges), "expected_ram_bytes": expected,
                    "accounted_bytes": accounted, "unprocessed_bytes": expected - accounted}
        for key, value in counters.items():
            require(m.get(key) == value, f"Manifest counter mismatch: {key}")
        processed_end = self.ranges[-1].end if self.ranges else 0
        missing = [{"physical_start": max(a, processed_end), "bytes": b - max(a, processed_end),
                    "status": "unprocessed"} for a, b in ram if max(a, processed_end) < b]
        require(m.get("unprocessed_ranges") == missing, "Unprocessed coverage mismatch")
        for row in missing:
            self.ranges.append(Range(row["physical_start"], row["physical_start"] + row["bytes"], "unprocessed"))
        if m["status"] == "complete_for_policy":
            require(accounted == expected and counters["unavailable_bytes"] == 0
                    and m.get("errors") == [] and m["artifact"] == "memory.lime",
                    "Invalid complete_for_policy claim")

    def locate(self, address: int) -> Range | None:
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.ranges[index].end:
            return self.ranges[index]
        return None

    def spans(self, address: int, size: int) -> list[dict]:
        require(address >= 0 and size >= 0, "Negative physical read")
        result = []
        end = address + size
        while address < end:
            r = self.locate(address)
            if r is None:
                next_index = bisect.bisect_right(self.starts, address)
                stop = min(end, self.starts[next_index] if next_index < len(self.starts) else end)
                result.append({"physical_address": hex(address), "bytes": stop - address,
                               "status": "outside_recorded_ram", "file_offset": None})
            else:
                stop = min(end, r.end)
                offset = r.header_offset + 32 + address - r.start if r.header_offset is not None else None
                result.append({"physical_address": hex(address), "bytes": stop - address,
                               "status": r.status, "file_offset": hex(offset) if offset is not None else None})
            address = stop
        return result

    def read_physical(self, address: int, size: int) -> bytes:
        parts = self.spans(address, size)
        with self.image.open("rb") as image:
            data = bytearray()
            for part in parts:
                require(part["status"] == "selected", f"Physical data unavailable: {part}")
                image.seek(int(part["file_offset"], 16))
                block = image.read(part["bytes"])
                require(len(block) == part["bytes"], "Input changed/truncated after verification")
                data.extend(block)
        return bytes(data)

    def provenance(self) -> dict:
        return {"directory": str(self.directory), "image": str(self.image),
                "manifest_sha256": self.manifest_sha256,
                "lime_sha256": self.manifest["lime_sha256"],
                "ranges_sha256": self.manifest["ranges_sha256"],
                "integrity": "hashes_headers_payloads_and_coverage_checked",
                "capture_status": self.manifest["status"], "atomic": False,
                "source": self.manifest.get("source", {})}


# 2. Kernel symbols and virtual address translation

def file_mode_profile(banner: str) -> dict:
    """Select reviewed upstream f_mode constants using the captured kernel banner.

    FMODE_BACKING moved from bit 25 to bit 24 in Linux 6.14. Bit 25
    subsequently means FMODE_NONOTIFY, so testing both bits is not valid.
    ISF structure layouts do not normally include these preprocessor macros.
    Vendor backports of the flag assignment require a separately reviewed profile.
    """
    match = re.match(r"Linux version ((\d+)\.(\d+)\S*)", banner)
    require(match is not None, "Cannot select file-mode constants: unrecognized kernel banner")
    release = match.group(1)
    version = (int(match.group(2)), int(match.group(3)))
    if release == "7.0.0-38-generic":
        # Reviewed on the actual Ubuntu lab node against its installed headers.
        # This is an exact vendor build rule, not unreviewed Linux 7.x support.
        return {"kernel_release": release, "fmode_backing": 1 << 24,
                "basis": "exact_vendor_header_review",
                "reference": "/usr/src/linux-headers-7.0.0-38/include/linux/fs.h:171"}
    require((6, 5) <= version <= (6, 18),
            f"No reviewed file-mode profile for Linux {release}; supported upstream series: 6.5-6.18")
    modern = version >= (6, 14)
    return {"kernel_release": release, "fmode_backing": 1 << (24 if modern else 25),
            "basis": "upstream_version_rule",
            "reference": "https://github.com/torvalds/linux/blob/"
                         + ("v6.14" if modern else "v6.13") + "/include/linux/fs.h"}


class X64Memory:
    """Read retained physical pages through an x86-64 four-level page table.

    Only present entries are followed. Missing pages never become zero bytes.
    Physical addresses use the architectural 52-bit address field. Encrypted
    page tables, LA57 and nonstandard address-bit encodings are not supported.
    """
    address_mask = (1 << 48) - 1
    bits_per_register = 64
    page_size = 4096
    physical_mask = ((1 << 52) - 1) & ~4095

    def __init__(self, case, root):
        require(type(root) is int and 0 < root < 1 << 52 and root % 4096 == 0,
                'Invalid page-table root')
        self.case, self.root = case, root
        self.config = {'page_map_offset': root}
        self.pages, self.translations = collections.OrderedDict(), collections.OrderedDict()

    def physical_page(self, address):
        if address not in self.pages:
            data = self.case.read_physical(address, 4096)
            require(len(data) == 4096, 'Truncated physical page')
            self.pages[address] = data
            if len(self.pages) > 2048:
                self.pages.popitem(last=False)
        self.pages.move_to_end(address)
        return self.pages[address]

    def translate(self, address):
        require(type(address) is int and 0 <= address < 1 << 64, 'Invalid virtual address')
        # Internal objects use normalized low 48 bits, as do evidence addresses.
        require(address <= self.address_mask or address >= 0xffff800000000000,
                'Non-canonical/unsupported virtual address')
        va = address & self.address_mask
        vpn = va >> 12
        if vpn in self.translations:
            self.translations.move_to_end(vpn)
            return self.translations[vpn] + (va & 4095)
        table = self.root
        for shift in (39, 30, 21, 12):
            entry = struct.unpack_from('<Q', self.physical_page(table), ((va >> shift) & 511) * 8)[0]
            require(entry & 1, f'Page-table entry not present at virtual {hex(address)} level {shift}')
            # Software flags above bit 51 (including Linux saved-dirty and
            # NOPTISHADOW), NX and protection keys are not physical address bits.
            large = shift in (30, 21) and bool(entry & 128)
            require(not (shift == 39 and entry & 128), 'Invalid PML4 large-page flag')
            if large or shift == 12:
                if large:
                    require(entry & (((1 << shift) - 1) & ~8191) == 0,
                            'Reserved bits set in large-page address')
                mask = ((1 << 52) - 1) & ~((1 << shift) - 1)
                physical = (entry & mask) + (va & ((1 << shift) - 1))
                self.translations[vpn] = physical & ~4095
                if len(self.translations) > 16384:
                    self.translations.popitem(last=False)
                return physical
            table = entry & self.physical_mask
        raise EvidenceError('Incomplete page-table walk')

    def mapping(self, address, size):
        require(type(size) is int and 0 <= size <= 256 * 1024**2, 'Unbounded virtual read')
        require(0 <= address < 1 << 64 and address + size <= 1 << 64, 'Virtual read overflow')
        left = size
        while left:
            count = min(left, 4096 - (address & 4095))
            physical = self.translate(address)
            yield address, count, physical, count, 'physical'
            address += count
            left -= count

    def read(self, address, size, pad=False):
        require(not pad, 'Zero padding is prohibited')
        return b''.join(self.physical_page(pa & ~4095)[pa & 4095:(pa & 4095) + length]
                        for _, length, pa, _, _ in self.mapping(address, size))

    def close(self):
        self.pages.clear()
        self.translations.clear()


class ISFTypes:
    """Small explicit ISF reader; no executable type extensions or plugins."""
    def __init__(self, data):
        require(all(isinstance(data.get(k), dict) for k in ('base_types', 'user_types', 'symbols')),
                'ISF is missing type/symbol dictionaries')
        pointer = data['base_types'].get('pointer', {})
        require(pointer.get('size') == 8 and pointer.get('endian') == 'little',
                'Only little-endian x86-64 ISF is supported')
        self.data, self.fields = data, {}

    def size(self, spec, depth=0):
        require(depth < 32, 'Recursive/unbounded ISF type')
        kind = spec['kind']
        if kind == 'pointer':
            return 8
        if kind == 'base':
            value = self.data['base_types'][spec['name']]['size']
        elif kind in ('struct', 'union'):
            value = self.data['user_types'][spec['name']]['size']
        elif kind == 'enum':
            value = self.data['enums'][spec['name']]['size']
        elif kind == 'array':
            require(type(spec['count']) is int and spec['count'] >= 0, 'Invalid ISF array count')
            value = spec['count'] * self.size(spec['subtype'], depth + 1)
        elif kind == 'bitfield':
            value = self.size(spec['type'], depth + 1)
        else:
            raise EvidenceError('Unsupported ISF type: ' + str(kind))
        require(type(value) is int and 0 <= value <= 256 * 1024**2, 'Invalid ISF type size')
        return value

    def field(self, name, member, trail=()):
        key = name, member
        if key in self.fields:
            return self.fields[key]
        require(name not in trail and len(trail) < 32, 'Cyclic anonymous ISF type')
        fields = self.data['user_types'][name]['fields']
        if member in fields:
            field = fields[member]
            result = field['offset'], field['type']
        else:
            matches = []
            for field in fields.values():
                if field.get('anonymous') and field['type']['kind'] in ('struct', 'union'):
                    try:
                        offset, spec = self.field(field['type']['name'], member, trail + (name,))
                        matches.append((field['offset'] + offset, spec))
                    except KeyError:
                        pass
            if not matches:
                raise KeyError(name + '.' + member)
            require(len(matches) == 1, 'Ambiguous anonymous ISF field: ' + name + '.' + member)
            result = matches[0]
        require(type(result[0]) is int and result[0] >= 0, 'Invalid ISF member offset')
        self.fields[key] = result
        return result


@dataclass(frozen=True)
class ObjectLocation:
    offset: int
    size: int


class KernelObject:
    def __init__(self, kernel, spec, address):
        self.kernel, self.spec = kernel, spec
        self.location = ObjectLocation(address & X64Memory.address_mask, kernel.types.size(spec))

    def member(self, name):
        require(self.spec['kind'] in ('struct', 'union'), 'Member read on a non-structure')
        offset, spec = self.kernel.types.field(self.spec['name'], name)
        return KernelObject(self.kernel, spec, self.location.offset + offset)

    def __getattr__(self, name):
        if name.startswith('_'):
            raise AttributeError(name)
        try:
            return self.member(name)
        except KeyError as exc:
            raise AttributeError(name) from exc

    def has_member(self, name):
        try:
            self.kernel.types.field(self.spec['name'], name)
            return True
        except KeyError:
            return False

    def __int__(self):
        spec = self.spec
        kind = spec['kind']
        if kind == 'bitfield':
            raw = int(KernelObject(self.kernel, spec['type'], self.location.offset))
            shift, width = spec['bit_position'], spec['bit_length']
            require(type(shift) is int and type(width) is int and
                    0 <= shift < shift + width <= self.location.size * 8, 'Invalid ISF bitfield')
            value = (raw >> shift) & ((1 << width) - 1)
            base = self.kernel.types.data['base_types'].get(spec['type'].get('name'), {})
            return value - (1 << width) if base.get('signed') and value & (1 << (width - 1)) else value
        if kind == 'pointer':
            base = {'endian': 'little', 'signed': False, 'kind': 'int'}
        elif kind == 'base':
            base = self.kernel.types.data['base_types'][spec['name']]
        elif kind == 'enum':
            enum = self.kernel.types.data['enums'][spec['name']]
            base = self.kernel.types.data['base_types'][enum['base']]
        else:
            raise EvidenceError('Non-scalar ISF value: ' + kind)
        require(base.get('kind') in ('int', 'bool', 'char') and 0 < self.location.size <= 16,
                'Unsupported scalar ISF value')
        return int.from_bytes(self.kernel.layer.read(self.location.offset, self.location.size),
                              base.get('endian', 'little'), signed=base.get('signed', False))


class KernelType:
    def __init__(self, types, name):
        self.types, self.name = types, name

    def relative_child_offset(self, name):
        return self.types.field(self.name, name)[0]


class KernelSymbols:
    def __init__(self, types, layer, relocation):
        self.types, self.layer, self.offset = types, layer, relocation

    def get_symbol(self, name):
        value = self.types.data['symbols'][name]['address']
        require(type(value) is int and 0 <= value < 1 << 64, 'Invalid ISF symbol address')
        return SimpleNamespace(address=value)

    def get_type(self, name):
        require(name in self.types.data['user_types'], 'Missing ISF structure: ' + name)
        return KernelType(self.types, name)

    def object(self, kind, offset, absolute=True):
        require(absolute, 'Kernel object requires an absolute address')
        spec = {'kind': self.types.data['user_types'][kind]['kind'], 'name': kind}
        return KernelObject(self, spec, offset)


def read_isf(path):
    opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rb') as stream:
        raw = stream.read(256 * 1024**2 + 1)
    require(len(raw) <= 256 * 1024**2, 'ISF exceeds 256 MiB')
    return json.loads(raw)


def select_isf(symbols, banner):
    symbols = symbols.resolve(strict=True)
    if symbols.is_file():
        data = read_isf(symbols)
        candidates = [(symbols, data)]
    else:
        paths = list(islice((p for p in sorted(symbols.rglob('*')) if p.is_file() and
                            (p.name.endswith('.json') or p.name.endswith('.json.gz') or p.name.endswith('.json.xz'))), 257))
        require(len(paths) <= 256, 'ISF directory exceeds 256 candidates; specify one file')
        candidates = []
        for path in paths:
            data = read_isf(path)
            encoded = data.get('symbols', {}).get('linux_banner', {}).get('constant_data')
            if encoded and base64.b64decode(encoded, validate=True).rstrip(b'\0') == banner:
                candidates.append((path, data))
    require(len(candidates) == 1, 'Need one matching ISF; specify the exact file explicitly')
    path, data = candidates[0]
    encoded = data.get('symbols', {}).get('linux_banner', {}).get('constant_data')
    if encoded:
        require(base64.b64decode(encoded, validate=True).rstrip(b'\0') == banner, 'ISF banner mismatch')
    return path, data


def find_kernel_roots(case, types, relocation, banner):
    """Derive candidate physical roots from retained kernel-image banner copies.

    Link-time symbol differences locate init_top_pgt relative to linux_banner.
    A copy is accepted only when its page tables independently map the banner,
    root symbol, init_task identity, and captured direct-map base correctly.
    """
    symbols = types.data['symbols']
    root_name = next((n for n in ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir') if n in symbols), None)
    require(root_name is not None, 'ISF has no supported kernel page-table symbol')
    banner_symbol = symbols['linux_banner']['address']
    root_symbol = symbols[root_name]['address']
    needle = banner + b'\0'
    seen, accepted, attempted = set(), [], 0
    for base, data, overlap, fresh in physical_chunks(case, case.manifest['payload_bytes']):
        start = 0
        while (at := data.find(needle, start)) >= 0:
            start = at + 1
            if at + len(needle) <= overlap:
                continue
            physical = base + at
            root = physical + root_symbol - banner_symbol
            if root in seen or root <= 0 or root % 4096:
                continue
            seen.add(root)
            attempted += 1
            require(attempted <= 128, 'Too many page-table candidates; evidence is ambiguous')
            layer = None
            try:
                layer = X64Memory(case, root)
                kernel = KernelSymbols(types, layer, relocation)
                banner_va = banner_symbol + relocation
                require(layer.translate(banner_va) == physical, 'Banner physical mapping mismatch')
                require(layer.read(banner_va, len(needle)) == needle, 'Kernel banner bytes mismatch')
                require(layer.translate(root_symbol + relocation) == root, 'Page-table self mapping mismatch')
                task = kernel.object('task_struct', symbols['init_task']['address'] + relocation)
                require(int(task.pid) == int(task.tgid) == 0, 'init_task identity mismatch')
                comm = layer.read(task.comm.location.offset, task.comm.location.size).split(b'\0', 1)[0]
                require(comm in (b'swapper', b'swapper/0'), 'init_task comm mismatch')
                direct = case.manifest['source'].get('page_offset_base')
                require(type(direct) is int and direct >= 0xffff800000000000, 'Missing captured direct-map base')
                actual = int.from_bytes(layer.read(symbols['page_offset_base']['address'] + relocation, 8), 'little')
                require(actual == direct, 'Direct-map base mismatch')
                require(layer.translate(direct + root) == root, 'Direct-map page-table mismatch')
                if 'pgtable_l5_enabled' in symbols:
                    require(layer.read(symbols['pgtable_l5_enabled']['address'] + relocation, 4) == b'\0'*4,
                            'Five-level page tables are unsupported')
                accepted.append((root, physical, root_name))
            except (EvidenceError, KeyError, AttributeError, ValueError):
                pass
            finally:
                if layer is not None:
                    layer.close()
    require(len(accepted) == 1, 'Cannot uniquely validate a four-level kernel page table: '
            + str(len(accepted)) + ' matches. Required kernel-image pages may be absent.')
    return accepted[0], attempted


class LinuxBackend:
    def __init__(self, case: DumpCase, symbols: Path, cache: Path):
        self.case, self.issues = case, []
        self.errors = (EvidenceError, AttributeError, KeyError, TypeError, ValueError)
        source = case.manifest.get('source', {})
        banner = source.get('kernel_banner')
        require(isinstance(banner, str) and 0 < len(banner.encode()) <= 4096, 'Missing/invalid kernel banner')
        self.file_mode_profile = file_mode_profile(banner)
        self.isf_path, self.isf = select_isf(symbols, banner.encode())
        types = ISFTypes(self.isf)
        captured = source.get('symbols', {})
        required = ('linux_banner', 'init_task')
        require(all(type(captured.get(name)) is int and captured[name] > 0 and
                    name in self.isf['symbols'] for name in required),
                'Native decoder needs captured linux_banner and init_task addresses in manifest.source.symbols')
        offsets = {captured[name] - self.isf['symbols'][name]['address'] for name in required}
        require(len(offsets) == 1, 'Captured symbols disagree with ISF relocation')
        relocation = offsets.pop()
        require(relocation % 4096 == 0, 'Unaligned kernel relocation')
        for name, address in captured.items():
            if name in self.isf['symbols'] and address:
                require(address - self.isf['symbols'][name]['address'] == relocation,
                        'Captured symbol disagrees with ISF: ' + name)
        (root, physical, root_name), attempted = find_kernel_roots(case, types, relocation, banner.encode())
        self.layer = X64Memory(case, root)
        self.kernel = KernelSymbols(types, self.layer, relocation)
        self.root_evidence = {'root_symbol': root_name, 'banner_physical_address': hex(physical),
                             'candidate_roots_examined': attempted,
                             'checks': ['relocated_manifest_symbols', 'banner_bytes_and_mapping',
                                        'root_self_mapping', 'init_task_pid_tgid_comm', 'direct_map_base_and_mapping']}
        self.check_identity()


    def check_identity(self) -> None:
        source = self.case.manifest.get("source", {})
        banner = source.get("kernel_banner")
        require(isinstance(banner, str) and bool(banner), "Missing captured kernel banner")
        address = self.kernel.get_symbol("linux_banner").address + self.kernel.offset
        actual = self.layer.read(address, len(banner.encode()) + 1, pad=False)
        require(actual == banner.encode() + b"\0", "Kernel banner mismatch")
        init = self.init_task()
        captured = source.get("symbols", {}).get("init_task")
        if captured:
            require(self.norm(init.location.offset) == self.norm(captured), "Captured init_task address mismatch")

    def norm(self, address: int) -> int:
        return int(address) & self.layer.address_mask

    def obj(self, kind: str, address: int):
        return self.kernel.object(kind, offset=address, absolute=True)

    def init_task(self):
        return self.obj("task_struct", self.kernel.get_symbol("init_task").address + self.kernel.offset)

    def issue(self, stage: str, error, address: int | None = None) -> None:
        item = {"stage": stage, "detail": str(error)}
        if address is not None:
            item["kernel_address"] = hex(address)
        if hasattr(error, "invalid_address"):
            item["unreadable_address"] = hex(error.invalid_address)
            item["layer"] = error.layer_name
        self.issues.append(item)

    def bytes_at(self, address: int, size: int) -> bytes:
        require(0 <= size <= 4096, "String/field read exceeds bound")
        return self.layer.read(address, size, pad=False)

    def evidence(self, field) -> dict:
        return self.evidence_at(field.location.offset, field.location.size)

    def evidence_at(self, address: int, size: int) -> dict:
        require(0 <= size <= 4096, "Evidence read exceeds bound")
        result = {"kernel_address": hex(address), "bytes": size}
        try:
            result["raw_hex"] = self.layer.read(address, size, pad=False).hex()
            spans = []
            for _, length, physical, mapped_length, _ in self.layer.mapping(address, size):
                require(length == mapped_length, "Unexpected non-linear Intel mapping")
                spans.extend(self.case.spans(physical, length))
            result["physical_spans"] = spans
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def find_process(self, host_pid: int, limit: int):
        """Search process leaders by host TGID. A TID is intentionally not accepted."""
        init = self.init_task()
        member_offset = self.kernel.get_type("task_struct").relative_child_offset("tasks")
        head = self.norm(init.location.offset + member_offset)
        link = int(init.tasks.next)
        seen = set()
        while self.norm(link) != head:
            require(link != 0 and self.norm(link) not in seen, "Broken/cyclic task list")
            require(len(seen) < limit, "Task traversal limit reached")
            seen.add(self.norm(link))
            task = self.obj("task_struct", link - member_offset)
            try:
                if int(task.tgid) == host_pid and int(task.pid) == host_pid:
                    return task
            except self.errors as exc:
                self.issue("task_identity", exc, task.location.offset)
            link = int(task.tasks.next)
        return None



    def mapped_path(self, file):
        """Mirror file_user_path for FMODE_BACKING (notably overlayfs mappings)."""
        if int(file.f_mode) & self.file_mode_profile["fmode_backing"]:
            offset = self.kernel.get_type("backing_file").relative_child_offset("file")
            backing = self.obj("backing_file", file.location.offset - offset)
            return backing.user_path, "backing_file.user_path"
        return file.f_path, "file.f_path"

    def resolve_special_path(self, file_path) -> dict | None:
        """Emulate a recognized d_dname formatter; never execute kernel code.

        Match fs/d_path.c: a callback on a mounted root is bypassed. For
        simple_dname, '/' and ' (deleted)' are formatting literals, not
        evidence of a filesystem path or a historical deletion event.
        """
        dentry = self.obj("dentry", int(file_path.dentry))
        if not dentry.has_member("d_op") or not int(dentry.d_op):
            return None
        operations = self.obj("dentry_operations", int(dentry.d_op))
        if not operations.has_member("d_dname") or not int(operations.d_dname):
            return None
        parent = int(dentry.d_parent)
        mount = self.obj("vfsmount", int(file_path.mnt))
        mount_root = int(mount.mnt_root)
        if self.norm(parent) == self.norm(dentry.location.offset) == self.norm(mount_root):
            return None

        callback = int(operations.d_dname)
        result = {"path": None, "status": "special_path_unrendered", "kind": "synthetic",
                  "basis": "dentry_operations.d_dname", "callback_address": hex(callback),
                  "dentry_address": hex(dentry.location.offset), "components_leaf_first": []}
        try:
            result["evidence"] = {"dentry": self.evidence(file_path.dentry),
                                  "mount": self.evidence(file_path.mnt),
                                  "d_op": self.evidence(dentry.d_op),
                                  "d_dname": self.evidence(operations.d_dname),
                                  "d_parent": self.evidence(dentry.d_parent),
                                  "mnt_root": self.evidence(mount.mnt_root)}
            expected = self.kernel.get_symbol("simple_dname").address + self.kernel.offset
            result["expected_callback_address"] = hex(self.norm(expected))
            require(self.norm(callback) == self.norm(expected), "Unsupported d_dname callback")
            result.update(callback_symbol="simple_dname", basis="simple_dname")
            length, address = int(dentry.d_name.len), int(dentry.d_name.name)
            result["evidence"].update(name_length=self.evidence(dentry.d_name.len),
                                      name_pointer=self.evidence(dentry.d_name.name))
            require(0 < length <= 4096, "Invalid synthetic name length")
            name_evidence = self.evidence_at(address, length)
            result["evidence"]["name_bytes"] = name_evidence
            require("error" not in name_evidence,
                    "Cannot read synthetic name: " + name_evidence.get("error", ""))
            raw = bytes.fromhex(name_evidence["raw_hex"])
            require(b"\0" not in raw, "Embedded NUL in synthetic name")
            name = raw.decode("utf-8", errors="backslashreplace")
            result.update(path="/" + name + " (deleted)", status="resolved", name=name,
                          name_raw_hex=raw.hex(), deleted_suffix_basis="simple_dname formatting rule")
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def resolve_path(self, task, file_path) -> dict:
        """Render a known synthetic label or walk a filesystem path to task.fs.root."""
        result = {"path": None, "status": "unavailable", "basis": "task.fs.root", "kind": "filesystem",
                  "components_leaf_first": []}
        try:
            special = self.resolve_special_path(file_path)
            if special is not None:
                return special
            root = self.obj("fs_struct", int(task.fs)).root
            target = (self.norm(int(root.dentry)), self.norm(int(root.mnt)))
            dentry_address, mnt_address = int(file_path.dentry), int(file_path.mnt)
            mount_offset = self.kernel.get_type("mount").relative_child_offset("mnt")
            seen, components = set(), []
            for _ in range(1024):
                pair = (self.norm(dentry_address), self.norm(mnt_address))
                if pair == target:
                    result.update(path="/" + "/".join(reversed(components)), status="resolved")
                    return result
                require(all(pair) and pair not in seen, "Broken/cyclic path")
                seen.add(pair)
                dentry = self.obj("dentry", dentry_address)
                mnt = self.obj("vfsmount", mnt_address)
                parent = int(dentry.d_parent)
                if pair[0] == self.norm(int(mnt.mnt_root)):
                    mount = self.obj("mount", mnt_address - mount_offset)
                    parent_mount = int(mount.mnt_parent)
                    if self.norm(parent_mount) == self.norm(mount.location.offset):
                        result.update(path="/" + "/".join(reversed(components)), status="outside_task_root")
                        return result
                    dentry_address = int(mount.mnt_mountpoint)
                    mnt_address = parent_mount + mount_offset
                    continue
                require(self.norm(parent) != pair[0], "Disconnected dentry")
                length = int(dentry.d_name.len)
                require(0 < length <= 4096, "Invalid dentry name length")
                name_address = int(dentry.d_name.name)
                raw = self.bytes_at(name_address, length)
                require(b"/" not in raw and b"\0" not in raw, "Invalid dentry component")
                name = raw.decode("utf-8", errors="backslashreplace")
                components.append(name)
                result["components_leaf_first"].append({"dentry_address": hex(dentry_address),
                    "name_address": hex(name_address), "raw_hex": raw.hex()})
                dentry_address = parent
            raise EvidenceError("Path component limit reached")
        except self.errors as exc:
            result["error"] = str(exc)
            if result["components_leaf_first"]:
                result["status"] = "partial"
            return result

    def provenance(self) -> dict:
        return {'engine': 'stdlib_x86_64_isf', 'version': '1', 'offline': True,
                'external_runtime_dependencies': [], 'isf_url': self.isf_path.as_uri(),
                'isf_sha256': sha256_file(self.isf_path),
                'kernel_virtual_offset': hex(self.kernel.offset),
                'page_table_root_physical': hex(self.layer.root),
                'identity_check': 'captured_symbols_banner_init_task_and_page_table_mapping',
                'translation_evidence': self.root_evidence,
                'synthetic_path_renderers': ['simple_dname'],
                'file_mode_profile': {**self.file_mode_profile,
                                      'fmode_backing': hex(self.file_mode_profile['fmode_backing'])}}

    def close(self) -> None:
        self.layer.close()


# 3. Process FD and kernel object references

O_PATH = 0o10000000


STATUS_FLAGS = ((0o2000, "APPEND"), (0o4000, "NONBLOCK"), (0o10000, "DSYNC"),
                (0o20000, "ASYNC"), (0o40000, "DIRECT"), (0o100000, "LARGEFILE"),
                (0o200000, "DIRECTORY"), (0o400000, "NOFOLLOW"),
                (0o1000000, "NOATIME"), (0o4000000, "SYNC_INTERNAL"),
                (O_PATH, "PATH"), (0o20000000, "TMPFILE_INTERNAL"))


INODE_TYPES = {0o100000: "REG", 0o040000: "DIR", 0o020000: "CHAR",
               0o060000: "BLOCK", 0o010000: "FIFO", 0o140000: "SOCKET", 0o120000: "SYMLINK"}


OBJECT_OPERATIONS = {"eventfd_fops": "EVENTFD", "eventpoll_fops": "EPOLL",
                     "signalfd_fops": "SIGNALFD", "timerfd_fops": "TIMERFD",
                     "inotify_fops": "INOTIFY", "io_uring_fops": "IO_URING",
                     "pidfs_file_operations": "PIDFD", "pidfd_fops": "PIDFD"}


def number(backend, obj, name, record):
    """Read each field separately so one missing field does not discard the FD."""
    try:
        field = obj.member(name)
        record["evidence"][name] = backend.evidence(field)
        return int(field)
    except backend.errors as exc:
        record["errors"].append({"field": name, "detail": str(exc)})
        return None


def pointer_ok(backend, pointer):
    # This backend supports 48-bit x86-64 kernel addresses only.
    if pointer is None:
        return False
    normalized = backend.norm(pointer)
    return (normalized >= 1 << 47 and pointer % 8 == 0
            and pointer in (normalized, normalized | 0xFFFF000000000000))


class FdBackend(LinuxBackend):
    """FD-specific naming; the existing maps decoder remains unchanged."""

    def symbol_at(self, pointer, names):
        for name in names:
            try:
                expected = self.kernel.get_symbol(name).address + self.kernel.offset
                if self.norm(pointer) == self.norm(expected):
                    return name
            except self.errors:
                continue
        return None

    def resolve_special_path(self, file_path):
        result = super().resolve_special_path(file_path)
        if result is None or result["status"] == "resolved" or not result.get("callback_address"):
            return result
        callback = int(result["callback_address"], 16)
        name = self.symbol_at(callback, ("sockfs_dname", "pipefs_dname", "anon_inodefs_dname"))
        if name is None:
            return result
        result.pop("error", None)
        result.update(basis=name, callback_symbol=name,
                      expected_callback_address=hex(self.norm(callback)))
        try:
            dentry = self.obj("dentry", int(file_path.dentry))
            evidence = result.setdefault("evidence", {})
            if name in ("sockfs_dname", "pipefs_dname"):
                evidence["d_inode"] = self.evidence(dentry.d_inode)
                inode_pointer = int(dentry.d_inode)
                require(pointer_ok(self, inode_pointer), "Invalid synthetic-name inode pointer")
                inode = self.obj("inode", inode_pointer)
                evidence["i_ino"] = self.evidence(inode.i_ino)
                prefix = "socket" if name == "sockfs_dname" else "pipe"
                result["path"] = f"{prefix}:[{int(inode.i_ino)}]"
            else:
                evidence["name_length"] = self.evidence(dentry.d_name.len)
                evidence["name_pointer"] = self.evidence(dentry.d_name.name)
                length = int(dentry.d_name.len)
                require(0 < length <= 4096, "Invalid anonymous-inode name length")
                name_bytes = self.evidence_at(int(dentry.d_name.name), length)
                evidence["name_bytes"] = name_bytes
                require("error" not in name_bytes, "Anonymous-inode name bytes unavailable")
                raw = bytes.fromhex(name_bytes["raw_hex"])
                require(b"\0" not in raw, "Embedded NUL in anonymous-inode name")
                result["name_raw_hex"] = raw.hex()
                result["path"] = "anon_inode:" + raw.decode("utf-8", errors="backslashreplace")
            result["status"] = "resolved"
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def provenance(self):
        result = super().provenance()
        result["synthetic_path_renderers"] += ["sockfs_dname", "pipefs_dname", "anon_inodefs_dname"]
        result["fd_flag_profile"] = "Linux x86-64; asm-generic/fcntl.h and FMODE_READ/WRITE"
        return result


def decode_file(backend, task, pointer):
    record = {"file_address": hex(backend.norm(pointer)), "type": None, "type_basis": None,
              "access": None, "flags": None, "flags_raw": None, "unknown_flag_bits": None,
              "path": None, "inode": None, "inode_address": None, "device": None,
              "nlink": None, "file_position": None, "size_bytes": None,
              "evidence": {}, "errors": [], "content": "not_examined"}
    if not pointer_ok(backend, pointer):
        record["errors"].append({"field": "file_pointer", "detail": "Invalid/alignment-mismatched kernel pointer"})
        record["status"] = "partial"
        return record
    file = backend.obj("file", pointer)
    fields = {name: number(backend, file, name, record) for name in
              ("f_mode", "f_flags", "f_op", "f_inode", "f_pos", "private_data")}
    record["f_mode"] = fields["f_mode"]
    record["file_position"] = fields["f_pos"]
    record["file_position_semantics"] = "Object-specific; not bytes transferred or an execution history"
    record["private_data_address"] = hex(fields["private_data"]) if fields["private_data"] is not None else None
    mode, flags = fields["f_mode"], fields["f_flags"]
    if mode is not None:
        record["access"] = {0: "NONE", 1: "R", 2: "W", 3: "RW"}[mode & 3]
    if flags is not None:
        record["flags_raw"] = hex(flags)
        record["flags"] = [label for mask, label in STATUS_FLAGS if flags & mask]
        known = 3
        for mask, _ in STATUS_FLAGS:
            known |= mask
        record["unknown_flag_bits"] = hex(flags & ~known)
        if flags & ~known:
            record["flags"].append(f"UNKNOWN({hex(flags & ~known)})")
        if flags & O_PATH:
            record["access"] = "PATH"
        if flags & 0o4010000 == 0o4010000:
            record["flags"] = [f for f in record["flags"] if f not in ("DSYNC", "SYNC_INTERNAL")] + ["SYNC"]
    try:
        # /proc/PID/fd uses the FD's f_path, not a VMA backing_file.user_path.
        record["path_source"] = "file.f_path"
        record["evidence"]["f_path"] = backend.evidence(file.f_path)
        path = backend.resolve_path(task, file.f_path)
        record["path_resolution"] = path
        record["path"] = path["path"]
        if path["status"] != "resolved":
            record["errors"].append({"field": "path", "detail": path.get("error", path["status"])})
    except backend.errors as exc:
        record["errors"].append({"field": "path", "detail": str(exc)})
    inode_pointer, inode = fields["f_inode"], None
    try:
        require(pointer_ok(backend, inode_pointer), "Invalid/unreadable file inode pointer")
        record["inode_address"] = hex(backend.norm(inode_pointer))
        inode = backend.obj("inode", inode_pointer)
        info = {name: number(backend, inode, name, record) for name in ("i_mode", "i_ino", "i_nlink", "i_sb")}
        record["inode"], record["nlink"] = info["i_ino"], info["i_nlink"]
        if info["i_mode"] is not None:
            record["inode_mode_raw"] = hex(info["i_mode"])
            record["type"] = INODE_TYPES.get(info["i_mode"] & 0o170000)
            record["type_basis"] = "inode.i_mode"
        require(pointer_ok(backend, info["i_sb"]), "Invalid/unreadable superblock pointer")
        sb = backend.obj("super_block", info["i_sb"])
        dev = number(backend, sb, "s_dev", record)
        if dev is not None:
            record["device"] = {"raw": hex(dev), "major": dev >> 20, "minor": dev & ((1 << 20) - 1)}
    except backend.errors as exc:
        record["errors"].append({"field": "inode_metadata", "detail": str(exc)})
    naming = record.get("path_resolution", {}).get("basis")
    if naming == "anon_inodefs_dname":
        record.update(type="ANON", type_basis="verified anon_inodefs_dname callback")
    elif naming == "pipefs_dname" and record["type"] == "FIFO":
        record.update(type="PIPE", type_basis="inode.i_mode + verified pipefs_dname callback")
    if fields["f_op"]:
        record["f_op_address"] = hex(backend.norm(fields["f_op"]))
        operations = backend.symbol_at(fields["f_op"], OBJECT_OPERATIONS)
        if operations:
            record.update(type=OBJECT_OPERATIONS[operations], type_basis="exact relocated file.f_op symbol match",
                          f_op_symbol=operations)
    if record["type"] is None:
        record["errors"].append({"field": "type", "detail": "Object type could not be established"})
    if record["type"] == "REG" and inode is not None:
        record["size_bytes"] = number(backend, inode, "i_size", record)
    record["status"] = "partial" if record["errors"] else "ok"
    return record


def read_word(backend, address):
    evidence = backend.evidence_at(address, 8)
    value = int.from_bytes(bytes.fromhex(evidence["raw_hex"]), "little") if "error" not in evidence else None
    return value, evidence


def list_process_fds(backend, host_pid, max_tasks=200000, max_fds=1048576):
    """Audit both the installed pointers and allocation bitmap, with bounded reads.

    open_fds includes reserved slots whose file has not been installed yet. It is
    therefore not an authoritative count of readable struct file objects.
    """
    report = {"schema": 1, "tool": "process_fds", "requested_host_pid": host_pid,
              "pid_scope": "initial_PID_namespace_process_leader_TGID", "status": "partial",
              "process": None, "table": {}, "fds": [], "same_file_object_groups": [],
              "issues": backend.issues,
              "scope": "FD table of the selected process leader; objects referenced outside this table excluded",
              "limitations": ["Live collection is non-atomic; bitmap/pointer conflicts are not proof of tampering.",
                  "FD references do not establish historical reads, writes, network traffic or object creation.",
                  "Same inode or same name does not establish the same open file object.",
                  "Socket endpoints, object-specific private payloads, Pod attribution and thread-specific tables are not decoded."]}
    try:
        task = backend.find_process(host_pid, max_tasks)
    except backend.errors as exc:
        backend.issue("find_process", exc)
        report["status"] = "process_search_incomplete"
        return report
    if task is None:
        report["status"] = "process_search_incomplete" if backend.issues else "not_found_in_task_list"
        return report
    process = {"host_pid": host_pid, "task_address": hex(task.location.offset), "comm": None, "evidence": {}, "errors": []}
    report["process"] = process
    try:
        process["evidence"]["comm"] = backend.evidence(task.comm)
        process["comm"] = backend.bytes_at(task.comm.location.offset, task.comm.location.size).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
    except backend.errors as exc:
        process["errors"].append({"field": "comm", "detail": str(exc)})
    files_pointer = number(backend, task, "files", process)
    process["files_address"] = hex(files_pointer) if files_pointer is not None else None
    if files_pointer == 0:
        report["status"] = "no_files_struct" if not process["errors"] and not backend.issues else "partial"
        return report
    table = {"evidence": {}, "errors": [], "capacity": None, "scanned_slots": 0,
             "pointer_slots_read": 0, "bitmap_slots_read": 0, "marked_open_observed": 0,
             "bitmap_count_complete": False, "file_pointers_observed": 0,
             "decoded_without_errors": 0, "bitmap_words": [], "unreadable_slot_ranges": []}
    report["table"] = table
    try:
        require(pointer_ok(backend, files_pointer), "Invalid/unreadable task.files pointer")
        files = backend.obj("files_struct", files_pointer)
        fdt_pointer = number(backend, files, "fdt", table)
        require(pointer_ok(backend, fdt_pointer), "Invalid/unreadable files.fdt pointer")
        table["address"] = hex(backend.norm(fdt_pointer))
        fdt = backend.obj("fdtable", fdt_pointer)
        capacity = number(backend, fdt, "max_fds", table)
        require(capacity is not None and capacity > 0, "Invalid/unreadable fdtable capacity")
        table["capacity"] = capacity
        if capacity % 64:
            table["errors"].append({"field": "max_fds", "detail": "Capacity is not aligned to 64-bit bitmap words"})
        limit = min(capacity, max_fds)
        if limit < capacity:
            table["errors"].append({"field": "max_fds", "detail": f"Traversal capped at {limit} of {capacity} slots"})
        arrays = {name: number(backend, fdt, name, table) for name in ("fd", "open_fds", "close_on_exec")}
        for name, pointer in arrays.items():
            if not pointer_ok(backend, pointer):
                table["errors"].append({"field": name, "detail": "Invalid/unreadable table array pointer"})
                arrays[name] = None
        cache, groups = {}, defaultdict(list)
        for start in range(0, limit, 64):
            count = min(64, limit - start)
            words = {}
            for name in ("open_fds", "close_on_exec"):
                if arrays[name] is not None:
                    words[name] = read_word(backend, arrays[name] + (start // 64) * 8)
                else:
                    words[name] = (None, {"error": "Array pointer unavailable"})
            opened, open_evidence = words["open_fds"]
            closed, close_evidence = words["close_on_exec"]
            table["bitmap_words"].append({"first_fd": start, "open_fds": open_evidence, "close_on_exec": close_evidence})
            if opened is not None:
                table["bitmap_slots_read"] += count
                table["marked_open_observed"] += (opened & ((1 << count) - 1)).bit_count()
            else:
                table["errors"].append({"field": "open_fds", "detail": f"Bitmap unreadable for FD slots {start}..{start + count - 1}"})
            block = None
            if arrays["fd"] is not None:
                try:
                    block = backend.bytes_at(arrays["fd"] + start * 8, count * 8)
                except backend.errors:
                    pass  # Individual reads preserve the readable side of a page boundary.
            for offset in range(count):
                fd = start + offset
                slot_address = arrays["fd"] + fd * 8 if arrays["fd"] is not None else None
                slot_evidence = None
                if block is not None:
                    pointer = int.from_bytes(block[offset * 8:(offset + 1) * 8], "little")
                elif slot_address is not None:
                    pointer, slot_evidence = read_word(backend, slot_address)
                else:
                    pointer = None
                table["scanned_slots"] += 1
                if pointer is not None:
                    table["pointer_slots_read"] += 1
                else:
                    gaps = table["unreadable_slot_ranges"]
                    if gaps and gaps[-1]["last_fd"] == fd - 1:
                        gaps[-1]["last_fd"] = fd
                    else:
                        gaps.append({"first_fd": fd, "last_fd": fd})
                open_bit = bool(opened & (1 << offset)) if opened is not None else None
                close_bit = bool(closed & (1 << offset)) if closed is not None else None
                # Empty slots are not open FDs. Preserve allocations lacking an installed file.
                if not pointer and open_bit is not True:
                    continue
                if pointer:
                    table["file_pointers_observed"] += 1
                row = {"fd": fd, "open_bit": open_bit, "close_on_exec": close_bit,
                       "file_address": hex(backend.norm(pointer)) if pointer else None,
                       "slot_state": "installed", "file": None, "errors": [],
                       "evidence": {"slot": slot_evidence or (backend.evidence_at(slot_address, 8)
                                    if slot_address is not None else {"error": "FD array unavailable"}),
                                    "bitmap_word_index": start // 64, "bitmap_bit": offset}}
                if not pointer:
                    row["slot_state"] = "reserved_or_transition" if pointer == 0 else "unreadable_pointer"
                    row["errors"].append({"field": "fd_slot", "detail": "Allocation bit set; no readable installed file pointer"})
                else:
                    if open_bit is not True:
                        row["slot_state"] = "bitmap_mismatch" if open_bit is False else "bitmap_unreadable"
                        row["errors"].append({"field": "open_fds", "detail": "File pointer present; allocation bit clear or unavailable"})
                    key = backend.norm(pointer)
                    if key not in cache:
                        try:
                            cache[key] = decode_file(backend, task, pointer)
                        except backend.errors as exc:
                            cache[key] = {"file_address": hex(key), "status": "partial", "errors": [{"field": "file", "detail": str(exc)}]}
                    row["file"] = cache[key]
                    groups[key].append(fd)
                if close_bit is None:
                    row["errors"].append({"field": "close_on_exec", "detail": "Descriptor flag unavailable"})
                row["status"] = "ok" if not row["errors"] and row["file"] and row["file"]["status"] == "ok" else "partial"
                report["fds"].append(row)
        table["bitmap_count_complete"] = table["bitmap_slots_read"] == capacity
        table["decoded_without_errors"] = sum(row["status"] == "ok" for row in report["fds"])
        report["same_file_object_groups"] = [{"file_address": hex(pointer), "fds": fds,
                                               "basis": "identical observed file pointer in this capture"}
                                              for pointer, fds in groups.items() if len(fds) > 1]
        if table["unreadable_slot_ranges"]:
            table["errors"].append({"field": "fd", "detail": "Some FD array slots are unreadable; total installed FD count unknown"})
    except backend.errors as exc:
        backend.issue("fd_table", exc, files_pointer)
    if (not backend.issues and not process["errors"] and not table["errors"]
            and table["scanned_slots"] == table["capacity"]
            and all(row["status"] == "ok" for row in report["fds"])):
        report["status"] = "ok"
    return report


# 4. Socket queue traversal

class Inspector:
    def __init__(self, backend, isf, output):
        self.b = backend
        self.types = isf['user_types']
        self.bases = isf['base_types']
        self.output = output
        self.layouts = {}
        self.buffers = {}

    def find(self, kind, member):
        cache_key = (kind, member)
        if cache_key in self.layouts:
            return self.layouts[cache_key]
        fields = self.types[kind]['fields']
        if member in fields:
            field = fields[member]
            result = (field['offset'], field['type'])
        else:
            matches = []
            for field in fields.values():
                if field.get('anonymous'):
                    try:
                        offset, spec = self.find(field['type']['name'], member)
                        matches.append((field['offset'] + offset, spec))
                    except KeyError:
                        pass
            if len(matches) != 1:
                raise KeyError(f'{kind}.{member}: {len(matches)} matching fields')
            result = matches[0]
        self.layouts[cache_key] = result
        return result

    def address(self, kind, address, member):
        offset, spec = self.find(kind, member)
        return address + offset, spec

    def field(self, kind, address, member):
        at, spec = self.address(kind, address, member)
        if spec['kind'] == 'pointer':
            size = 8
        elif spec['kind'] == 'base':
            size = self.bases[spec['name']]['size']
        else:
            raise ValueError(f'Non-scalar {kind}.{member}: {spec}')
        return int.from_bytes(self.b.layer.read(at, size, pad=False), 'little')

    def evidence(self, kind, address, member):
        at, spec = self.address(kind, address, member)
        size = 8 if spec['kind'] == 'pointer' else self.bases[spec['name']]['size']
        return self.b.evidence_at(at, size)

    def buffer(self, address):
        key = hex(address)
        if key in self.buffers:
            return key
        row = {'skb_address': key, 'errors': []}
        self.buffers[key] = row
        try:
            values = {name: self.field('sk_buff', address, name)
                      for name in ('len', 'data_len', 'head', 'data', 'tail', 'end', 'sk')}
            row['fields'] = values
            row['field_evidence'] = {name: self.evidence('sk_buff', address, name)
                                     for name in values}
            require(0 <= values['data_len'] <= values['len'] <= 16 * 1024 * 1024,
                    'Invalid/unbounded skb lengths')
            headlen = values['len'] - values['data_len']
            require(values['head'] <= values['data'] <= values['head'] + values['tail']
                    <= values['head'] + values['end'], 'Invalid skb buffer bounds')
            require(values['head'] + values['tail'] - values['data'] == headlen,
                    'skb head length disagrees with tail/data pointers')
            row['linear_bytes'] = headlen
            row['nonlinear_bytes_not_decoded'] = values['data_len']
            row['linear_spans'] = []
            data = bytearray()
            at = values['data']
            left = headlen
            while left:
                count = min(left, 4096 - (at & 4095))
                row['linear_spans'].append(self.b.evidence_at(at, count))
                data.extend(self.b.layer.read(at, count, pad=False))
                at += count
                left -= count
            row['linear_read_status'] = 'complete'
            if data:
                digest = hashlib.sha256(data).hexdigest()
                relative = Path('payloads') / f'{digest}.bin'
                destination = self.output / relative
                if not destination.exists():
                    destination.write_bytes(data)
                row.update(linear_sha256=digest, payload_file=str(relative),
                           printable_fraction=sum(32 <= c <= 126 or c in (9, 10, 13)
                                                  for c in data) / len(data))
                # Protocol labels only: no URLs, headers or secrets in console.
                row['http_markers'] = [{'offset': match.start(),
                                        'kind': 'response' if match.group().startswith(b'HTTP/')
                                        else 'request'}
                                       for match in re.finditer(
                                           rb'(?:HTTP/1\.[01] [1-5][0-9]{2} |(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\r\n ]{1,2048} HTTP/1\.[01]\r\n)',
                                           data)]
        except Exception as exc:
            row['linear_read_status'] = 'unavailable_or_invalid'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return key

    def queue(self, name, address):
        row = {'name': name, 'head_address': hex(address), 'buffers': [], 'errors': []}
        try:
            qlen = self.field('sk_buff_head', address, 'qlen')
            first = self.field('sk_buff_head', address, 'next')
            last = self.field('sk_buff_head', address, 'prev')
            row.update(qlen=qlen, next=hex(first), prev=hex(last))
            row['head_evidence'] = self.b.evidence_at(address, 20)
            require(qlen <= 4096, 'Queue exceeds diagnostic bound')
            at, previous = first, address
            visited = set()
            while at != address:
                require(at != 0 and at not in visited and len(visited) < 4096,
                        'Broken/cyclic/unbounded socket queue')
                visited.add(at)
                require(self.field('sk_buff', at, 'prev') == previous,
                        'Queue reverse link mismatch')
                row['buffers'].append(self.buffer(at))
                previous, at = at, self.field('sk_buff', at, 'next')
            require(previous == last, 'Queue tail mismatch')
            require(len(visited) == qlen, 'Queue length mismatch')
            row['status'] = 'empty' if qlen == 0 else 'traversed'
        except Exception as exc:
            row['status'] = 'partial'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return row

    def tree(self, name, address):
        row = {'name': name, 'root_address': hex(address), 'buffers': [], 'errors': []}
        try:
            root = self.field('rb_root', address, 'rb_node')
            row['root_evidence'] = self.evidence('rb_root', address, 'rb_node')
            stack = [root] if root else []
            visited = set()
            offset, _ = self.find('sk_buff', 'rbnode')
            while stack:
                node = stack.pop()
                require(node not in visited and len(visited) < 4096,
                        'Cyclic/unbounded retransmission tree')
                visited.add(node)
                row['buffers'].append(self.buffer(node - offset))
                for member in ('rb_left', 'rb_right'):
                    child = self.field('rb_node', node, member)
                    if child:
                        stack.append(child)
            row['status'] = 'empty' if not visited else 'traversed'
        except Exception as exc:
            row['status'] = 'partial'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return row


# 5. Linear skb data, page fragments and frag_list

class FragmentInspector(Inspector):
    def __init__(self, backend, isf, output, max_buffer_bytes=16 * 1024 * 1024,
                 max_total_bytes=256 * 1024 * 1024, max_buffers=65536):
        super().__init__(backend, isf, output)
        self.vmemmap = None
        self.vmemmap_evidence = None
        self.page_struct_size = None
        self.max_buffer_bytes = max_buffer_bytes
        self.max_total_bytes = max_total_bytes
        self.max_buffers = max_buffers
        self.attempted_bytes = 0
        self.payloads = {}
        self.visiting = set()

    def initialize_pages(self):
        if self.vmemmap is None:
            symbol = self.b.kernel.get_symbol('vmemmap_base').address + self.b.kernel.offset
            self.vmemmap = int.from_bytes(self.b.layer.read(symbol, 8, pad=False), 'little')
            self.vmemmap_evidence = self.b.evidence_at(symbol, 8)
            self.page_struct_size = self.types['page']['size']
            require(self.page_struct_size > 0, 'Invalid struct page size')

    def buffer(self, address):
        key = hex(address)
        require(address not in self.visiting, 'Cyclic skb fragment list')
        if key in self.buffers:
            return key
        require(len(self.buffers) < self.max_buffers, 'Total skb count limit reached')
        require(len(self.visiting) < 32, 'Fragment recursion limit reached')
        self.visiting.add(address)
        row = {'skb_address': key, 'errors': [], 'segments': []}
        self.buffers[key] = row
        try:
            values = {name: self.field('sk_buff', address, name)
                      for name in ('len', 'data_len', 'head', 'data', 'tail', 'end')}
            row['fields'] = values
            row['field_evidence'] = {name: self.evidence('sk_buff', address, name) for name in values}
            require(0 <= values['data_len'] <= values['len'] <= self.max_buffer_bytes,
                    'Invalid skb length')
            require(self.attempted_bytes + values['len'] <= self.max_total_bytes,
                    'Total payload byte budget reached')
            self.attempted_bytes += values['len']
            linear = values['len'] - values['data_len']
            require(values['head'] <= values['data'] <= values['head'] + values['tail']
                    <= values['head'] + values['end'], 'Invalid skb head bounds')
            require(values['head'] + values['tail'] - values['data'] == linear,
                    'Head length does not match data/tail')
            chunks = []
            assembled = 0
            if linear:
                chunks.append(self.b.layer.read(values['data'], linear, pad=False))
                assembled += linear
                spans = []
                for _, length, physical, mapped, _ in self.b.layer.mapping(values['data'], linear):
                    require(length == mapped, 'Unexpected mapping')
                    spans.extend(self.b.case.spans(physical, length))
                row['segments'].append({'kind': 'linear', 'bytes': linear, 'spans': spans})
            if values['data_len']:
                shared = values['head'] + values['end']
                number = self.field('skb_shared_info', shared, 'nr_frags')
                frag_list = self.field('skb_shared_info', shared, 'frag_list')
                frags_at, frags_type = self.address('skb_shared_info', shared, 'frags')
                require(number <= frags_type['count'], 'Fragment count exceeds exact ISF array')
                frag_type = frags_type['subtype']['name']
                frag_size = self.types[frag_type]['size']
                row.update(nr_frags=number, frag_list=hex(frag_list),
                           shared_info_evidence=self.b.evidence_at(shared, 16))
                for index in range(number):
                    self.initialize_pages()
                    frag = frags_at + index * frag_size
                    names = self.types[frag_type]['fields']
                    if 'netmem' in names:
                        page = self.field(frag_type, frag, 'netmem')
                        require(page & 1 == 0, 'NET_IOV fragment is unsupported')
                        length = self.field(frag_type, frag, 'len')
                        offset = self.field(frag_type, frag, 'offset')
                    elif 'bv_page' in names:
                        page = self.field(frag_type, frag, 'bv_page')
                        length = self.field(frag_type, frag, 'bv_len')
                        offset = self.field(frag_type, frag, 'bv_offset')
                    else:
                        raise ValueError(f'Unsupported fragment layout: {frag_type}')
                    require(page >= self.vmemmap and (page - self.vmemmap) % self.page_struct_size == 0,
                            'Fragment page pointer is outside/alignment-inconsistent with vmemmap')
                    require(0 < length <= self.max_buffer_bytes and offset <= 16 * 1024 * 1024,
                            'Unbounded fragment')
                    require(assembled + length <= values['len'], 'Fragments exceed skb length')
                    pfn = (page - self.vmemmap) // self.page_struct_size
                    physical = pfn * 4096 + offset
                    segment = {'kind': 'page_fragment', 'index': index, 'bytes': length,
                               'page_address': hex(page), 'pfn': pfn, 'page_offset': offset,
                               'physical_address': hex(physical),
                               'metadata_evidence': self.b.evidence_at(frag, frag_size),
                               'spans': self.b.case.spans(physical, length)}
                    row['segments'].append(segment)
                    data = self.b.case.read_physical(physical, length)
                    direct = self.b.case.manifest['source']['page_offset_base'] + physical
                    require(data == self.b.layer.read(direct, length, pad=False),
                            'Physical and virtual reads disagree')
                    chunks.append(data)
                    assembled += length
                linked = []
                while frag_list:
                    require(len(linked) < 4096 and frag_list not in linked, 'Cyclic/unbounded frag_list')
                    linked.append(frag_list)
                    child_key = self.buffer(frag_list)
                    require(child_key in self.payloads, 'Child skb data is missing')
                    require(assembled + len(self.payloads[child_key]) <= values['len'],
                            'Fragment list exceeds skb length')
                    chunks.append(self.payloads[child_key])
                    assembled += len(self.payloads[child_key])
                    row['segments'].append({'kind': 'frag_list', 'skb': child_key,
                                             'bytes': len(self.payloads[child_key])})
                    frag_list = self.field('sk_buff', frag_list, 'next')
            data = b''.join(chunks)
            require(len(data) == values['len'], 'Reconstructed skb length mismatch')
            self.payloads[key] = data
            row.update(status='complete', recovered_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        except Exception as exc:
            row['status'] = 'partial_or_invalid'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        finally:
            self.visiting.remove(address)
        return key


# 6. Strict text decoding and encoding ambiguity

ENCODINGS = ('auto', 'ascii', 'utf-8', 'utf-8-sig', 'cp949', 'euc-kr',
             'utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be')


BOMS = ((codecs.BOM_UTF32_LE, 'utf-32-le'), (codecs.BOM_UTF32_BE, 'utf-32-be'),
        (codecs.BOM_UTF8, 'utf-8-sig'), (codecs.BOM_UTF16_LE, 'utf-16-le'),
        (codecs.BOM_UTF16_BE, 'utf-16-be'))


def hangul(char):
    n = ord(char)
    return 0xac00 <= n <= 0xd7a3 or 0x1100 <= n <= 0x11ff or 0x3130 <= n <= 0x318f


def metrics(text):
    count = len(text)
    printable = sum(c.isprintable() or c in '\r\n\t' for c in text)
    return {'printable_fraction': printable / count if count else 0,
            'hangul_characters': sum(map(hangul, text)),
            'hangul_syllables': sum(0xac00 <= ord(c) <= 0xd7a3 for c in text),
            'unusual_fraction': sum(unicodedata.category(c)[0] in ('C', 'M') and c not in '\r\n\t'
                                    for c in text) / count if count else 1}


def decode_text(data, encoding='auto'):
    """Full-buffer strict decoding. Never replace invalid bytes or silently trim."""
    if encoding not in ENCODINGS:
        raise ValueError('Unsupported encoding: ' + encoding)
    result = {'status': 'unknown_or_binary', 'encoding': None, 'confidence': 'unknown',
              'basis': 'No sufficiently plausible supported text encoding',
              'ambiguous': False, 'compatible_encodings': [], 'candidates': [], 'text': None}
    if not data:
        result.update(status='empty', basis='Empty payload')
        return result

    signature = next(((bom, enc) for bom, enc in BOMS if data.startswith(bom)), None)
    if encoding != 'auto' or signature:
        chosen = encoding if encoding != 'auto' else signature[1]
        # Preserve source bytes in .bin; remove only the matching leading signature.
        matching = next((bom for bom, enc in BOMS if enc == chosen and data.startswith(bom)), b'')
        content = data[len(matching):] if matching else data
        codec = 'utf-8' if chosen == 'utf-8-sig' else chosen
        try:
            text = content.decode(codec, errors='strict')
        except UnicodeDecodeError as exc:
            result.update(status='decode_failed', encoding=chosen,
                          basis='Selected encoding or BOM conflicts with the full payload', error=str(exc))
            return result
        stats = metrics(text)
        result.update(status='decoded' if stats['printable_fraction'] >= 0.95 else 'not_text_like',
                      encoding=chosen, confidence='user_selected' if encoding != 'auto' else 'signature',
                      basis='Explicit user choice' if encoding != 'auto' else 'Recognized BOM and strict full-buffer decode',
                      compatible_encodings=[chosen], text=text, **stats)
        return result

    # ASCII alone cannot distinguish the many compatible source encodings.
    if all(byte < 128 for byte in data):
        text = data.decode('ascii')
        stats = metrics(text)
        if stats['printable_fraction'] >= 0.95:
            result.update(status='decoded', encoding='ascii', confidence='ascii_compatible',
                          basis='ASCII bytes; original compatible source encoding is not distinguishable',
                          compatible_encodings=['ascii', 'utf-8', 'cp949', 'euc-kr'], text=text, **stats)
            return result

    candidates = []
    for codec in ('utf-8', 'cp949', 'euc-kr', 'utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be'):
        try:
            text = data.decode(codec, errors='strict')
            if text.encode(codec, errors='strict') != data:
                continue
        except (UnicodeDecodeError, UnicodeEncodeError):
            continue
        stats = metrics(text)
        if not text or stats['printable_fraction'] < 0.95 or stats['unusual_fraction'] > 0.05:
            continue
        korean = stats['hangul_characters']
        fraction = korean / len(text)
        if codec == 'utf-8':
            score, basis = 100, 'Strict UTF-8 decode and byte-for-byte round trip'
        elif codec in ('cp949', 'euc-kr'):
            # Avoid accepting arbitrary binary merely because a legacy codec can decode it.
            if korean < 1:
                continue
            score = 65 + min(15, fraction * 20) + min(10, stats['hangul_syllables'] / len(text) * 10)
            basis = 'Strict Korean legacy decode with Hangul; round trip checked'
        else:
            width = 4 if codec.startswith('utf-32') else 2
            if len(data) % width:
                continue
            lanes = [data[i::width].count(0) / (len(data) // width) for i in range(width)]
            if width == 4:
                zero_lanes = lanes[2:] if codec.endswith('le') else lanes[:2]
                strong = min(zero_lanes) >= 0.8
            else:
                expected = lanes[1] if codec.endswith('le') else lanes[0]
                opposite = lanes[0] if codec.endswith('le') else lanes[1]
                ascii_fraction = sum(32 <= ord(c) <= 126 or c in '\r\n\t' for c in text) / len(text)
                strong = len(text) >= 4 and ascii_fraction >= 0.3 and expected >= 0.3 and expected - opposite >= 0.2
            if not strong and not (width == 2 and korean >= 2 and fraction >= 0.4):
                continue
            score = 90 if strong else 60 + min(15, fraction * 15)
            basis = 'Code-unit byte pattern' if strong else 'BOM-less UTF-16 with Hangul; uncertain byte order'
        candidates.append({'encoding': codec, 'score': round(score, 2), 'basis': basis,
                           'text': text, **stats})
    if not candidates:
        return result
    candidates.sort(key=lambda c: c['score'], reverse=True)
    best = candidates[0]
    compatible = [c['encoding'] for c in candidates if c['text'] == best['text']]
    result.update(status='decoded', encoding=best['encoding'],
                  confidence='heuristic_high' if best['score'] >= 90 and best['encoding'].startswith('utf-') else 'heuristic_low',
                  basis=best['basis'], ambiguous=any(c['text'] != best['text'] for c in candidates),
                  compatible_encodings=compatible, text=best['text'],
                  printable_fraction=best['printable_fraction'], hangul_characters=best['hangul_characters'])
    result['candidates'] = [{k: v for k, v in c.items() if k != 'text'} |
                            {'preview': c['text'][:240], 'preview_truncated': len(c['text']) > 240,
                             'same_text_as_selected': c['text'] == best['text']} for c in candidates]
    return result


# 7. Socket discovery and payload extraction

TCP_STATES = {1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
              5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
              9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING', 12: 'NEW_SYN_RECV'}


LIMITATIONS = [
    'Saved dump analysis only; no live capture and no captured code execution.',
    'Initial PID namespace process leaders and their FD tables only; no orphan or thread-only sockets.',
    'IPv4/IPv6 TCP/UDP only; no AF_UNIX, netlink, conntrack, eBPF maps, backlog or NIC queues.',
    'Socket endpoints are not per-datagram peers; unconnected UDP may have an unset remote endpoint.',
    'Raw skb bytes can contain protocol headers or ciphertext; text-like bytes do not prove an application protocol.',
    'TCP output is the readable contiguous receive-queue suffix from copied_seq, not a full connection transcript.',
    'Socket queue stage alone does not decrypt TLS; see evidence.json for TLS findings. No independent Kubernetes Pod attribution.',
    'Page fragments require x86-64 vmemmap and 4 KiB pages; NET_IOV-backed fragments are unsupported.',
    'Missing bytes are never zero-filled. Failed skb reconstruction does not erase other readable skbs.',
    'Live acquisition is non-atomic; empty or missing queues do not establish absence of past traffic.',
]


def positive(value):
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError('Must be positive')
    return value


def nonnegative(value):
    value = int(value)
    if value < 0:
        raise argparse.ArgumentTypeError('Must not be negative')
    return value


def save_json(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def load_selected_isf(backend):
    return backend.isf


def discover_pids(backend, limit):
    result, errors = [], []
    try:
        init = backend.init_task()
        offset = backend.kernel.get_type('task_struct').relative_child_offset('tasks')
        head = backend.norm(init.location.offset + offset)
        link, seen = int(init.tasks.next), set()
        while backend.norm(link) != head:
            require(link and backend.norm(link) not in seen, 'Broken/cyclic task list')
            require(len(seen) < limit, 'Task traversal limit reached')
            seen.add(backend.norm(link))
            task = backend.obj('task_struct', link - offset)
            try:
                pid, tgid = int(task.pid), int(task.tgid)
                if pid == tgid and pid > 0:
                    result.append(pid)
            except backend.errors as exc:
                errors.append(str(exc))
            link = int(task.tasks.next)
    except backend.errors as exc:
        errors.append(str(exc))
    return sorted(set(result)), errors


def export_bytes(output, relative, data, encoding='auto'):
    digest = hashlib.sha256(data).hexdigest()
    path = output / relative
    if path.exists():
        require(path.read_bytes() == data, 'Payload filename collision')
    else:
        with path.open('xb') as stream:
            stream.write(data)
    result = {'file': relative.as_posix(), 'bytes': len(data), 'sha256': digest}
    decoded = decode_text(data, encoding)
    text = decoded.pop('text')
    result['decoding'] = decoded
    if decoded['status'] == 'decoded' and text:
        text_path = relative.with_suffix('.txt')
        target = output / text_path
        encoded = text.encode('utf-8')
        if target.exists():
            require(target.read_bytes() == encoded, 'Decoded text filename collision')
        else:
            with target.open('xb') as stream:
                stream.write(encoded)
        result.update(text_file=text_path.as_posix(), text_output_encoding='utf-8',
                      decoded_text_sha256=hashlib.sha256(encoded).hexdigest(),
                      text_preview=text[:240], text_preview_truncated=len(text) > 240)
    return result


def assemble_tcp(copied, segments):
    """Reject gaps/overlap; trim bytes already consumed, handling 32-bit wrap."""
    recovered = bytearray()
    for segment in segments:
        seq, data = segment['seq'], segment['data']
        flags = segment['flags']
        controls = bool(flags & 2) + bool(flags & 1)
        require((segment['end_seq'] - seq) & 0xffffffff == len(data) + controls,
                'TCP sequence extent disagrees with skb data and SYN/FIN flags')
        seq = (seq + bool(flags & 2)) & 0xffffffff
        relative = (seq - copied) & 0xffffffff
        if relative >= 0x80000000:
            trim = (copied - seq) & 0xffffffff
            data, relative = data[min(trim, len(data)):], 0
        if data:
            require(relative == len(recovered), 'TCP queue contains a gap, overlap or reordering')
            recovered.extend(data)
    return bytes(recovered)


def receive_stream(probe, sock, queue, output, name):
    row = {'status': 'partial', 'errors': [], 'sequence_records': []}
    try:
        require(queue['status'] in ('empty', 'traversed'), 'Receive queue traversal incomplete')
        copied = probe.field('tcp_sock', sock, 'copied_seq')
        row['copied_seq'] = copied
        row['copied_seq_evidence'] = probe.evidence('tcp_sock', sock, 'copied_seq')
        segments = []
        for key in queue['buffers']:
            require(key in probe.payloads, f'Unreadable skb {key}')
            cb = probe.address('sk_buff', int(key, 16), 'cb')[0]
            item = {'skb': key, 'seq': probe.field('tcp_skb_cb', cb, 'seq'),
                    'end_seq': probe.field('tcp_skb_cb', cb, 'end_seq'),
                    'flags': probe.field('tcp_skb_cb', cb, 'tcp_flags')}
            row['sequence_records'].append(dict(item, evidence=probe.b.evidence_at(cb, 16)))
            segments.append(dict(item, data=probe.payloads[key]))
        data = assemble_tcp(copied, segments)
        row['status'] = 'empty' if not data else 'complete'
        row['recovered_bytes'] = len(data)
        if data:
            row['payload'] = export_bytes(output, Path('streams') / (name + '.bin'), data,
                                          getattr(probe, 'text_encoding', 'auto'))
    except Exception as exc:
        row['errors'].append(f'{type(exc).__name__}: {exc}')
    return row


def inspect_socket(probe, filp, owners, all_queues):
    b = probe.b
    row = {'file_address': hex(filp), 'owners': owners, 'status': 'partial',
           'queues': [], 'errors': [], 'evidence': {}}
    try:
        expected = b.kernel.get_symbol('socket_file_ops').address + b.kernel.offset
        require(b.norm(probe.field('file', filp, 'f_op')) == b.norm(expected),
                'file.f_op is not socket_file_ops')
        socket = probe.field('file', filp, 'private_data')
        require(socket != 0, 'Missing socket pointer')
        require(b.norm(probe.field('socket', socket, 'file')) == b.norm(filp),
                'socket.file back pointer mismatch')
        sock = probe.field('socket', socket, 'sk')
        require(sock != 0, 'Socket has no struct sock')
        for kind, address, field in [('file', filp, 'f_op'), ('file', filp, 'private_data'),
                                     ('socket', socket, 'file'), ('socket', socket, 'sk')]:
            row['evidence'][kind + '.' + field] = probe.evidence(kind, address, field)
        common = probe.address('sock', sock, '__sk_common')[0]
        family = probe.field('sock_common', common, 'skc_family')
        protocol = probe.field('sock', sock, 'sk_protocol')
        row.update(socket_address=hex(socket), sock_address=hex(sock), family=family, protocol=protocol)
        if family not in (2, 10) or protocol not in (6, 17):
            row['status'] = 'outside_scope'
            return row
        row.update(family_name='IPv4' if family == 2 else 'IPv6',
                   protocol_name='TCP' if protocol == 6 else 'UDP')
        state = probe.field('sock_common', common, 'skc_state')
        row['state_raw'] = state
        row['state_name'] = TCP_STATES.get(state, 'UNKNOWN') if protocol == 6 else None
        fields = [('local_ip', 'skc_rcv_saddr', 4), ('remote_ip', 'skc_daddr', 4)] if family == 2 else [
                  ('local_ip', 'skc_v6_rcv_saddr', 16), ('remote_ip', 'skc_v6_daddr', 16)]
        for label, field, size in fields:
            address = probe.address('sock_common', common, field)[0]
            row[label] = str(ipaddress.ip_address(b.layer.read(address, size, pad=False)))
            row['evidence'][field] = b.evidence_at(address, size)
        row['local_port'] = probe.field('sock_common', common, 'skc_num')
        remote = probe.address('sock_common', common, 'skc_dport')[0]
        row['remote_port'] = int.from_bytes(b.layer.read(remote, 2, pad=False), 'big')
        for field in ('skc_num', 'skc_dport', 'skc_state', 'skc_family'):
            row['evidence'][field] = probe.evidence('sock_common', common, field)
        row['remote_endpoint_unset'] = row['remote_port'] == 0 and int(ipaddress.ip_address(row['remote_ip'])) == 0
        specs = [('sock', 'sk_receive_queue', False)]
        if protocol == 17:
            specs.append(('udp_sock', 'reader_queue', False))
        if all_queues:
            specs += [('sock', 'sk_write_queue', False), ('sock', 'sk_error_queue', False)]
            if protocol == 6:
                specs += [('sock', 'tcp_rtx_queue', True), ('tcp_sock', 'out_of_order_queue', True)]
        for kind, field, tree in specs:
            try:
                address = probe.address(kind, sock, field)[0]
                queue = probe.tree(field, address) if tree else probe.queue(field, address)
            except Exception as exc:
                queue = {'name': field, 'status': 'partial', 'buffers': [], 'errors': [str(exc)]}
            row['queues'].append(queue)
        if protocol == 6 and state != 10:
            row['receive_stream'] = receive_stream(probe, sock, row['queues'][0], probe.output,
                                                    'socket-' + format(filp, 'x'))
        keys = {key for q in row['queues'] for key in q['buffers']}
        row['unique_buffer_bytes'] = sum(len(probe.payloads[key]) for key in keys if key in probe.payloads)
        row['status'] = 'decoded'
        if (any(q['status'] == 'partial' for q in row['queues'])
                or any(key not in probe.payloads for key in keys)
                or row.get('receive_stream', {}).get('status') == 'partial'):
            row['status'] = 'partial'
    except Exception as exc:
        row['errors'].append(f'{type(exc).__name__}: {exc}')
    return row


def validate_paths(case, symbols, output, cache):
    case, symbols = case.resolve(strict=True), symbols.resolve(strict=True)
    symbol_dir = symbols if symbols.is_dir() else symbols.parent
    for path in (output, cache):
        resolved = path.resolve()
        require(not resolved.is_relative_to(case) and not resolved.is_relative_to(symbol_dir),
                'Output/cache must be outside the evidence and symbol directories')
    require(not output.exists(), 'Output already exists; choose a new directory')
    return case, symbol_dir


def plaintext_index(records, buffers):
    references = {}
    for row in records:
        for queue in row['queues']:
            for key in queue['buffers']:
                references.setdefault(key, []).append({
                    'owners': row['owners'], 'queue': queue['name'],
                    **{k: row.get(k) for k in ('protocol_name', 'local_ip', 'local_port',
                                              'remote_ip', 'remote_port')}})
    results = []
    for key, row in buffers.items():
        payload = row.get('payload', {})
        if 'text_file' in payload:
            results.append({'skb': key, **payload, 'socket_references': references.get(key, []),
                            'classification': 'Decoded text candidate; encoding may be ambiguous; protocol not inferred'})
    return results


def analyze_network(args, postprocess=None, console_summary=True, progress_stream=None):
    case_dir, symbol_dir = validate_paths(args.case, args.symbols, args.output, args.cache_dir)
    print('Validating dump and loading kernel symbols...', file=progress_stream or sys.stdout, flush=True)
    case = DumpCase(case_dir)
    backend = FdBackend(case, args.symbols.resolve(), args.cache_dir.resolve())
    try:
        isf = load_selected_isf(backend)
        if args.symbols.is_file():
            require(sha256_file(args.symbols) == backend.provenance().get('isf_sha256'),
                    'Translator selected an ISF different from --symbols')
        args.output.mkdir(parents=True, exist_ok=False)
        for name in ('payloads', 'streams', 'processes'):
            (args.output / name).mkdir()
        probe = FragmentInspector(backend, isf, args.output, args.max_buffer_bytes,
                                  args.max_total_bytes, args.max_buffers)
        probe.text_encoding = args.encoding
        pids, discovery_errors = discover_pids(backend, args.max_tasks) if not args.pid else (sorted(set(args.pid)), [])
        candidates, processes = {}, []
        for index, pid in enumerate(pids):
            backend.issues = []
            fds = list_process_fds(backend, pid, args.max_tasks, args.max_fds)
            save_json(args.output / 'processes' / f'pid-{pid}.json', fds)
            processes.append({'pid': pid, 'status': fds['status'], 'process': fds['process'],
                              'fd_report': f'processes/pid-{pid}.json'})
            for fd in fds['fds']:
                if args.fd is not None and fd['fd'] not in args.fd:
                    continue
                file = fd.get('file') or {}
                if file.get('type') != 'SOCKET':
                    continue
                filp = int(file['file_address'], 16)
                candidates.setdefault(filp, []).append({'pid': pid, 'fd': fd['fd'],
                    'comm': (fds['process'] or {}).get('comm'), 'fd_status': fd['status'],
                    'fd_slot_evidence': fd['evidence']['slot']})
            if (index + 1) % 25 == 0:
                print(f'Examined FD tables: {index + 1}/{len(pids)}', file=progress_stream or sys.stdout, flush=True)
        records = []
        for index, (filp, owners) in enumerate(candidates.items()):
            records.append(inspect_socket(probe, filp, owners, args.queues == 'all'))
            if (index + 1) % 100 == 0:
                print(f'Examined socket files: {index + 1}/{len(candidates)}', file=progress_stream or sys.stdout, flush=True)
        for key, data in probe.payloads.items():
            if data:
                probe.buffers[key]['payload'] = export_bytes(args.output,
                    Path('payloads') / ('skb-' + key[2:] + '.bin'), data, args.encoding)
        texts = plaintext_index(records, probe.buffers)
        save_json(args.output / 'plaintext.json', texts)
        with (args.output / 'plaintext.txt').open('x', encoding='utf-8', newline='\n') as stream:
            stream.write('Text candidates from socket queues. Full bytes: payloads/*.bin and *.txt\n')
            stream.write('인코딩은 BOM 또는 휴리스틱으로 판단합니다. .bin은 원본, .txt는 UTF-8 디코딩 결과입니다.\n\n')
            for index, item in enumerate(texts, 1):
                stream.write(f'[{index}] {item["bytes"]} bytes | {item["text_file"]}\n')
                decoding = item['decoding']
                stream.write(f'인코딩: {decoding["encoding"]} | 판단: {decoding["confidence"]} | '
                             f'같은 내용으로 해석 가능: {", ".join(decoding["compatible_encodings"])}\n')
                if decoding['ambiguous']:
                    stream.write('다른 해석 후보도 있습니다. plaintext.json의 decoding.candidates를 확인하세요.\n')
                for ref in item['socket_references']:
                    owners = ', '.join(f'PID {o["pid"]} FD {o["fd"]}' for o in ref['owners'])
                    stream.write(f'{owners} | {ref["protocol_name"]} | '
                                 f'[{ref["local_ip"]}]:{ref["local_port"]} -> '
                                 f'[{ref["remote_ip"]}]:{ref["remote_port"]} | {ref["queue"]}\n')
                # JSON escaping prevents captured controls from affecting the index display.
                stream.write(json.dumps(item['text_preview'], ensure_ascii=False) + '\n\n')
        incomplete = bool(discovery_errors or case.manifest['status'] != 'complete_for_policy'
            or any(p['status'] not in ('ok', 'no_files_struct') for p in processes)
            or any(r['status'] == 'partial' for r in records))
        summary = {'status': 'partial' if incomplete else 'complete_within_scope',
                   'processes_examined': len(processes), 'socket_file_candidates': len(records),
                   'socket_status_counts': dict(Counter(r['status'] for r in records)),
                   'ip_socket_count': sum('protocol_name' in r for r in records),
                   'unique_skb_count': len(probe.buffers),
                   'skb_status_counts': dict(Counter(r['status'] for r in probe.buffers.values())),
                   'nonempty_payload_count': sum(bool(data) for data in probe.payloads.values()),
                   'unique_skb_payload_bytes': sum(map(len, probe.payloads.values())),
                   'text_like_payload_count': sum('text_file' in r.get('payload', {}) for r in probe.buffers.values()),
                   'text_encoding_counts': dict(Counter(item['decoding']['encoding'] for item in texts)),
                   'hangul_text_candidates': sum(item['decoding'].get('hangul_characters', 0) > 0 for item in texts),
                   'nonempty_tcp_receive_streams': sum(r.get('receive_stream', {}).get('status') == 'complete' for r in records)}
        sources = [Path(__file__)]
        report = {'schema': 2, 'tool': 'network_info', 'created_utc': datetime.now(timezone.utc).isoformat(),
                  'input': case.provenance(), 'decoder': backend.provenance(), 'summary': summary,
                  'options': {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
                  'script_sha256': {p.name: sha256_file(p) for p in sources},
                  'discovery_errors': discovery_errors, 'processes': processes, 'sockets': records,
                  'buffers': list(probe.buffers.values()), 'vmemmap_evidence': probe.vmemmap_evidence,
                  'limits': LIMITATIONS}
        save_json(args.output / 'report.json', report)
        save_json(args.output / 'summary.json', summary)
        lines = [json.dumps(summary, ensure_ascii=False), '',
                 'PID/FD | Protocol | Local | Remote | State | Queued skb bytes | Status']
        for row in records:
            if 'protocol_name' not in row:
                continue
            owners = ','.join(f'{o["pid"]}/{o["fd"]}' for o in row['owners'])
            lines.append(f'{owners} | {row["protocol_name"]} | [{row.get("local_ip", "?")}]:{row.get("local_port", "?")} | '
                         f'[{row.get("remote_ip", "?")}]:{row.get("remote_port", "?")} | '
                         f'{row.get("state_name") or "-"} | {row.get("unique_buffer_bytes", "?")} | {row["status"]}')
        (args.output / 'sockets.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
        if console_summary:
            print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
            print('REPORT', args.output.resolve() / 'report.json', flush=True)
        if postprocess is not None:
            postprocess(probe, report)
        return 2 if incomplete else 0
    finally:
        backend.close()


def build_parser(required_inputs=True):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=required_inputs, type=Path)
    parser.add_argument('--symbols', required=required_inputs, type=Path, help='Exact local ISF file or directory')
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--pid', type=positive, action='append', help='Host TGID; repeat for multiple processes')
    target.add_argument('--all', action='store_true', help='Default: scan process leaders reachable from init_task')
    parser.add_argument('--fd', type=nonnegative, action='append', help='Optional FD filter; repeatable')
    parser.add_argument('--queues', choices=('receive', 'all'), default='all')
    parser.add_argument('--encoding', choices=ENCODINGS, default='auto', help='Text encoding detection or explicit override')
    parser.add_argument('--output', required=required_inputs, type=Path, help='New result directory; no overwrite')
    parser.add_argument('--cache-dir', type=Path, default=BASE / '.cache', help=argparse.SUPPRESS)
    parser.add_argument('--max-tasks', type=positive, default=200000)
    parser.add_argument('--max-fds', type=positive, default=1048576)
    parser.add_argument('--max-buffer-bytes', type=positive, default=16 * 1024 * 1024)
    parser.add_argument('--max-total-bytes', type=positive, default=256 * 1024 * 1024)
    parser.add_argument('--max-buffers', type=positive, default=65536)
    return parser


# IPv4 and TCP packet validation

def checksum(data):
    if len(data) & 1: data += b'\0'
    n = sum(struct.unpack('>' + str(len(data) // 2) + 'H', data))
    while n >> 16: n = (n & 65535) + (n >> 16)
    return n == 65535


def parse_packet(data):
    require(len(data) >= 40 and data[0] >> 4 == 4 and data[9] == 6, 'Not IPv4 TCP')
    ihl = (data[0] & 15) * 4
    require(20 <= ihl <= 60 and int.from_bytes(data[2:4], 'big') == len(data), 'IP length')
    require(int.from_bytes(data[6:8], 'big') & 0x3fff == 0, 'IP fragmentation')
    require(checksum(data[:ihl]), 'IPv4 checksum')
    tcp = data[ihl:]
    require(len(tcp) >= 20, 'Truncated TCP header')
    thl = (tcp[12] >> 4) * 4
    require(20 <= thl <= 60 and thl <= len(tcp), 'TCP header length')
    require(checksum(data[12:20] + b'\0\6' + len(tcp).to_bytes(2, 'big') + tcp), 'TCP checksum')
    src, dst, seq, ack = struct.unpack('>HHII', tcp[:12])
    require(src and dst, 'Zero port')
    payload = tcp[thl:]
    return {'source': [str(ipaddress.ip_address(data[12:16])), src],
            'destination': [str(ipaddress.ip_address(data[16:20])), dst],
            'seq': seq, 'ack': ack, 'flags': tcp[13], 'payload_offset': ihl + thl,
            'payload_bytes': len(payload), 'payload_sha256': digest(payload)}


# 8. Verified kTLS key recovery and authenticated TLS decryption

HEADER = re.compile(rb'[\x14-\x17]\x03\x03')


MAX_RECORD = 18437


MASK64 = (1 << 64) - 1


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass
class TrafficKey:
    identifier: str
    socket: str
    key: bytes
    salt: bytes
    initial_iv: int
    initial_sequence: int


class TLSInspector:
    def __init__(self, probe):
        self.p = probe
        self.b = probe.b
        self.proof = []

    def read(self, kind, address, member, array=False, secret=False):
        at, spec = self.p.address(kind, address, member)
        bit = spec if spec['kind'] == 'bitfield' else None
        if bit:
            spec = bit['type']
        if array:
            require(spec['kind'] == 'array' and spec['subtype']['kind'] == 'base'
                    and self.p.bases[spec['subtype']['name']]['size'] == 1,
                    'Expected a byte array: ' + kind + '.' + member)
            size = spec['count']
        else:
            require(spec['kind'] in ('pointer', 'base'), 'Expected scalar field')
            size = 8 if spec['kind'] == 'pointer' else self.p.bases[spec['name']]['size']
        require(0 < size <= 256, 'Unbounded TLS field')
        raw = self.b.layer.read(at, size, pad=False)
        evidence = self.b.evidence_at(at, size)
        # The general evidence reader includes raw_hex, which must be redacted
        # for keys. Offsets still permit independent verification in the dump.
        if secret:
            evidence.pop('raw_hex', None)
            evidence.update(redacted=True, sha256=digest(raw))
        self.proof.append({'field': kind + '.' + member, **evidence})
        if array:
            return raw
        value = int.from_bytes(raw, 'little')
        return (value >> bit['bit_position']) & ((1 << bit['bit_length']) - 1) if bit else value

    def inspect(self, socket):
        row = {'socket': socket.get('sock_address'), 'status': 'unreadable', 'directions': [], 'errors': []}
        keys = []
        start = len(self.proof)
        try:
            sk = int(socket['sock_address'], 16)
            require(socket.get('protocol') == 6, 'TCP socket required')
            ops = self.read('inet_connection_sock', sk, 'icsk_ulp_ops')
            ctx = self.read('inet_connection_sock', sk, 'icsk_ulp_data')
            row.update(ulp_ops=hex(ops), tls_context=hex(ctx))
            if not ops:
                require(not ctx, 'ULP data exists without ULP operations')
                row['status'] = 'no_ktls_context'
                return row, keys
            name = self.read('tcp_ulp_ops', ops, 'name', array=True).split(b'\0')[0]
            row['ulp_name'] = name.decode('ascii', errors='replace')
            if name != b'tls':
                row['status'] = 'other_ulp'
                return row, keys
            require(ctx and self.b.norm(self.read('tls_context', ctx, 'sk')) == self.b.norm(sk),
                    'TLS context socket back pointer mismatch')
            row['status'] = 'ktls_context_verified'
            for direction, config, field in [('tx', 'tx_conf', 'crypto_send'), ('rx', 'rx_conf', 'crypto_recv')]:
                d = {'direction': direction, 'status': 'unreadable'}
                row['directions'].append(d)
                try:
                    mode = self.read('tls_context', ctx, config)
                    d['configuration'] = mode
                    if mode != 1:
                        d['status'] = 'not_enabled' if mode == 0 else 'offload_not_supported'
                        continue
                    at = self.p.address('tls_context', ctx, field)[0]
                    version = self.read('tls_crypto_info', at, 'version')
                    cipher = self.read('tls_crypto_info', at, 'cipher_type')
                    d.update(version=hex(version), cipher=cipher)
                    if version != 0x303 or cipher not in (51, 52):
                        d['status'] = 'unsupported_version_or_cipher'
                        continue
                    kind = 'tls12_crypto_info_aes_gcm_' + ('128' if cipher == 51 else '256')
                    key = self.read(kind, at, 'key', array=True, secret=True)
                    salt = self.read(kind, at, 'salt', array=True)
                    iv = self.read(kind, at, 'iv', array=True)
                    seq = self.read(kind, at, 'rec_seq', array=True)
                    require(len(key) == (16 if cipher == 51 else 32) and len(salt) == 4
                            and len(iv) == len(seq) == 8, 'Invalid AES-GCM layout')
                    d.update(key_sha256=digest(key), key_bytes=len(key), salt_hex=salt.hex(),
                             initial_iv_hex=iv.hex(), initial_sequence=int.from_bytes(seq, 'big'))
                    if direction == 'rx':
                        d['status'] = 'key_present_rx_sequence_recovery_not_supported'
                        continue
                    identifier = socket['sock_address'] + '-tx'
                    d.update(status='usable_tx_key', key_id=identifier,
                             sequence_method='linux_ktls_tx_initial_explicit_iv_relation_then_AEAD_verification')
                    keys.append(TrafficKey(identifier, socket['sock_address'], key, salt,
                                           int.from_bytes(iv, 'big'), int.from_bytes(seq, 'big')))
                except Exception as exc:
                    d.update(status='unreadable', error=type(exc).__name__ + ': ' + str(exc))
        except Exception as exc:
            row['errors'].append(type(exc).__name__ + ': ' + str(exc))
        finally:
            row['evidence'] = self.proof[start:]
        return row, keys


def record_candidates(data):
    """Header-shaped candidates, never automatically classified as proven TLS."""
    for match in HEADER.finditer(data):
        at = match.start()
        if at + 5 > len(data):
            continue
        size = int.from_bytes(data[at + 3:at + 5], 'big')
        if not 0 < size <= MAX_RECORD - 5:
            continue
        if at + 5 + size <= len(data):
            yield at, data[at:at + 5 + size]


class InvalidTag(EvidenceError):
    """Authentication failed; no plaintext may be returned."""


def aes_xtime(value):
    return ((value << 1) ^ (0x11b if value & 128 else 0)) & 255


def aes_sbox():
    # Generate FIPS 197 SubBytes using inversion in GF(2^8) and its affine map.
    def multiply(a, b):
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            a, b = aes_xtime(a), b >> 1
        return result
    table = []
    for value in range(256):
        inverse, base, exponent = 1, value, 254
        while exponent:
            if exponent & 1:
                inverse = multiply(inverse, base)
            base, exponent = multiply(base, base), exponent >> 1
        result = inverse ^ 0x63
        for shift in (1, 2, 3, 4):
            result ^= ((inverse << shift) | (inverse >> (8 - shift))) & 255
        table.append(result)
    return tuple(table)


AES_SBOX = aes_sbox()


class AESGCM:
    """Offline AES-128/256-GCM record verifier using only Python integers.

    FIPS 197 key expansion/block transform; SP 800-38D GHASH and GCTR.
    Restricted to TLS's 96-bit nonce and 128-bit tag. Authenticate before CTR.
    This implementation is not constant-time and is not a live TLS engine.
    """
    def __init__(self, key):
        require(isinstance(key, bytes) and len(key) in (16, 32), 'AES requires a 128- or 256-bit key')
        nk, rounds = len(key) // 4, len(key) // 4 + 6
        words = [list(key[i:i+4]) for i in range(0, len(key), 4)]
        rcon = 1
        for i in range(nk, 4 * (rounds + 1)):
            temp = words[-1][:]
            if i % nk == 0:
                temp = [AES_SBOX[b] for b in temp[1:] + temp[:1]]
                temp[0] ^= rcon
                rcon = aes_xtime(rcon)
            elif nk == 8 and i % nk == 4:
                temp = [AES_SBOX[b] for b in temp]
            words.append([a ^ b for a, b in zip(words[i - nk], temp)])
        self.keys = [sum(words[i:i+4], []) for i in range(0, len(words), 4)]
        h = int.from_bytes(self.block(bytes(16)), 'big')
        # Multiplication by H is linear. Precompute each byte position to keep
        # retained-memory scans practical while preserving the exact field math.
        powers = []
        for _ in range(128):
            powers.append(h)
            h = (h >> 1) ^ (0xe1000000000000000000000000000000 if h & 1 else 0)
        tables = []
        for position in range(16):
            table = [0] * 256
            for value in range(1, 256):
                low = value & -value
                table[value] = table[value ^ low] ^ powers[position * 8 + 7 - (low.bit_length() - 1)]
            tables.append(table)
        self.hash_tables = tables

    def block(self, block):
        require(len(block) == 16, 'AES block must be 16 bytes')
        state = [x ^ y for x, y in zip(block, self.keys[0])]
        for index, key in enumerate(self.keys[1:], 1):
            state = [AES_SBOX[state[4 * ((column + row) % 4) + row]]
                     for column in range(4) for row in range(4)]
            if index != len(self.keys) - 1:
                for offset in range(0, 16, 4):
                    a, b, c, d = state[offset:offset+4]
                    total = a ^ b ^ c ^ d
                    state[offset:offset+4] = [a ^ total ^ aes_xtime(a ^ b),
                                             b ^ total ^ aes_xtime(b ^ c),
                                             c ^ total ^ aes_xtime(c ^ d),
                                             d ^ total ^ aes_xtime(d ^ a)]
            state = [x ^ y for x, y in zip(state, key)]
        return bytes(state)

    def ghash(self, aad, ciphertext):
        value = 0
        def update(block):
            nonlocal value
            values = (value ^ int.from_bytes(block, 'big')).to_bytes(16, 'big')
            value = 0
            for table, byte in zip(self.hash_tables, values):
                value ^= table[byte]
        for data in (aad, ciphertext):
            for offset in range(0, len(data), 16):
                update(data[offset:offset+16].ljust(16, b'\0'))
        update(struct.pack('>QQ', len(aad) * 8, len(ciphertext) * 8))
        return value.to_bytes(16, 'big')

    def decrypt(self, nonce, data, aad):
        require(isinstance(nonce, bytes) and len(nonce) == 12, 'Only a 96-bit GCM nonce is supported')
        require(isinstance(data, bytes) and 16 <= len(data) <= 16400, 'Invalid TLS ciphertext/tag length')
        require(isinstance(aad, bytes) and len(aad) <= 1024, 'Invalid/unbounded GCM AAD')
        ciphertext, tag = data[:-16], data[-16:]
        mask = self.block(nonce + b'\0\0\0\1')
        expected = bytes(a ^ b for a, b in zip(mask, self.ghash(aad, ciphertext)))
        if not hmac.compare_digest(tag, expected):
            raise InvalidTag('AES-GCM authentication failed')
        output = bytearray()
        for offset in range(0, len(ciphertext), 16):
            stream = self.block(nonce + (2 + offset // 16).to_bytes(4, 'big'))
            output.extend(a ^ b for a, b in zip(ciphertext[offset:offset+16], stream))
        return bytes(output)


def decrypt_record(raw, state, aes=None):
    require(len(raw) >= 29 and raw[:3] in (b'\x14\x03\x03', b'\x15\x03\x03',
                                          b'\x16\x03\x03', b'\x17\x03\x03'), 'Unsupported record')
    size = int.from_bytes(raw[3:5], 'big')
    require(size == len(raw) - 5 and 24 <= size <= 16408, 'Incomplete or invalid TLS 1.2 GCM record')
    explicit = raw[5:13]
    sequence = (state.initial_sequence + int.from_bytes(explicit, 'big') - state.initial_iv) & MASK64
    nonce = state.salt + explicit
    aad = sequence.to_bytes(8, 'big') + raw[:3] + (size - 24).to_bytes(2, 'big')
    plaintext = (aes or AESGCM(state.key)).decrypt(nonce, raw[13:], aad)
    return sequence, plaintext


def physical_chunks(case, max_bytes):
    """Only physical adjacency permits carrying a record across LiME ranges."""
    tail, previous_end, scanned = b'', None, 0
    with case.image.open('rb') as stream:
        for r in case.ranges:
            if r.status != 'selected':
                tail, previous_end = b'', None
                continue
            if scanned >= max_bytes:
                break
            if previous_end != r.start:
                tail = b''
            amount = min(r.end - r.start, max_bytes - scanned)
            stream.seek(r.header_offset + 32)
            fresh = stream.read(amount)
            require(len(fresh) == amount, 'Dump truncated after validation')
            data = tail + fresh
            yield r.start - len(tail), data, len(tail), len(fresh)
            tail = data[-(MAX_RECORD - 1):]
            previous_end = r.start + amount
            scanned += amount


def nearby_packet(case, base, data, at, record_length):
    """Corroborate nearby IPv4/TCP envelopes, not arbitrary TLS header shapes.

    This bounded lookback is not a general packet carver or TCP reassembler.
    Absence of an envelope here is not evidence that the record is invalid.
    """
    for start in range(max(0, at - 256), at - 39):
        if not 0x45 <= data[start] <= 0x4f or data[start + 9] != 6:
            continue
        length = int.from_bytes(data[start+2:start+4], 'big')
        if not at + record_length <= start + length or length > 65535:
            continue
        try:
            raw = case.read_physical(base + start, length)
            parsed = parse_packet(raw)
            if at < start + parsed['payload_offset']:
                continue
            return {**parsed, 'physical_address': hex(base+start), 'packet_bytes': length,
                    'packet_sha256': digest(raw), 'record_payload_offset': at-start-parsed['payload_offset'],
                    'ip_checksum_valid': True, 'tcp_checksum_valid': True,
                    'spans': case.spans(base+start, length)}
        except (EvidenceError, ValueError, IndexError):
            continue
    return None


class TLSRecovery:
    def __init__(self, case, output, keys, max_candidates=100000, max_attempts=200000,
                 max_records=10000):
        self.case, self.output, self.keys = case, output, keys
        self.max_candidates, self.max_attempts, self.max_records = max_candidates, max_attempts, max_records
        self.stats = Counter()
        self.records, self.candidates, self.issues = {}, {}, []
        self.seen = set()
        self.aes = {}
        self.crypto_available = True
        self.invalid_tag = InvalidTag
        self.aes = {k.identifier: AESGCM(k.key) for k in keys}

    def bounded_location(self, item, location):
        # Cap retained duplicate locations, while retaining their actual count.
        item['occurrences'] = item.get('occurrences', 0) + 1
        if len(item['sources']) < 16:
            item['sources'].append(location)
        if location.get('packet'):
            item['packet'] = location['packet']
        if location.get('kind') != 'physical_carve' or location.get('packet'):
            item['network_context_present'] = True

    def consume(self, raw, location):
        sha = digest(raw)
        if sha in self.seen:
            for item in self.records.values():
                if item['ciphertext_sha256'] == sha:
                    self.bounded_location(item, location)
            if sha in self.candidates:
                self.bounded_location(self.candidates[sha], location)
            elif (location.get('kind') != 'physical_carve' or location.get('packet')) and not any(
                    item['ciphertext_sha256'] == sha for item in self.records.values()):
                # A raw copy may have been omitted before a later packet copy
                # supplies provenance. Preserve the stronger observation.
                self.save_candidate(raw, sha, location)
            return
        if len(self.seen) >= self.max_candidates:
            self.stats['candidate_limit_reached'] = 1
            return
        self.seen.add(sha)
        self.stats['unique_complete_tls_shaped_candidates'] += 1
        matched = False
        if self.crypto_available and 29 <= len(raw) <= 16413:
            for state in self.keys:
                if self.stats['authentication_attempts'] >= self.max_attempts:
                    self.stats['authentication_limit_reached'] = 1
                    break
                self.stats['authentication_attempts'] += 1
                try:
                    sequence, plaintext = decrypt_record(raw, state, self.aes[state.identifier])
                except self.invalid_tag:
                    self.stats['authentication_rejections'] += 1
                    continue
                except Exception as exc:
                    self.issues.append(type(exc).__name__ + ': ' + str(exc))
                    continue
                matched = True
                if len(self.records) >= self.max_records:
                    self.stats['record_output_limit_reached'] = 1
                    break
                ident = (state.identifier, sequence, sha)
                stem = 'tls/record-' + str(len(self.records) + 1).zfill(5)
                (self.output / (stem + '.tls')).write_bytes(raw)
                (self.output / (stem + '.plain')).write_bytes(plaintext)
                row = {'key_id': state.identifier, 'key_socket': state.socket, 'direction': 'tx',
                       'sequence': sequence, 'content_type': raw[0], 'authentication': 'passed',
                       'ciphertext_bytes': len(raw), 'plaintext_bytes': len(plaintext),
                       'ciphertext_sha256': sha, 'plaintext_sha256': digest(plaintext),
                       'ciphertext_file': stem + '.tls', 'plaintext_file': stem + '.plain',
                       'sources': [], 'current_buffer_owner': 'see_sources_not_established_by_authentication'}
                self.bounded_location(row, location)
                self.records[ident] = row
                break
        if not matched:
            # Candidate exports are bounded independently from authentication.
            self.stats['unverified_candidates'] += 1
            if not self.save_candidate(raw, sha, location):
                self.stats['candidate_details_omitted'] += 1

    def save_candidate(self, raw, sha, location):
        corroborated = location.get('kind') != 'physical_carve' or bool(location.get('packet'))
        if len(self.candidates) >= (2000 if corroborated else 200):
            return False
        rel = 'tls/candidate-' + str(len(self.candidates) + 1).zfill(5) + '.bin'
        (self.output / rel).write_bytes(raw)
        item = {'classification': 'tls_header_shape_only', 'file': rel, 'bytes': len(raw),
                'sha256': sha, 'sources': [], 'reason': 'no_usable_tx_key' if not self.keys
                else 'no_authenticated_match_with_available_keys_and_method'}
        self.bounded_location(item, location)
        self.candidates[sha] = item
        return True

    def source(self, data, source):
        for offset, raw in record_candidates(data):
            self.consume(raw, {**source, 'offset': offset})

    def carve(self, max_bytes):
        for base, data, overlap, fresh in physical_chunks(self.case, max_bytes):
            self.stats['selected_bytes_scanned'] += fresh
            for offset, raw in record_candidates(data):
                # Ignore records wholly processed in the overlap last time.
                if offset + len(raw) <= overlap:
                    continue
                pa = base + offset
                packet = nearby_packet(self.case, base, data, offset, len(raw))
                self.consume(raw, {'kind': 'physical_carve', 'physical_address': hex(pa),
                                   'spans': self.case.spans(pa, len(raw)),
                                   'packet': packet,
                                   'ownership': 'current_kernel_buffer_owner_not_established'})
            if self.stats['candidate_limit_reached']:
                break
        self.stats['scan_byte_limit_reached'] = int(self.stats['selected_bytes_scanned'] <
                                                  self.case.manifest['payload_bytes'])

    def result(self):
        rows = sorted(self.records.values(), key=lambda r: (r['key_id'], r['sequence'], r['ciphertext_sha256']))
        self.stats['candidate_details_omitted'] = max(0, self.stats['unverified_candidates'] - len(self.candidates))
        return {'scope': 'TLS_1_2_software_kTLS_AES_GCM_TX_only',
                'crypto_available': self.crypto_available, 'crypto_engine': 'stdlib_aes_gcm', 'usable_tx_keys': len(self.keys),
                'authenticated_records': len(rows),
                'authenticated_plaintext_bytes': sum(r['plaintext_bytes'] for r in rows),
                'statistics': dict(self.stats), 'records': rows, 'candidates': list(self.candidates.values()),
                'issues': self.issues,
                'limits': ['RX sequence recovery, TLS 1.3, other ciphers and hardware offload are not implemented.',
                           'No successful authentication means no verified plaintext, not proof that no key exists.',
                           'Carving does not establish present kernel buffer ownership or a complete conversation.',
                           'Only complete retained records are attempted; missing memory is never zero-filled.',
                           'No raw key is exported. Key source addresses and SHA256 remain available.']}


# 9. HTTP interpretation and evidence construction

HTTP_START = re.compile(rb'(?:HTTP/1\.[01] [0-9]{3}(?: [^\r\n]*)?|[A-Z]{1,24} [^\x00-\x20]+ HTTP/1\.[01])\r\n')


TOKEN = re.compile(rb"[!#$%&'*+.^_|~0-9A-Za-z-]+")


def text_view(data, limit=8192):
    # Decode a bounded prefix, preserving multibyte characters at its edge.
    sample = data[:limit]
    decoded = decode_text(sample)
    if decoded['status'] != 'decoded' and len(data) > limit:
        for trim in range(1, 5):
            decoded = decode_text(sample[:-trim])
            if decoded['status'] == 'decoded':
                break
    text = decoded.get('text') if decoded['status'] == 'decoded' else None
    if text is not None:
        text = ''.join(c if c in '\r\n\t' or (ord(c) >= 32 and ord(c) != 127)
                       else '\\u' + format(ord(c), '04x') for c in text)
    return {'text': text, 'encoding': decoded.get('encoding'),
            'encoding_confidence': decoded.get('confidence'), 'preview_truncated': len(data) > limit,
            'bytes': len(data), 'hex_preview': sample[:128].hex(' ')}


def http_messages(data, maximum=200):
    """Conservative HTTP/1 framing, without searching for fake messages in bodies.

    Only a start at offset zero or an established next-message boundary is parsed.
    Chunked, close-delimited and ambiguous framing remain explicitly incomplete.
    Responses are never called complete HTTP transactions without request context.
    """
    messages, at = [], 0
    while at < len(data) and len(messages) < maximum:
        match = HTTP_START.match(data, at)
        if not match:
            break
        row = {'offset': at, 'start_line': data[at:match.end()-2].decode('latin-1'),
               'status': 'header_partial', 'headers': [], 'framing_complete': False}
        end = data.find(b'\r\n\r\n', match.end()-2, min(len(data), at + 65536))
        if end < 0:
            messages.append(row)
            break
        fields = defaultdict(list)
        valid = True
        for line in data[match.end():end].split(b'\r\n'):
            if not line:
                continue
            name, separator, value = line.partition(b':')
            if not separator or not TOKEN.fullmatch(name) or any(x < 32 and x != 9 for x in value) or b'\x7f' in value:
                valid = False
                break
            key, val = name.decode('ascii'), value.strip().decode('latin-1')
            row['headers'].append([key, val])
            fields[key.lower()].append(val)
        begin = end + 4
        row['header_bytes'] = begin - at
        response = row['start_line'].startswith('HTTP/')
        status_code = int(row['start_line'].split(' ')[1]) if response else None
        row.update(kind='response' if response else 'request',
                   request_context='not_correlated' if response else 'request_line_present')
        length = None
        if not valid:
            row['status'] = 'invalid_headers'
        elif 'transfer-encoding' in fields:
            row['status'] = 'ambiguous_framing' if 'content-length' in fields else 'transfer_encoding_not_decoded'
        elif 'content-length' in fields:
            values = [v.strip() for field in fields['content-length'] for v in field.split(',')]
            if not values or any(not re.fullmatch('[0-9]{1,16}', v) for v in values) or len({int(v) for v in values}) != 1:
                row['status'] = 'ambiguous_framing'
            else:
                length = int(values[0])
        elif not response or status_code in (204, 304) or 100 <= status_code < 200:
            length = 0
        else:
            row['status'] = 'body_length_unknown'
        # HEAD, CONNECT and protocol upgrades require request context. Do not
        # silently apply their response framing from this one direction alone.
        if response and status_code == 101:
            length, row['status'] = None, 'protocol_upgrade_not_decoded'
        if length is not None:
            available = min(length, len(data) - begin)
            row.update(expected_body_bytes=length, recovered_body_bytes=available,
                       framing_complete=available == length,
                       status='declared_body_complete' if available == length else 'body_partial')
            body = data[begin:begin+available]
        else:
            body = data[begin:]
            row['recovered_body_bytes'] = len(body)
        row['body'] = text_view(body)
        row['content_encoding'] = ', '.join(fields.get('content-encoding', [])) or 'identity'
        messages.append(row)
        if not row['framing_complete'] or length is None:
            break
        at = begin + length
        if response and (status_code == 101 or row['start_line'].startswith('HTTP/1.0')):
            break
    return messages


def application_runs(records):
    """Never join gaps, conflicting sequences or non-application TLS records."""
    groups = defaultdict(list)
    for record in records:
        groups[record['key_id']].append(record)
    for key, rows in groups.items():
        counts = defaultdict(int)
        for row in rows:
            counts[row['sequence']] += 1
        current = []
        for row in sorted(rows, key=lambda r: r['sequence']):
            if row['content_type'] != 23 or counts[row['sequence']] != 1:
                if current:
                    yield key, current
                    current = []
                continue
            if current and row['sequence'] != current[-1]['sequence'] + 1:
                yield key, current
                current = []
            current.append(row)
        if current:
            yield key, current


def make_item(identifier, kind, title, data, file, sources, **extra):
    return {'id': identifier, 'kind': kind, 'title': title, 'bytes': len(data),
            'sha256': digest(data), 'file': file, 'view': text_view(data),
            'http': http_messages(data), 'sources': sources, **extra}


def build_evidence(probe, report, args):
    print('Inspecting kTLS contexts and retained TLS records...', file=sys.stderr, flush=True)
    output, case = args.output, probe.b.case
    (output / 'tls').mkdir()
    (output / 'readable').mkdir()
    inspector, contexts, keys = TLSInspector(probe), [], []
    for socket in report['sockets']:
        if socket.get('protocol') == 6 and socket.get('sock_address'):
            row, found = inspector.inspect(socket)
            contexts.append(row)
            keys.extend(found)
    recovery = TLSRecovery(case, output, keys, args.max_tls_candidates,
                           args.max_crypto_attempts, args.max_tls_records)
    items, references = [], defaultdict(list)
    for socket in report['sockets']:
        for queue in socket['queues']:
            for skb in queue['buffers']:
                references[skb].append({'kind': 'socket_queue', 'socket': socket.get('sock_address'),
                                         'queue': queue['name'], 'queue_status': queue['status'], 'skb': skb})
        stream = socket.get('receive_stream', {})
        if stream.get('status') == 'complete' and stream.get('payload'):
            file = stream['payload']['file']
            data = (output / file).read_bytes()
            source = {'kind': 'tcp_receive_suffix', 'socket': socket['sock_address'],
                      'file': file, 'copied_seq': stream['copied_seq'],
                      'sequence_records': stream['sequence_records']}
            recovery.source(data, source)
            # Stream plain text has an established ordering but remains an
            # observed suffix, not a complete historical connection.
            if decode_text(data[:8192])['status'] == 'decoded':
                items.append(make_item('plain-' + str(len(items)+1), 'plaintext', 'TCP 수신 버퍼의 평문 후보',
                                       data, file, [source], socket=socket['sock_address'],
                                       interpretation='수신 큐에서 재구성한 연속 구간입니다. 전체 통신 기록은 아닙니다.'))
    for skb, data in probe.payloads.items():
        source = {'kind': 'skb_payload', 'skb': skb, 'references': references[skb],
                  'segments': probe.buffers[skb].get('segments', [])}
        recovery.source(data, source)
        # Preserve useful individual buffers even if queue traversal failed.
        if data and decode_text(data[:8192])['status'] == 'decoded':
            file = probe.buffers[skb]['payload']['file']
            items.append(make_item('plain-' + str(len(items)+1), 'plaintext', '개별 네트워크 버퍼의 평문 후보',
                                   data, file, [source],
                                   socket=references[skb][0].get('socket') if references[skb] else None,
                                   interpretation='개별 버퍼입니다. 수신 스트림과 중복될 수 있으며 버퍼 간 순서는 추정하지 않습니다.'))
    if not args.no_carve:
        print('Scanning selected physical ranges for complete TLS record candidates...', file=sys.stderr, flush=True)
        recovery.carve(args.max_carve_bytes)
    tls = recovery.result()
    tls['carving_enabled'] = not args.no_carve
    for key, run_records in application_runs(tls['records']):
        data = b''.join((output / r['plaintext_file']).read_bytes() for r in run_records)
        ident = 'decrypted-' + str(sum(x['kind'] == 'decrypted' for x in items) + 1)
        file = 'readable/' + ident + '.bin'
        (output / file).write_bytes(data)
        view = text_view(data, limit=min(len(data), 4 * 1024 * 1024))
        text_file = None
        if view['text'] is not None and not view['preview_truncated']:
            text_file = 'readable/' + ident + '.txt'
            (output / text_file).write_text(view['text'], encoding='utf-8', newline='\n')
        items.append(make_item(ident, 'decrypted', '인증 검증을 통과한 복호화 내용', data, file,
                               [s for r in run_records for s in r['sources']][:32],
                               socket=run_records[0]['key_socket'], key_id=key, authentication='passed',
                               sequence_start=run_records[0]['sequence'], sequence_end=run_records[-1]['sequence'],
                               record_files=[r['ciphertext_file'] for r in run_records], text_file=text_file,
                               interpretation='동일 키의 연속 TLS 레코드만 결합했습니다. 빠진 순서 번호를 넘어 연결하지 않습니다.'))
    for i, candidate in enumerate(tls['candidates'], 1):
        if not candidate.get('network_context_present'):
            continue
        items.append({'id': 'cipher-' + str(i), 'kind': 'ciphertext',
                      'title': 'TCP 패킷에서 확인한 TLS 후보' if candidate.get('packet') else '소켓 버퍼의 TLS 후보',
                      'bytes': candidate['bytes'], 'sha256': candidate['sha256'], 'file': candidate['file'],
                      'sources': candidate['sources'], 'http': [], 'reason': candidate['reason'],
                      'packet': candidate.get('packet'),
                      'interpretation': '소켓 버퍼 또는 체크섬이 유효한 TCP 패킷과 연결된 TLS 형식 후보입니다. 복호화 성공을 의미하지 않습니다.'})
    items.sort(key=lambda item: ({'decrypted': 0, 'plaintext': 1, 'ciphertext': 2}[item['kind']],
                                  not bool(item.get('http'))))
    result = {'schema': 1, 'tool': 'network_evidence', 'created_utc': datetime.now(timezone.utc).isoformat(),
              'case_name': args.label or case.directory.name, 'input': report['input'], 'decoder': report['decoder'],
              'capture': {'policy': case.manifest.get('filter'), 'scope': case.manifest['scope'],
                          'strict_kernel_only': case.manifest.get('strict_kernel_only'), 'atomic': False},
              'network_summary': report['summary'], 'tls': tls, 'ktls_contexts': contexts,
              'sockets': report['sockets'], 'items': items,
              'options': {k: str(v) if isinstance(v, Path) else v for k,v in vars(args).items()},
              'script_sha256': {Path(__file__).name: sha256_file(Path(__file__))},
              'limits': ['한 번의 비원자적 메모리 수집 결과이며 전체 통신 이력이 아닙니다.',
                         '헤더 모양만 같은 원시 TLS 후보는 통신 목록에서 제외합니다. 상세 후보와 생략 개수는 evidence.json에 기록합니다.',
                         '평문 후보와 인증 복호화 성공을 구분합니다. 문자열만으로 실제 송수신을 확정하지 않습니다.',
                         '호스트 PID와 FD 기준입니다. Pod 이름이나 컨테이너 소속은 자동 확정하지 않습니다.',
                         '원시 메모리에서 찾은 암호문은 현재 커널 버퍼 소유 관계가 확인된 것으로 표시하지 않습니다.',
                         'HTTP/1의 명시적 길이만 해석합니다. chunked, 압축 해제, HTTP/2, HTTP/3은 미지원입니다.',
                         'HTTP 본문 길이 충족은 요청과 응답 전체 거래의 복원을 뜻하지 않습니다. HEAD와 CONNECT 문맥은 확인하지 않습니다.',
                         '암호화 키는 화면이나 파일에 내보내지 않습니다. 주소와 해시로 출처를 기록합니다.']}
    save_json(output / 'evidence.json', result)
    print_plain_report(result, args, (output / 'evidence.json').resolve(), save_plain=output / 'output.txt')


# 10. Safe text and saved report filtering

def safe_text(value, multiline=False):
    """Never let evidence issue terminal commands or overwrite displayed lines."""
    result = []
    for char in str(value if value is not None else ''):
        code = ord(char)
        if char == '\n' and multiline:
            result.append('\n')
        elif char == '\t' and multiline:
            result.append('    ')
        elif code in (0x60, 0xb7) or unicodedata.category(char) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp'):
            result.append('\\u' + format(code, '04x'))
        else:
            result.append(char)
    return ''.join(result)


def endpoint(row, side):
    return f'[{row.get(side + "_ip", "?")}]:{row.get(side + "_port", "?")}'


def owners(socket):
    return ', '.join(f'{o.get("comm", "?")} / PID {o.get("pid", "?")} / FD {o.get("fd", "?")}'
                     for o in socket.get('owners', [])) or '소유 프로세스 미확정'


def socket_addresses(item):
    addresses = {item.get('socket')}
    for source in item.get('sources', []):
        addresses.add(source.get('socket'))
        addresses.update(ref.get('socket') for ref in source.get('references', []))
    return addresses - {None}


def load_report(path):
    path = path / 'evidence.json' if path.is_dir() else path
    require(path.stat().st_size <= 256 * 1024**2, 'Evidence report exceeds 256 MiB')
    report = json.loads(path.read_text(encoding='utf-8'))
    require(isinstance(report, dict) and report.get('tool') == 'network_evidence'
            and report.get('schema') == 1, 'network_evidence schema 1 required')
    for field in ('tls', 'network_summary', 'input'):
        require(isinstance(report.get(field), dict), 'Missing report field: ' + field)
    for field in ('items', 'sockets', 'ktls_contexts'):
        require(isinstance(report.get(field), list), 'Missing report field: ' + field)
    return report, path.resolve()


def select_items(report, args):
    sockets = {s.get('sock_address'): s for s in report['sockets'] if s.get('protocol_name')}
    items = report['items']
    if args.detail:
        require(any(i.get('id') == args.detail for i in items), 'Unknown evidence ID: ' + args.detail)
    def matches(item):
        if args.detail and item.get('id') != args.detail:
            return False
        if args.kind != 'all' and item.get('kind') != args.kind:
            return False
        haystack = [item.get('id'), item.get('title'), item.get('view', {}).get('text'), item.get('packet')]
        for address in socket_addresses(item):
            socket = sockets.get(address, {})
            haystack.extend([owners(socket), endpoint(socket,'local'), endpoint(socket,'remote')])
        for http in item.get('http', []):
            haystack.extend([http.get('start_line'), http.get('headers'), http.get('body', {}).get('text')])
        return args.search.casefold() in ' '.join(str(x) for x in haystack).casefold()
    return [i for i in items if matches(i)]


# 11. Verified recovered artifact reading

def read_recovered_text(item, report_path, encoding='auto', max_bytes=16*1024**2):
    require(item.get('kind') in ('plaintext', 'decrypted'), 'Ciphertext is not plaintext')
    name = item.get('file')
    require(isinstance(name, str) and name and '\\' not in name and ':' not in name,
            'Invalid recovered artifact path')
    relative = PurePosixPath(name)
    require(not relative.is_absolute() and '..' not in relative.parts, 'Artifact path escapes result directory')
    root = Path(report_path).resolve(strict=True).parent
    path = (root / name).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), 'Artifact must be a file inside result directory')
    length = item.get('bytes')
    require(type(length) is int and 0 <= length <= max_bytes, 'Recovered payload exceeds text byte limit')
    require(path.stat().st_size == length, 'Recovered payload size mismatch')
    with path.open('rb') as stream:
        data = stream.read(max_bytes + 1)
    require(len(data) == length and hashlib.sha256(data).hexdigest() == item.get('sha256'),
            'Recovered payload hash mismatch')
    decoded = decode_text(data, encoding)
    return {'file':name, 'bytes':len(data), 'sha256':item['sha256'], **decoded}

# 12. Plain text output and the only command-line entry point

def add_output_arguments(parser):
    parser.add_argument('--show', type=Path, help='기존 evidence.json 또는 결과 디렉터리')
    parser.add_argument('--strings', action='store_true', help='검증한 평문 문자열만 출력')
    parser.add_argument('--kind', choices=('all', 'decrypted', 'plaintext', 'ciphertext'), default='all')
    parser.add_argument('--detail', help='증거 ID 하나 선택')
    parser.add_argument('--search', default='', help='저장된 주소, PID, 헤더와 미리보기 검색')
    parser.add_argument('--limit', type=nonnegative, default=5, help='표시할 항목 수, 0이면 전체')
    parser.add_argument('--body-lines', type=nonnegative, default=12, help='문자열 표시 줄 수, 0이면 전체')
    parser.add_argument('--text-max-bytes', type=nonnegative, default=16*1024**2, help='항목별 문자열 읽기 한도')
    parser.add_argument('--evidence', action='store_true', help='원본 SHA256과 덤프 출처 추가 표시')


def render_plain_report(report, args, report_path):
    require(not (args.strings and args.kind == 'ciphertext'), '--strings requires plaintext or decrypted records')
    selected = select_items(report, args)
    if args.strings:
        selected = [item for item in selected if item['kind'] in ('plaintext', 'decrypted')]
    visible = selected[:args.limit] if args.limit else selected
    chunks, notes = [], []
    sockets = {s.get('sock_address'): s for s in report['sockets'] if s.get('protocol_name')}
    if not args.strings:
        summary, tls = report['network_summary'], report['tls']
        chunks.extend([
            '수집본: ' + safe_text(report.get('case_name', '?')) + '\n',
            '분석 상태: ' + safe_text(summary.get('status', '?')) + '\n',
            f'프로세스 {summary.get("processes_examined", 0)} / 소켓 {summary.get("ip_socket_count", 0)}\n',
            f'인증 복호화 {tls.get("authenticated_records", 0)} 레코드 / 평문 {tls.get("authenticated_plaintext_bytes", 0)} bytes\n',
            f'항목 {len(visible)}/{len(selected)}개 표시\n'])
        if not tls.get('crypto_available', True):
            chunks.append('복호화 미실행: 암호 연산 엔진 비활성\n')
        for name in ('scan_byte_limit_reached','candidate_limit_reached','authentication_limit_reached','record_output_limit_reached'):
            if tls.get('statistics', {}).get(name):
                chunks.append('분석 제한 도달: ' + name + '\n')
    for item in visible:
        kind = item['kind']
        if args.strings:
            if len(visible) > 1:
                chunks.append('\n[' + safe_text(item['id']) + ']\n')
        else:
            chunks.append('\n[' + safe_text(item['id']) + '] ' + LABELS[kind] + f' / {item["bytes"]} bytes\n')
            socket = sockets.get(item.get('socket')) or next(
                (sockets[a] for a in sorted(socket_addresses(item)) if a in sockets), None)
            if socket:
                chunks.append('소켓: ' + safe_text(owners(socket)) + '\n')
                chunks.append('로컬 ' + safe_text(endpoint(socket, 'local')) + ' / 원격 '
                              + safe_text(endpoint(socket, 'remote')) + '\n')
            if kind == 'decrypted':
                chunks.append('TLS 순서 ' + safe_text(item.get('sequence_start', '?')) + ' ~ '
                              + safe_text(item.get('sequence_end', '?')) + ' / AES-GCM 인증 통과\n')
            if any(s.get('kind') == 'physical_carve' for s in item.get('sources', [])):
                chunks.append('원시 수집 영역에서 추출 / 현재 버퍼 소유 관계 미확정\n')
            for http in item.get('http', []):
                if http.get('expected_body_bytes') is not None:
                    chunks.append(f'HTTP 본문 {http.get("recovered_body_bytes", 0)}/{http["expected_body_bytes"]} bytes / '
                                  + ('선언 길이 충족' if http.get('framing_complete') else '일부 복구') + '\n')
            chunks.append('원본: ' + safe_text(item.get('file', '?')) + '\n')
            if args.evidence:
                chunks.append('SHA256: ' + safe_text(item.get('sha256', '?')) + '\n')
                chunks.append('출처: ' + safe_text(json.dumps(item.get('sources', []), ensure_ascii=False)) + '\n')
        if kind == 'ciphertext':
            chunks.append('복호화되지 않았습니다. 원본 암호문 후보를 보존합니다.\n')
            continue
        payload = read_recovered_text(item, report_path, args.encoding, args.text_max_bytes)
        if payload['status'] not in ('decoded', 'empty'):
            notes.append(item['id'] + ': 전체 내용을 텍스트로 판별하지 못했습니다. 원본을 유지합니다.')
            continue
        info = item['id'] + ': 크기와 SHA256 확인 / 인코딩 ' + str(payload.get('encoding'))
        if payload.get('ambiguous') or len(payload.get('compatible_encodings', [])) > 1:
            info += ' / 원래 인코딩 미확정: ' + ', '.join(payload.get('compatible_encodings', []))
        if args.strings:
            notes.append(info)
        else:
            chunks.append(safe_text(info) + '\n\n')
        text = safe_text((payload.get('text') or '').replace('\r\n', '\n'), multiline=True)
        if not args.strings and args.body_lines:
            lines = text.splitlines(keepends=True)
            if len(lines) > args.body_lines:
                text = ''.join(lines[:args.body_lines]).rstrip('\n') + '\n[표시 생략: --body-lines 0 또는 --strings]\n'
        chunks.append(text)
        if not text.endswith('\n'):
            chunks.append('\n')
    if not visible:
        notes.append('조건에 맞는 항목이 없습니다. 과거 통신의 부재를 뜻하지 않습니다.')
    if not args.strings:
        chunks.append('\n전체 통신 기록이 아닌 수집 시점의 복구 가능한 구간입니다.\n')
        chunks.append('보고서: ' + safe_text(report_path) + '\n')
    return ''.join(chunks), notes


def print_plain_report(report, args, report_path, save_plain=None):
    content, notes = render_plain_report(report, args, report_path)
    if save_plain:
        with save_plain.open('x', encoding='utf8', newline='\n') as stream:
            stream.write(content)
    for note in notes:
        print(safe_text(note), file=sys.stderr)
    sys.stdout.write(content)
    sys.stdout.flush()


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='backslashreplace', newline='\n')
    parser = build_parser(required_inputs=False)
    parser.description = 'KernelDump 네트워크 증거 분석과 조건부 TLS 복호화. 단일 파일, 일반 텍스트 출력.'
    parser.set_defaults(cache_dir=None)
    add_output_arguments(parser)
    parser.add_argument('--label', help='수집본 표시 이름')
    parser.add_argument('--no-carve', action='store_true', help='원시 물리 메모리의 TLS 후보 스캔 생략')
    parser.add_argument('--max-carve-bytes', type=positive, default=4*1024**3)
    parser.add_argument('--max-tls-candidates', type=positive, default=100000)
    parser.add_argument('--max-crypto-attempts', type=positive, default=200000)
    parser.add_argument('--max-tls-records', type=positive, default=10000)
    args = parser.parse_args(argv)
    if args.show:
        if any((args.case, args.symbols, args.output, args.pid, args.fd, args.all)):
            parser.error('--show는 기존 결과 조회이며 분석 입력과 함께 사용할 수 없습니다.')
    elif not all((args.case, args.symbols, args.output)):
        parser.error('새 분석에는 --case, --symbols, --output이 필요합니다. 기존 결과는 --show로 엽니다.')
    if args.strings and args.kind == 'ciphertext':
        parser.error('--strings는 평문 또는 복호화 성공 항목에만 사용할 수 있습니다.')
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    try:
        if args.show:
            report, path = load_report(args.show)
            print_plain_report(report, args, path)
            return 0
        if args.cache_dir is None:
            identity = str(args.symbols.resolve()).encode('utf8')
            args.cache_dir = BASE / '.cache' / ('network-evidence-' + digest(identity)[:20])
        return analyze_network(args, postprocess=lambda probe, report: build_evidence(probe, report, args),
                               console_summary=False, progress_stream=sys.stderr)
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        print(safe_text(type(exc).__name__ + ': ' + str(exc)), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

