#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KernelDump file recovery: list first, save only explicitly selected IDs.

Usage: python kernel_file_recovery.py --help
Requires Python 3.12 standard library only. Supply the exact kernel ISF separately.
All internal sources are readable below and loaded directly in memory.
No internal Python files are extracted or downloaded.
"""
from __future__ import annotations
import hashlib as _hashlib
import importlib as _importlib
import importlib.abc as _importlib_abc
import importlib.util as _importlib_util
from pathlib import Path as _Path
import sys as _sys

_DISTRIBUTION_PATH = _Path(__file__).resolve()
_PREFIX = "_kernel_file_recovery_embedded"
_SOURCES = {}

# ========================================================================
# dump_reader.py
# ========================================================================
_SOURCES['dump_reader'] = r'''"""Read and verify KernelDump schema 2 collections without inventing hole bytes."""

from __future__ import annotations

import bisect
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path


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
'''

# ========================================================================
# file_evidence.py
# ========================================================================
_SOURCES['file_evidence'] = r'''"""Common same-dump file identity and recovery classification, independent of paths."""
from _kernel_file_recovery_embedded.dump_reader import require

ADDRESS_MASK = (1 << 48) - 1


def normalized_address(value):
    if value is None:
        return None
    number = int(value, 0) if isinstance(value, str) else int(value)
    return f"0x{number & ADDRESS_MASK:012x}" if number else None


def identity_from_row(row, image_sha256):
    return {"image_sha256": image_sha256, "inode_address": normalized_address(row.get("inode_address")),
            "superblock_address": normalized_address(row.get("superblock")),
            "inode_number": row.get("inode_number", row.get("inode")),
            "mapping_address": normalized_address(row.get("mapping_address", row.get("mapping"))),
            "address_normalization": "unsigned_x86_64_low_48_bits", "evidence": {}, "issues": []}


def inspect_identity(backend, inode_address):
    result = identity_from_row({"inode_address": inode_address}, backend.case.manifest["lime_sha256"])
    inode = backend.obj("inode", int(inode_address, 0) if isinstance(inode_address, str) else inode_address)
    for field, key, pointer in (("i_sb", "superblock_address", True), ("i_ino", "inode_number", False),
                                ("i_mapping", "mapping_address", True)):
        try:
            obj = inode.member(field)
            result[key] = normalized_address(int(obj)) if pointer else int(obj)
            result["evidence"][field] = backend.evidence(obj)
        except backend.errors as exc:
            result["issues"].append({"field": field, "error": str(exc)})
    return result


def classify_content(size, intervals, *, ownership_verified=True, position_verified=True,
                     metadata_conflict=False, content_conflict=False):
    if not ownership_verified or not position_verified or metadata_conflict or content_conflict:
        return "unverified_fragments"
    merged = []
    for start, end in sorted(intervals):
        require(0 <= start < end and (size is None or end <= size), "Invalid file extent")
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    if size is None:
        return "size_unknown"
    if size == 0:
        return "empty_observed_size"
    if not merged:
        return "no_content_available"
    return "full_observed_size" if merged == [[0, size]] else "partial_content"


def same_file_object(left, right):
    if not left.get("image_sha256") or left["image_sha256"] != right.get("image_sha256"):
        return False
    if not left.get("inode_address") or normalized_address(left["inode_address"]) != normalized_address(right.get("inode_address")):
        return False
    for key in ("superblock_address", "mapping_address", "inode_number"):
        a, b = left.get(key), right.get(key)
        if a is not None and b is not None:
            if key.endswith("address"):
                a, b = normalized_address(a), normalized_address(b)
            if a != b:
                return False
    return True
'''

# ========================================================================
# linux_backend.py
# ========================================================================
_SOURCES['linux_backend'] = r'''"""Standard-library-only x86-64 address translation and ISF object decoder."""
from __future__ import annotations
import base64
import collections
from dataclasses import dataclass
import gzip
from itertools import islice
import json
import lzma
from pathlib import Path
import re
import struct
from types import SimpleNamespace
from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require, sha256_file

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



def physical_chunks(case, max_bytes):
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
            tail = data[-4095:]
            previous_end = r.start + amount
            scanned += amount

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
        self.vol = self.location  # Location metadata used by the existing artifact readers.

    def member(self, name):
        require(self.spec['kind'] in ('struct', 'union'), 'Member read on a non-structure')
        offset, spec = self.kernel.types.field(self.spec['name'], name)
        return KernelObject(self.kernel, spec, self.location.offset + offset)

    def __getattr__(self, name):
        if name.startswith('__'):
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

    def dereference(self):
        require(self.spec['kind'] == 'pointer', 'Dereference requires a pointer type')
        address = int(self)
        require(address != 0, 'NULL pointer dereference')
        return KernelObject(self.kernel, self.spec['subtype'], address)

    def __len__(self):
        require(self.spec['kind'] == 'array', 'Length requires an array type')
        return self.spec['count']

    def __getitem__(self, index):
        require(type(index) is int and 0 <= index < len(self), 'Array index out of bounds')
        subtype = self.spec['subtype']
        return KernelObject(self.kernel, subtype, self.location.offset + index * self.kernel.types.size(subtype))

    def __iter__(self):
        for index in range(len(self)):
            yield self[index]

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

    @property
    def size(self):
        return self.types.data['user_types'][self.name]['size']

    @property
    def members(self):
        def names(kind, trail=()):
            require(kind not in trail and len(trail) < 32, 'Recursive anonymous ISF members')
            result = set()
            for name, field in self.types.data['user_types'][kind]['fields'].items():
                result.add(name)
                if field.get('anonymous') and field['type']['kind'] in ('struct', 'union'):
                    result.update(names(field['type']['name'], trail + (kind,)))
            return result
        return {name: self.types.field(self.name, name) for name in names(self.name)}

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

    def object_from_symbol(self, name):
        symbol = self.types.data['symbols'][name]
        require('type' in symbol, 'ISF symbol type missing: ' + name)
        return KernelObject(self, symbol['type'], symbol['address'] + self.offset)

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
            require(self.norm(init.vol.offset) == self.norm(captured), "Captured init_task address mismatch")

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
        return self.evidence_at(field.vol.offset, field.vol.size)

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
        head = self.norm(init.vol.offset + member_offset)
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
                self.issue("task_identity", exc, task.vol.offset)
            link = int(task.tasks.next)
        return None

    def iter_vmas(self, mm, limit: int):
        if mm.has_member("mmap"):
            current = int(mm.mmap)
            seen = set()
            while current:
                require(self.norm(current) not in seen, "Cyclic VMA linked list")
                require(len(seen) < limit, "VMA traversal limit reached")
                seen.add(self.norm(current))
                vma = self.obj("vm_area_struct", current)
                yield vma
                current = int(vma.vm_next)
            return
        require(mm.has_member("mm_mt"), "Unsupported mm_struct VMA index")
        # Only ma_root uses bit 1 to distinguish a node from a direct entry.
        # Internal slots of a non-leaf node are encoded nodes even without that
        # bit. Bit 2 is the subtree gap flag, not part of the type/address.
        root = int(mm.mm_mt.ma_root)
        pending = [(root, 0, root & 3 == 2, (1 << 64) - 1)]
        visited_nodes, visited_vmas = set(), set()
        while pending:
            entry, depth, is_node, maximum = pending.pop()
            if entry == 0:
                continue
            require(depth <= 64, "Maple Tree depth limit reached")
            require(entry >= 4096, "Reserved/non-pointer Maple Tree entry")
            if not is_node:
                require(entry & 3 == 0, "Unsupported tagged Maple Tree value")
                require(self.norm(entry) not in visited_vmas, "Duplicate VMA pointer")
                require(len(visited_vmas) < limit, "VMA traversal limit reached")
                visited_vmas.add(self.norm(entry))
                yield self.obj("vm_area_struct", entry)
                continue
            require(entry & 1 == 0, "Invalid encoded Maple node")
            address, kind = entry & ~0xFF, (entry >> 3) & 0xF
            require(address not in visited_nodes, "Cyclic/duplicate Maple Tree node")
            require(len(visited_nodes) < 4 * limit + 1024, "Maple node limit reached")
            visited_nodes.add(address)
            try:
                node = self.obj("maple_node", address)
                require(self.norm(int(node.parent)) != self.norm(address), "Dead Maple node")
                values = []
                for slot, child_maximum in self.maple_slots(node, kind, maximum):
                    try:
                        value = int(slot)
                        if value:
                            require(value >= 4096, "Reserved/non-pointer Maple slot")
                            require(value & (1 if kind in (2, 3) else 3) == 0,
                                    "Invalid Maple node/leaf pointer")
                            values.append((value, depth + 1, kind in (2, 3), child_maximum))
                    except self.errors as exc:
                        self.issue("maple_slot", exc, slot.vol.offset)
                pending.extend(reversed(values))
            except self.errors as exc:
                self.issue("maple_node", exc, address)

    def maple_slots(self, node, kind: int, maximum: int):
        """Use ma_data_end semantics; unused slots can overlap node metadata.

        See Linux lib/maple_tree.c ma_data_end and include/linux/maple_tree.h.
        Carry the parent pivot maximum down to distinguish a full last slot
        from the slot overlaid by maple_metadata.
        """
        if kind == 0:
            for slot in node.slot:
                yield slot, maximum
            return
        require(kind in (1, 2, 3), f"Unsupported Maple node type {kind}")
        view = node.ma64 if kind == 3 else node.mr64
        slots, pivots = view.slot, view.pivot
        if kind == 3 or int(pivots[len(pivots) - 1]) == 0:
            last = int(view.meta.end)
        elif int(pivots[len(pivots) - 1]) == maximum:
            last = len(pivots) - 1
        else:
            last = len(pivots)
        require(0 <= last < len(slots), "Invalid Maple metadata end")
        for index in range(last + 1):
            upper = int(pivots[index]) if index < last else maximum
            require(upper <= maximum, "Maple pivot exceeds parent range")
            yield slots[index], upper

    def mapped_path(self, file):
        """Mirror file_user_path for FMODE_BACKING (notably overlayfs mappings)."""
        if int(file.f_mode) & self.file_mode_profile["fmode_backing"]:
            offset = self.kernel.get_type("backing_file").relative_child_offset("file")
            backing = self.obj("backing_file", file.vol.offset - offset)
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
        if self.norm(parent) == self.norm(dentry.vol.offset) == self.norm(mount_root):
            return None

        callback = int(operations.d_dname)
        result = {"path": None, "status": "special_path_unrendered", "kind": "synthetic",
                  "basis": "dentry_operations.d_dname", "callback_address": hex(callback),
                  "dentry_address": hex(dentry.vol.offset), "components_leaf_first": []}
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
                    if self.norm(parent_mount) == self.norm(mount.vol.offset):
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

    def enum_choices(self, name):
        choices = self.isf['enums'][name]['constants']
        require(all(isinstance(k, str) and type(v) is int for k, v in choices.items()), 'Invalid enum constants')
        return dict(choices)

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

    def close(self):
        self.layer.close()
'''

# ========================================================================
# process_maps.py
# ========================================================================
_SOURCES['process_maps'] = r'''"""Recover a host process leader's VMAs from a KernelDump collection.

Main route: task_struct -> mm_struct -> mmap/mm_mt -> vm_area_struct -> file.
No process payload is extracted and no live /proc information is consulted.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import unicodedata
from pathlib import Path

from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require
from _kernel_file_recovery_embedded.linux_backend import LinuxBackend


def read_number(backend, obj, name: str, errors: list, evidence: dict | None = None):
    try:
        field = obj.member(name)
        value = int(field)
        if evidence is not None:
            evidence[name] = backend.evidence(field)
        return value
    except backend.errors as exc:
        errors.append({"field": name, "detail": str(exc)})
        return None


def resolve_mapped_file(backend, task, pointer: int | None) -> dict:
    if pointer is None:
        return {"status": "unreadable_pointer", "path": None, "errors": []}
    if pointer == 0:
        return {"status": "no_backing_file", "path": None, "errors": []}
    result = {"status": "partial", "file_address": hex(pointer), "path": None,
              "inode": None, "device": None, "unlinked_inode": None, "errors": []}
    try:
        file = backend.obj("file", pointer)
        result["f_mode"] = hex(int(file.f_mode))
        result["f_mode_evidence"] = backend.evidence(file.f_mode)
        mapped_path, path_source = backend.mapped_path(file)
        result["path_source"] = path_source
        path_result = backend.resolve_path(task, mapped_path)
        result["path_resolution"] = path_result
        result["path"] = path_result["path"]
        if path_result["status"] != "resolved":
            result["errors"].append({"field": "path", "detail": path_result.get("error", path_result["status"])})
        dentry = backend.obj("dentry", int(mapped_path.dentry))
        inode_pointer = (int(dentry.d_inode) if path_source == "backing_file.user_path"
                         else int(file.f_inode) if file.has_member("f_inode") else int(dentry.d_inode))
        require(inode_pointer != 0, "NULL inode on a file-backed VMA")
        inode = backend.obj("inode", inode_pointer)
        result["inode_address"] = hex(inode_pointer)
        result["inode"] = read_number(backend, inode, "i_ino", result["errors"])
        nlink = read_number(backend, inode, "i_nlink", result["errors"])
        result["unlinked_inode"] = nlink == 0 if nlink is not None else None
        sb = backend.obj("super_block", int(inode.i_sb))
        dev = int(sb.s_dev)
        result["device"] = {"raw": hex(dev), "major": dev >> 20, "minor": dev & ((1 << 20) - 1)}
        if not result["errors"]:
            result["status"] = "resolved"
    except backend.errors as exc:
        result["errors"].append({"field": "file_metadata", "detail": str(exc)})
    return result


def decode_vma(backend, task, mm, vma, task_size: int | None) -> dict:
    errors, evidence = [], {}
    values = {name: read_number(backend, vma, name, errors, evidence)
              for name in ("vm_start", "vm_end", "vm_flags", "vm_file", "vm_pgoff", "vm_mm")}
    start, end, flags = values["vm_start"], values["vm_end"], values["vm_flags"]
    row = {"vma_address": hex(vma.vol.offset), "start": hex(start) if start is not None else None,
           "end": hex(end) if end is not None else None, "end_exclusive": True,
           "size_bytes": end - start if start is not None and end is not None and end >= start else None,
           "permissions": None, "sharing": None, "vm_flags": hex(flags) if flags is not None else None,
           "file_offset_bytes": None, "user_content": "not_examined",
           "evidence": evidence, "errors": errors}
    if flags is not None:
        row["permissions"] = "".join(letter if flags & mask else "-"
                                     for mask, letter in ((1, "r"), (2, "w"), (4, "x")))
        # /proc maps uses VM_MAYSHARE for its fourth character; keep raw flags too.
        row["sharing"] = "shared" if flags & 0x80 else "private"
    if values["vm_file"] and values["vm_pgoff"] is not None:
        row["file_offset_bytes"] = values["vm_pgoff"] * backend.layer.page_size
    if start is not None and end is not None:
        if not (start < end and start % 4096 == end % 4096 == 0
                and (task_size is None or end <= task_size)):
            errors.append({"field": "address_range", "detail": "inconsistent_or_unaligned_range"})
    if values["vm_mm"] is not None and backend.norm(values["vm_mm"]) != backend.norm(mm.vol.offset):
        errors.append({"field": "vm_mm", "detail": "does_not_point_to_selected_mm"})
    row["file"] = resolve_mapped_file(backend, task, values["vm_file"])
    row["status"] = "partial" if errors or row["file"]["status"] not in ("resolved", "no_backing_file") else "ok"
    return row


def list_process_maps(backend, host_pid: int, max_tasks: int = 200000, max_vmas: int = 1000000) -> dict:
    """Return rows and explicit completeness information, including partial walks."""
    report = {"schema": 1, "tool": "process_maps", "requested_host_pid": host_pid,
              "pid_scope": "initial_PID_namespace_process_leader_TGID", "status": "partial",
              "process": None, "maps": [], "issues": backend.issues,
              "scope": "VMAs reachable from the selected mm index; architecture gate VMA excluded",
              "limitations": ["Live collection is non-atomic.",
                  "A completed walk does not prove that all historical or hidden mappings were recovered.",
                  "Permissions describe the VMA, not effective per-page hardware permissions.",
                  "User memory contents and page presence are not examined.",
                  "Pod attribution and container PID translation are not implemented."]}
    try:
        task = backend.find_process(host_pid, max_tasks)
    except backend.errors as exc:
        backend.issue("find_process", exc)
        report["status"] = "process_search_incomplete"
        return report
    if task is None:
        report["status"] = "process_search_incomplete" if backend.issues else "not_found_in_task_list"
        return report
    process = {"host_pid": host_pid, "task_address": hex(task.vol.offset), "comm": None, "errors": []}
    report["process"] = process
    try:
        raw = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size)
        process["comm"] = raw.split(b"\0", 1)[0].decode("utf-8", errors="backslashreplace")
        process["comm_raw_hex"] = raw.hex()
    except backend.errors as exc:
        process["errors"].append({"field": "comm", "detail": str(exc)})
    try:
        mm_pointer = int(task.mm)
        process["mm_address"] = hex(mm_pointer)
        if mm_pointer == 0:
            report["status"] = "no_user_mm" if not process["errors"] and not backend.issues else "partial"
            return report
        mm = backend.obj("mm_struct", mm_pointer)
        expected_count = read_number(backend, mm, "map_count", process["errors"])
        task_size = read_number(backend, mm, "task_size", process["errors"])
        process["map_count"] = expected_count
        process["vma_index"] = "mmap" if mm.has_member("mmap") else "mm_mt"
        try:
            for vma in backend.iter_vmas(mm, max_vmas):
                report["maps"].append(decode_vma(backend, task, mm, vma, task_size))
        except backend.errors as exc:
            backend.issue("vma_walk", exc, mm_pointer)
        if expected_count is not None and expected_count != len(report["maps"]):
            backend.issue("vma_count", f"mm.map_count={expected_count}, recovered={len(report['maps'])}")
        readable = sorted((row for row in report["maps"] if row["start"] is not None and row["end"] is not None),
                          key=lambda row: int(row["start"], 16))
        for left, right in zip(readable, readable[1:]):
            if int(left["end"], 16) > int(right["start"], 16):
                backend.issue("vma_overlap", f"{left['vma_address']} overlaps {right['vma_address']}")
        report["maps"].sort(key=lambda row: (row["start"] is None, int(row["start"] or "0", 16)))
    except backend.errors as exc:
        backend.issue("mm_read", exc, task.vol.offset)
    if not backend.issues and not process["errors"] and all(row["status"] == "ok" for row in report["maps"]):
        report["status"] = "ok"
    return report


def render_table(report: dict) -> str:
    # Escape evidence-derived strings so control characters cannot alter a terminal.
    def safe(value):
        if value is None:
            return "?"
        return json.dumps(str(value), ensure_ascii=False)[1:-1]

    def width(text):
        return sum(2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
                   for char in text)

    def size_text(size):
        if size is None:
            return "?"
        return f"{size // 1024:,} KiB" if size % 1024 == 0 else f"{size:,} B"

    def issue_text(issue):
        name = issue.get("field", issue.get("stage", "metadata"))
        detail = safe(issue.get("detail", "No details available"))
        extra = ", ".join(f"{safe(key)}={safe(value)}" for key, value in issue.items()
                          if key not in ("field", "stage", "detail"))
        return f"{safe(name)}: {detail}" + (f" ({extra})" if extra else "")

    process = report.get("process") or {}
    maps = report["maps"]
    decoded = sum(row["status"] == "ok" for row in maps)
    incomplete = len(maps) - decoded
    pid = report["requested_host_pid"]
    identity = f"{safe(process.get('comm') or 'unknown name')} / Host PID {pid}"
    expected = process.get("map_count")
    status = report["status"]
    if not process:
        message = ("Not found in the traversed process list."
                   if status == "not_found_in_task_list" else "Process search could not be completed.")
        lines = [f"Process [Host PID {pid}]: {message}"]
    elif process.get("mm_address") == "0x0":
        lines = [f"Process [{identity}] has no user memory regions (mm = NULL)."]
    elif expected is None or expected < 0:
        lines = [f"Process [{identity}]: total region count unknown; [{decoded:,}] memory regions decoded without errors"]
    elif len(maps) > expected:
        # A corrupt or changing index must not produce an impossible N out of M headline.
        lines = [f"Process [{identity}]: region count mismatch; "
                 f"kernel count [{expected:,}], found [{len(maps):,}], [{decoded:,}] decoded without errors"]
    else:
        lines = [f"Process [{identity}]: [{decoded:,}] of [{expected:,}] memory regions decoded without errors"]

    if process and process.get("mm_address") != "0x0":
        resolved = sum(row["file"]["status"] == "resolved" for row in maps)
        no_file = sum(row["file"]["status"] == "no_backing_file" for row in maps)
        lines.append(f"Found {len(maps):,} | File paths resolved {resolved:,} | No backing file {no_file:,}")
    if status not in ("ok", "no_user_mm"):
        lines.append(f"Analysis incomplete ({safe(status)}).")
    if incomplete:
        lines.append(f"Incomplete metadata in {incomplete:,} regions: affected row numbers are marked with !")

    headers = ["#", "START", "END(EXCL.)", "SIZE", "PERMS", "SHARING", "FILE OFFSET(B)", "MAPPED FILE"]
    rows, notes = [], []
    for number, row in enumerate(maps, 1):
        file = row["file"]
        if file["status"] == "no_backing_file":
            path, offset = "(no backing file)", "-"
        else:
            path = file.get("path") or "(path unavailable)"
            if file.get("path") and file.get("path_resolution", {}).get("status") != "resolved":
                path = "(partial path) " + path
            offset = "?" if row["file_offset_bytes"] is None else f"{row['file_offset_bytes']:,}"
        label = str(number) + ("!" if row["status"] != "ok" else "")
        rows.append([safe(value) for value in (
            label, row["start"], row["end"], size_text(row["size_bytes"]),
            row["permissions"], row["sharing"], offset, path)])
        if row["status"] != "ok":
            errors = row.get("errors", []) + file.get("errors", [])
            detail = "; ".join(issue_text(error) for error in errors)
            notes.append(f"Row {number}: {detail or safe(file['status'])}")

    if rows:
        # Account for wide Unicode characters and keep paths intact in the last column.
        widths = [max(width(header), *(width(row[index]) for row in rows))
                  for index, header in enumerate(headers[:-1])]

        def aligned(cells, numeric=False):
            parts = []
            for index, (cell, length) in enumerate(zip(cells[:-1], widths)):
                padding = " " * (length - width(cell))
                parts.append(padding + cell if numeric and index in (0, 3, 6) else cell + padding)
            return "  ".join(parts + [cells[-1]])

        lines.extend(["", aligned(headers), "  ".join("-" * length for length in widths + [width(headers[-1])])])
        lines.extend(aligned(row, numeric=True) for row in rows)
        lines.extend(["", "END is exclusive. SIZE is the virtual address range size (1 KiB = 1,024 bytes).",
                      "FILE OFFSET is a byte position in the backing file (decimal). - = no backing file; ? = unknown.",
                      "PERMS: r read / w write / x execute. SHARING: private changes / shared changes."])
        if any(row["file"].get("path_resolution", {}).get("basis") == "simple_dname" for row in maps):
            lines.append("Synthetic labels include '(deleted)' by naming convention; this alone does not establish a file deletion.")

    notes.extend("Process: " + issue_text(error) for error in process.get("errors", []))
    notes.extend("Traversal/check: " + issue_text(issue) for issue in report["issues"])
    if notes:
        lines.extend(["", "Issues:"])
        lines.extend("- " + note for note in notes)
    lines.append("Scope: memory mappings only; region contents not examined. Use --format json for detailed evidence.")
    return "\n".join(lines) + "\n"


def positive(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, type=Path, help="KernelDump collection directory")
    parser.add_argument("--symbols", required=True, type=Path, help="Directory containing Linux ISF files, searched recursively")
    parser.add_argument("--pid", required=True, type=positive, help="Host process leader PID/TGID, not a container PID/TID")
    parser.add_argument("--output", type=Path, help="New output file; existing files are never overwritten")
    parser.add_argument("--format", choices=("json", "table"), default="json")
    parser.add_argument("--cache-dir", type=Path, default=Path(__file__).parent / ".cache")
    parser.add_argument("--max-tasks", type=positive, default=200000)
    parser.add_argument("--max-vmas", type=positive, default=1000000)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, stream=sys.stderr)
    backend = None
    try:
        case_dir, symbols_dir = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
        for writable in (args.cache_dir, args.output):
            if writable is not None:
                resolved = writable.resolve()
                require(not resolved.is_relative_to(case_dir) and not resolved.is_relative_to(symbols_dir),
                        "Cache/output must be outside the evidence and symbol directories")
        if args.output:
            require(not args.output.exists(), "Output already exists")
        case = DumpCase(case_dir)
        backend = LinuxBackend(case, symbols_dir, args.cache_dir.resolve())
        report = list_process_maps(backend, args.pid, args.max_tasks, args.max_vmas)
        report["input"] = case.provenance()
        report["decoder"] = backend.provenance()
        if case.manifest["status"] != "complete_for_policy":
            backend.issue("collection", f"Capture status: {case.manifest['status']}")
            if report["status"] in ("ok", "no_user_mm"):
                report["status"] = "partial"
        output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_table(report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        else:
            # PowerShell consumes UTF-8 native output; the Windows locale may default to cp949.
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            sys.stdout.write(output)
        return 0 if report["status"] in ("ok", "no_user_mm") else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc, exc_info=args.verbose)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
'''

# ========================================================================
# process_fds.py
# ========================================================================
_SOURCES['process_fds'] = r'''"""Recover a host process leader's file descriptors from a KernelDump case.

Route: task_struct.files -> files_struct.fdt -> fdtable.fd[fd] -> struct file.
The selected task's FD references are examined, not every kernel object it owns.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import logging
from pathlib import Path
import sys
import unicodedata

from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require
from _kernel_file_recovery_embedded.linux_backend import LinuxBackend
from _kernel_file_recovery_embedded.process_maps import positive


# Reviewed Linux x86-64 flags, independent of the analysis host's os constants.
# include/uapi/asm-generic/fcntl.h; FMODE_READ/WRITE in include/linux/fs.h.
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
    process = {"host_pid": host_pid, "task_address": hex(task.vol.offset), "comm": None, "evidence": {}, "errors": []}
    report["process"] = process
    try:
        process["evidence"]["comm"] = backend.evidence(task.comm)
        process["comm"] = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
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


def render_table(report):
    def safe(value):
        return "?" if value is None else json.dumps(str(value), ensure_ascii=False)[1:-1]

    def width(text):
        return sum(2 if unicodedata.east_asian_width(char) in ("W", "F") else 1 for char in text)

    process = report.get("process") or {}
    table = report.get("table") or {}
    identity = f"{safe(process.get('comm'))} / Host PID {report['requested_host_pid']}"
    if report["status"] == "no_files_struct":
        return f"Process [{identity}]: no FD table (task.files = NULL).\n"
    if not process:
        return f"Process [Host PID {report['requested_host_pid']}]: {safe(report['status'])}.\n"
    found = table.get("file_pointers_observed", 0)
    decoded = table.get("decoded_without_errors", 0)
    lines = [f"Process [{identity}]: [{decoded:,}] of [{found:,}] observed file descriptors decoded without errors",
             f"Table capacity {safe(table.get('capacity'))} | Slots read {table.get('pointer_slots_read', 0):,}"
             f" | Allocation bits set {table.get('marked_open_observed', 0):,}"
             + (" (partial count)" if not table.get("bitmap_count_complete") else "")]
    if table.get("capacity") is None:
        lines[0] = f"Process [{identity}]: FD table unavailable; installed FD count unknown."
    if report["status"] != "ok":
        lines.append("Analysis incomplete; ! marks an unresolved or inconsistent FD. Observed counts may be incomplete.")
    headers = ["FD", "TYPE", "ACCESS", "CLOEXEC", "FLAGS", "FILE OBJECT", "TARGET"]
    rows, notes = [], []
    for row in report["fds"]:
        file = row.get("file") or {}
        flags = file.get("flags")
        if flags is not None:
            flags = [flag for flag in flags if flag != "LARGEFILE"]
        path = file.get("path") or ("(no installed file)" if row["slot_state"] == "reserved_or_transition" else "(unavailable)")
        if file.get("path") and file.get("path_resolution", {}).get("status") != "resolved":
            path = "(partial path) " + path
        rows.append([safe(x) for x in (str(row["fd"]) + ("!" if row["status"] != "ok" else ""),
                     file.get("type"), file.get("access"), {True: "yes", False: "no", None: "?"}[row["close_on_exec"]],
                     ",".join(flags) or "-" if flags is not None else "?", row["file_address"], path)])
        for error in row["errors"] + file.get("errors", []):
            notes.append(f"FD {row['fd']}: {safe(error['field'])}: {safe(error['detail'])}")
    if rows:
        widths = [max(width(header), *(width(row[i]) for row in rows)) for i, header in enumerate(headers[:-1])]

        def aligned(cells):
            return "  ".join([cell + " " * (size - width(cell)) for cell, size in zip(cells[:-1], widths)] + [cells[-1]])

        lines += ["", aligned(headers), "  ".join("-" * size for size in widths + [len(headers[-1])])]
        lines += [aligned(row) for row in rows]
    if report["same_file_object_groups"]:
        lines += ["", "Shared file objects within this FD table:"]
        lines += [f"- FDs {', '.join(map(str, group['fds']))} -> {group['file_address']}"
                  for group in report["same_file_object_groups"]]
    for error in process.get("errors", []) + table.get("errors", []) + report["issues"]:
        notes.append(f"{safe(error.get('field', error.get('stage')))}: {safe(error['detail'])}")
    if notes:
        lines += ["", "Issues:"] + ["- " + note for note in notes]
    lines += ["", "ACCESS: R read / W write / RW both / PATH path reference only; not inode permission bits.",
              "CLOEXEC: descriptor closes on successful exec. Capacity is not the number of open files.",
              "FLAGS omits routine LARGEFILE; JSON retains it and the raw flag value.",
              "FILE OBJECT is a kernel struct file address. Synthetic targets are labels, not filesystem paths.",
              "Scope: FD references and metadata only; contents, socket endpoints and historical activity not examined.",
              "Use --format json for inode metadata, raw flags, file position, traversal issues and byte evidence."]
    if any((row.get("file") or {}).get("path_resolution", {}).get("basis") == "simple_dname" for row in report["fds"]):
        lines.append("Synthetic '(deleted)' suffixes follow simple_dname formatting; this alone does not prove deletion.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, type=Path)
    parser.add_argument("--symbols", required=True, type=Path)
    parser.add_argument("--pid", required=True, type=positive, help="Host process leader PID/TGID")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--output", type=Path, help="New file outside the evidence and symbols; no overwrite")
    parser.add_argument("--cache-dir", type=Path, default=Path(__file__).parent / ".cache")
    parser.add_argument("--max-tasks", type=positive, default=200000)
    parser.add_argument("--max-fds", type=positive, default=1048576, help="Maximum table slots to examine")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, stream=sys.stderr)
    backend = None
    try:
        case_dir, symbols_dir = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
        for writable in (args.cache_dir, args.output):
            if writable is not None:
                resolved = writable.resolve()
                require(not resolved.is_relative_to(case_dir) and not resolved.is_relative_to(symbols_dir),
                        "Cache/output must be outside the evidence and symbol directories")
        if args.output:
            require(not args.output.exists(), "Output already exists")
        case = DumpCase(case_dir)
        backend = FdBackend(case, symbols_dir, args.cache_dir.resolve())
        report = list_process_fds(backend, args.pid, args.max_tasks, args.max_fds)
        report["input"], report["decoder"] = case.provenance(), backend.provenance()
        if case.manifest["status"] != "complete_for_policy":
            backend.issue("collection", f"Capture status: {case.manifest['status']}")
            if report["status"] in ("ok", "no_files_struct"):
                report["status"] = "partial"
        output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_table(report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        else:
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            sys.stdout.write(output)
        return 0 if report["status"] in ("ok", "no_files_struct") else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc, exc_info=args.verbose)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
'''

# ========================================================================
# mapped_file_recovery.py
# ========================================================================
_SOURCES['mapped_file_recovery'] = r'''"""Recover file-backed mappings from all reachable process leaders, without a PID input."""
from __future__ import annotations

import argparse
from contextlib import nullcontext
from collections import Counter
import hashlib
import json
import logging
from pathlib import Path
import re
import struct
import sys
import time

from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require, sha256_file
from _kernel_file_recovery_embedded.linux_backend import LinuxBackend
from _kernel_file_recovery_embedded.process_maps import decode_vma, positive
from _kernel_file_recovery_embedded.file_evidence import inspect_identity

PAGE = 4096
LIMITATIONS = [
    "Only process leaders reachable from init_task.tasks and their reachable VMAs are examined.",
    "Exited/hidden processes, thread-only address spaces, unmapped page cache and stale buffers are outside this route.",
    "Four-level x86-64 paging only; only present PTEs with selected dump bytes are read. Swap is not reconstructed.",
    "Output represents mapped memory. Private COW changes and shared modifications may differ from the disk file.",
    "Different processes are kept separate. Conflicting overlaps are exported as variants, never silently overwritten.",
    "Collection is non-atomic; complete mapped coverage does not prove a single consistent historical disk version.",
    "Missing bytes are not zero-filled. EOF comes from the observed inode size, not the VMA's rounded length.",
    "PID, process name, target path, original file and expected content are not discovery inputs.",
]


def save_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def safe_name(paths):
    name = next((p.rsplit("/", 1)[-1] for p in paths if p), "file.bin")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(". ")[:120]
    return "recovered." + (name or "file.bin")


def missing_ranges(size, intervals):
    cursor, result = 0, []
    for start, end in sorted(intervals):
        require(0 <= start < end <= size and cursor <= start, "Overlapping/out-of-file accepted extents")
        if cursor < start:
            result.append([cursor, start])
        cursor = end
    if cursor < size:
        result.append([cursor, size])
    return result


class PageWalker:
    """Present four-level PTE walker over verified physical bytes, with raw evidence."""
    def __init__(self, case, evidence_stream):
        self.case, self.stream, self.entries = case, evidence_stream, {}

    def entry(self, address):
        if address not in self.entries:
            raw = self.case.read_physical(address, 8)
            value = struct.unpack("<Q", raw)[0]
            identifier = len(self.entries)
            record = {"id": identifier, "physical_address": hex(address), "bytes": 8,
                      "raw_hex": raw.hex(), "physical_spans": self.case.spans(address, 8)}
            self.stream.write(json.dumps(record) + "\n")
            self.entries[address] = (value, identifier)
        return self.entries[address]

    def walk(self, root, virtual):
        require(root % PAGE == 0 and 0 <= virtual < (1 << 47), "Invalid user address or page-table root")
        table, proof = root, []
        for shift in (39, 30, 21, 12):
            entry, identifier = self.entry(table + ((virtual >> shift) & 511) * 8)
            proof.append(identifier)
            require(entry & 1, f"Non-present PTE at level shift {shift}; evidence {identifier}")
            require(shift != 39 or not entry & 128, "Reserved PML4 large-page bit")
            table = entry & 0x000FFFFFFFFFF000
            if shift == 12 or (shift in (30, 21) and entry & 128):
                if shift > 12:
                    require(table & (((1 << shift) - 1) & ~0x1FFF) == 0,
                            "Reserved physical address bits in a large-page PTE")
                physical = (table & ~((1 << shift) - 1)) | (virtual & ((1 << shift) - 1))
                return physical, proof
        raise EvidenceError("Incomplete page-table walk")


def discover_tasks(backend, limit):
    tasks, issues, seen = [], [], set()
    try:
        init = backend.init_task()
        offset = backend.kernel.get_type("task_struct").relative_child_offset("tasks")
        head = backend.norm(init.vol.offset + offset)
        link = int(init.tasks.next)
        while backend.norm(link) != head:
            require(link and backend.norm(link) not in seen, "Broken/cyclic task list")
            require(len(seen) < limit, "Task traversal limit reached")
            seen.add(backend.norm(link))
            task = backend.obj("task_struct", link - offset)
            try:
                pid, tgid = int(task.pid), int(task.tgid)
                require(pid == tgid and pid > 0, "Non-leader or invalid PID in task list")
                tasks.append(task)
            except backend.errors as exc:
                issues.append({"task_address": hex(task.vol.offset), "error": str(exc)})
            link = int(task.tasks.next)
    except backend.errors as exc:
        issues.append({"stage": "task_list", "error": str(exc)})
    return tasks, issues, len(seen)


def inventory(backend, output, max_tasks, max_vmas):
    tasks, issues, task_count = discover_tasks(backend, max_tasks)
    processes, files, vma_total = [], [], 0
    for index, task in enumerate(tasks):
        backend.issues = []
        process = {"task_address": hex(task.vol.offset), "host_pid": int(task.pid),
                   "status": "partial", "evidence": {}, "maps": [], "issues": backend.issues}
        groups = {}
        try:
            for name in ("pid", "tgid", "comm", "mm"):
                process["evidence"][name] = backend.evidence(task.member(name))
            process["comm"] = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
            mm_pointer = int(task.mm)
            process["mm_address"] = hex(mm_pointer)
            if not mm_pointer:
                process["status"] = "no_user_mm"
            else:
                mm = backend.obj("mm_struct", mm_pointer)
                process["map_count"] = int(mm.map_count)
                process["evidence"]["map_count"] = backend.evidence(mm.map_count)
                process["evidence"]["pgd"] = backend.evidence(mm.pgd)
                pgd = int(mm.pgd)
                translations = list(backend.layer.mapping(pgd, 1))
                require(len(translations) == 1 and translations[0][1] == 1, "Missing PGD translation")
                process["page_table_root_physical"] = translations[0][2]
                process["pgd_physical_spans"] = backend.case.spans(translations[0][2], PAGE)
                require(translations[0][2] % PAGE == 0, "Unaligned PGD")
                task_size = int(mm.task_size)
                for vma in backend.iter_vmas(mm, max_vmas):
                    require(vma_total < max_vmas, "Global VMA traversal limit reached")
                    vma_total += 1
                    row = decode_vma(backend, task, mm, vma, task_size)
                    process["maps"].append(row)
                    file = row["file"]
                    if file["status"] == "no_backing_file":
                        continue
                    try:
                        require(not row["errors"], "Unusable VMA metadata")
                        require(file.get("inode_address") is not None and file.get("inode") is not None
                                and file.get("device") is not None, "Unresolved file identity")
                        require(row["file_offset_bytes"] is not None and row["file_offset_bytes"] >= 0,
                                "Unresolved file offset")
                        inode = backend.obj("inode", int(file["inode_address"], 16))
                        mode, size = int(inode.i_mode), int(inode.i_size)
                        require(0 <= size < (1 << 63), "Invalid inode size")
                        row["inode_metadata"] = {"size": size, "mode": mode,
                            "evidence": {name: backend.evidence(inode.member(name))
                                         for name in ("i_size", "i_mode", "i_ino", "i_sb", "i_nlink")}}
                        if mode & 0o170000 != 0o100000:
                            row["recovery_status"] = "not_a_regular_file"
                            continue
                        key = backend.norm(inode.vol.offset)
                        if key not in groups:
                            groups[key] = {"host_pid": process["host_pid"], "task_address": process["task_address"],
                                "mm_address": hex(mm_pointer), "comm": process["comm"],
                                "inode_address": hex(key), "inode": file["inode"], "device": file["device"],
                                "unlinked_inode": file.get("unlinked_inode"), "size": size, "paths": [],
                                "page_table_root_physical": process["page_table_root_physical"], "mappings": []}
                            groups[key]["file_identity"] = inspect_identity(backend, key)
                        group = groups[key]
                        require(group["size"] == size and group["inode"] == file["inode"], "Conflicting inode identity/size")
                        if file.get("path") not in group["paths"] and file.get("path"):
                            group["paths"].append(file["path"])
                        group["mappings"].append(row)
                        row["recovery_status"] = "candidate"
                    except backend.errors as exc:
                        row["recovery_status"] = "metadata_unresolved"
                        row["recovery_error"] = str(exc)
                if len(process["maps"]) != process["map_count"]:
                    backend.issue("vma_count", f"Expected {process['map_count']}, found {len(process['maps'])}")
                process["status"] = "partial" if backend.issues or any(
                    r["status"] != "ok" or r.get("recovery_status") == "metadata_unresolved"
                    for r in process["maps"]) else "ok"
        except backend.errors as exc:
            backend.issue("process", exc, task.vol.offset)
        relative = Path("processes") / f"task-{backend.norm(task.vol.offset):x}.json"
        save_json(output / relative, process)
        processes.append({"host_pid": process["host_pid"], "comm": process.get("comm"),
            "status": process["status"], "map_count": process.get("map_count"),
            "maps_observed": len(process["maps"]), "report": relative.as_posix()})
        for group in groups.values():
            group["process_report"] = relative.as_posix()
            files.append(group)
        if index % 25 == 0:
            print(f"Inventory: {index + 1}/{len(tasks)} process leaders, {vma_total} VMAs", flush=True)
    return processes, files, {"task_nodes": task_count, "vmas_observed": vma_total,
                             "task_walk_issues": issues, "task_walk_completed": not issues}


def export_group(group, blocks, conflicts, output, directory, remaining, *, scan_only=False):
    """Keep uncertain overlaps separate and never produce a sparse file with invented holes."""
    accepted = [(offset, data) for offset, data in sorted(blocks.items()) if offset not in conflicts]
    missing = missing_ranges(group["size"], [(offset, offset + len(data)) for offset, data in accepted])
    required = sum(len(data) for _, data in accepted) + sum(len(data) for variants in conflicts.values() for data in variants)
    group.update(missing_file_ranges=missing, conflict_ranges=[[o, o + len(blocks[o])] for o in sorted(conflicts)],
                 exports=[], recovered_bytes=0, output_bytes=0, complete_file=None)
    if required > remaining:
        group["available_but_not_exported_ranges"] = [[offset, offset + len(data)] for offset, data in accepted]
        group["missing_file_ranges"] = [[0, group["size"]]] if group["size"] else []
        group["status"] = "output_limit"
        return
    runs = []
    for offset, data in accepted:
        if not runs or runs[-1][-1][0] + len(runs[-1][-1][1]) != offset:
            runs.append([])
        runs[-1].append((offset, data))
    complete = group["size"] > 0 and not missing and not conflicts
    for run in runs:
        offset, length = run[0][0], sum(len(data) for _, data in run)
        name = safe_name(group["paths"]) if complete else f"offset-{offset:016x}-length-{length:x}.bin"
        relative = directory / name
        digest = hashlib.sha256()
        with (nullcontext(None) if scan_only else (output / relative).open("xb")) as stream:
            for _, data in run:
                if stream is not None:
                    stream.write(data)
                digest.update(data)
        group["exports"].append({"file_offset": offset, "bytes": length, "sha256": digest.hexdigest(),
                                 "output": relative.as_posix(), "kind": "accepted_extent"})
        group["recovered_bytes"] += length
        if complete:
            group["complete_file"] = relative.as_posix()
    for offset, variants in sorted(conflicts.items()):
        for index, data in enumerate(variants):
            relative = directory / f"conflict-offset-{offset:016x}-variant-{index}.bin"
            if not scan_only:
                (output / relative).write_bytes(data)
            group["exports"].append({"file_offset": offset, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                     "output": relative.as_posix(), "kind": "conflicting_variant"})
    group["output_bytes"] = required
    group["status"] = ("conflicting_mapped_content" if conflicts else "complete_mapped_content" if complete
                       else "partial_mapped_content" if accepted else "empty_observed_inode" if group["size"] == 0
                       else "no_content_recovered")
    group["content_saved"] = not scan_only


def recover_group(group, walker, output, directory, budget, max_file_bytes, *, scan_only=False):
    group.update(pages=[], issues=[])
    blocks, conflicts = {}, {}
    if group["size"] > max_file_bytes:
        export_group(group, blocks, conflicts, output, directory, budget["output_remaining"], scan_only=scan_only)
        group["status"] = "file_size_limit"
        return
    for mapping in group["mappings"]:
        start, end = int(mapping["start"], 16), int(mapping["end"], 16)
        base = mapping["file_offset_bytes"]
        for displacement in range(0, max(0, min(end - start, group["size"] - base)), PAGE):
            offset, virtual = base + displacement, start + displacement
            length = min(PAGE, group["size"] - offset)
            if length > budget["read_remaining"]:
                group["issues"].append({"stage": "payload", "error": "Global examined-byte limit reached"})
                break
            budget["read_remaining"] -= length
            page = {"file_offset": offset, "virtual_address": hex(virtual), "bytes": length,
                    "vma_address": mapping["vma_address"], "status": "unavailable"}
            try:
                physical, trace = walker.walk(group["page_table_root_physical"], virtual)
                page.update(physical_address=hex(physical), pte_evidence=trace,
                            physical_spans=walker.case.spans(physical, length))
                data = walker.case.read_physical(physical, length)
                page.update(status="recovered", sha256=hashlib.sha256(data).hexdigest())
                if offset not in blocks:
                    blocks[offset] = data
                elif blocks[offset] != data:
                    variants = conflicts.setdefault(offset, [blocks[offset]])
                    if data not in variants:
                        variants.append(data)
            except (EvidenceError, OSError) as exc:
                page["error"] = str(exc)
            group["pages"].append(page)
    export_group(group, blocks, conflicts, output, directory, budget["output_remaining"], scan_only=scan_only)
    budget["output_remaining"] -= group["output_bytes"]


def recover_all(backend, output, *, max_tasks=200000, max_vmas=1000000,
                max_file_bytes=256 * 1024**2, max_read_bytes=2 * 1024**3, max_output_bytes=1024**3,
                scan_only=False):
    require(backend.layer.address_mask == (1 << 48) - 1, "Only four-level x86-64 addressing is supported")
    output.mkdir(parents=True, exist_ok=False)
    (output / "processes").mkdir()
    (output / "files").mkdir()
    started = time.monotonic()
    processes, groups, traversal = inventory(backend, output, max_tasks, max_vmas)
    budget = {"read_remaining": max_read_bytes, "output_remaining": max_output_bytes}
    counts, summaries = Counter(), []
    # Generic small-file-first ordering keeps small files reachable under a bounded export budget.
    groups.sort(key=lambda g: (g["size"], g["host_pid"], g["inode_address"]))
    with (output / "pte-evidence.jsonl").open("x", encoding="utf-8") as evidence:
        walker = PageWalker(backend.case, evidence)
        for index, group in enumerate(groups):
            directory = Path("files") / f"file-{index:06d}"
            (output / directory).mkdir()
            recover_group(group, walker, output, directory, budget, max_file_bytes, scan_only=scan_only)
            relative = directory / "report.json"
            save_json(output / relative, group)
            summary = {key: group[key] for key in ("host_pid", "comm", "inode_address", "inode", "device", "paths",
                "unlinked_inode", "size", "status", "recovered_bytes", "output_bytes", "complete_file")}
            summary["report"] = relative.as_posix()
            summary["file_identity"] = group.get("file_identity")
            summaries.append(summary)
            counts[group["status"]] += 1
            counts["recovered_bytes"] += group["recovered_bytes"]
            if index % 100 == 0:
                print(f"Scan: {index + 1}/{len(groups)} process/file instances; {counts['recovered_bytes']} bytes {'available' if scan_only else 'exported'}", flush=True)
        pte_count = len(walker.entries)
    partial = bool(backend.case.manifest["status"] != "complete_for_policy"
                   or traversal["task_walk_issues"] or any(p["status"] == "partial" for p in processes)
                   or any(g["status"] in ("output_limit", "file_size_limit") or g["issues"] for g in groups))
    report = {"schema": 1, "tool": "mapped_file_recovery", "status": "partial_scan" if partial else "scan_completed",
        "input": backend.case.provenance(), "decoder": backend.provenance(), "pid_input": None,
        "mode": "scan_only" if scan_only else "export", "content_saved": not scan_only,
        "target_path_input": None, "original_file_input": None, "traversal": traversal,
        "limits": {"max_tasks": max_tasks, "max_vmas": max_vmas, "max_file_bytes": max_file_bytes,
                   "max_read_bytes": max_read_bytes, "max_output_bytes": max_output_bytes},
        "processes": processes, "process_count": len(processes), "file_instances": len(groups),
        "counts": dict(counts), "examined_bytes": max_read_bytes - budget["read_remaining"],
        "output_bytes": max_output_bytes - budget["output_remaining"], "pte_evidence_records": pte_count,
        "elapsed_seconds": time.monotonic() - started, "limitations": LIMITATIONS,
        "source_sha256": _single_source_hashes()}
    with (output / "files.jsonl").open("x", encoding="utf-8") as stream:
        for row in summaries:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    save_json(output / "report.json", report)
    lines = [f"Status: {report['status']}", f"Process leaders: {len(processes)}", f"VMAs observed: {traversal['vmas_observed']}",
             f"Process/file instances: {len(groups)}", f"Complete mapped files: {counts['complete_mapped_content']}",
             f"Partial mapped files: {counts['partial_mapped_content']}", "", "Status | bytes / size | PID found | path | output"]
    for row in summaries:
        if row["recovered_bytes"] or row["status"] == "conflicting_mapped_content":
            paths = json.dumps(row["paths"], ensure_ascii=False)
            lines.append(f"{row['status']} | {row['recovered_bytes']} / {row['size']} | {row['host_pid']} | {paths} | {row['complete_file'] or row['report']}")
    lines.extend(["", "Limits and interpretation:"] + LIMITATIONS)
    (output / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New output directory")
    parser.add_argument("--cache-dir", type=Path, default=Path(__file__).parent / ".cache")
    for name, default in (("max-tasks", 200000), ("max-vmas", 1000000), ("max-file-bytes", 256 * 1024**2),
                          ("max-read-bytes", 2 * 1024**3), ("max-output-bytes", 1024**3)):
        parser.add_argument("--" + name, type=positive, default=default)
    args = parser.parse_args(argv)
    backend = None
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        case_dir, symbols_dir = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
        for path in (args.output, args.cache_dir):
            require(not path.resolve().is_relative_to(case_dir) and not path.resolve().is_relative_to(symbols_dir),
                    "Output/cache must be outside evidence and symbol directories")
        require(not args.output.exists(), "Output already exists")
        case = DumpCase(case_dir)
        backend = LinuxBackend(case, symbols_dir, args.cache_dir.resolve())
        report = recover_all(backend, args.output.resolve(), **{name: getattr(args, name) for name in
            ("max_tasks", "max_vmas", "max_file_bytes", "max_read_bytes", "max_output_bytes")})
        print(json.dumps({key: report[key] for key in ("status", "process_count", "file_instances", "counts")}, indent=2))
        return 0 if report["status"] == "scan_completed" else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
'''

# ========================================================================
# diagnostics/file_recovery_probe.py
# ========================================================================
_SOURCES['diagnostics.file_recovery_probe'] = r'''"""Bounded PID-independent page-cache recovery using an exact Linux ISF.

Entry: super_blocks -> s_inodes -> inode.i_mapping -> XArray -> folio.
Never uses process/FD enumeration, disk files, expected strings, or hole padding.
Recovered paths are descriptive only; output names use kernel addresses.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import time

from _kernel_file_recovery_embedded.dump_reader import DumpCase, require, sha256_file
from _kernel_file_recovery_embedded.linux_backend import LinuxBackend
from _kernel_file_recovery_embedded.file_evidence import inspect_identity

PAGE = 4096


def gaps(size, intervals):
    """Unknown file ranges, never inferred zero-filled sparse extents."""
    cursor, result = 0, []
    for start, end in sorted(intervals):
        require(0 <= start < end <= size and start >= cursor, "Invalid/overlapping extents")
        if start > cursor:
            result.append([cursor, start])
        cursor = end
    if cursor < size:
        result.append([cursor, size])
    return result


def entry_kind(value):
    if not value:
        return "empty"
    if value & 1:
        return "value"
    if value & 3 == 2:
        if value > 4096:
            return "node"
        return "sibling" if value >> 2 < 63 else "internal"
    return "folio"


def page_physical(pointer, vmemmap, address_mask, struct_page_size):
    # Raw XArray slots are canonical u64; Volatility Pointer values may be
    # normalized. Canonicalizing an already canonical value is not idempotent
    # in this installed layer. Normalize BOTH before taking the difference.
    delta = (pointer & address_mask) - (vmemmap & address_mask)
    require(delta >= 0 and delta % struct_page_size == 0, "Folio outside aligned vmemmap")
    return delta // struct_page_size * PAGE


class Probe:
    def __init__(self, b, output, *, max_pages=2000000, max_recovered_bytes=256*1024*1024, scan_only=False):
        self.scan_only = scan_only
        self.max_pages = max_pages
        self.max_recovered_bytes = max_recovered_bytes
        self.b, self.case, self.output = b, b.case, output
        self.evf = (output / "evidence.jsonl").open("x", encoding="utf-8")
        self.image = self.case.image.open("rb")
        self.evidence_count = 0
        self.evidence_bytes = 0
        self.counters = Counter(recovered_bytes=0)
        self.issues = []
        self.sbs = []
        self.files = []
        self.start = time.monotonic()
        self.last_progress = self.start
        self.vmemmap_obj = b.kernel.object_from_symbol("vmemmap_base")
        self.direct_obj = b.kernel.object_from_symbol("page_offset_base")
        self.vmemmap = int(self.vmemmap_obj)
        self.direct = int(self.direct_obj)
        self.page_size = b.kernel.get_type("page").size
        self.flags = b.enum_choices("pageflags")
        self.constants_evidence = [self.ev(self.vmemmap_obj), self.ev(self.direct_obj)]
        self.offsets = {name: {k: v[0] for k, v in b.kernel.get_type(name).members.items()}
                        for name in ("inode", "folio", "super_block", "xa_node", "address_space")}
        require(self.page_size == 64, "This probe requires the verified 64-byte struct page")
        require(b.kernel.get_type("xa_node").size == 576, "Unsupported XArray layout")

    def physical(self, spans):
        data = bytearray()
        for span in spans:
            require(span["status"] == "selected", "Attempt to read omitted physical bytes")
            self.image.seek(int(span["file_offset"], 16))
            block = self.image.read(span["bytes"])
            require(len(block) == span["bytes"], "Truncated image")
            data.extend(block)
        return bytes(data)

    def ev(self, obj, size=None):
        # Volatility Integer/Pointer objects subclass int: use field storage,
        # not their decoded value, when recording evidence.
        address = obj.vol.offset if hasattr(obj, "vol") else obj
        size = size if size is not None else obj.vol.size
        item = self.b.evidence_at(address, size)
        require("raw_hex" in item and "physical_spans" in item, f"Unavailable evidence: {item}")
        raw = self.physical(item["physical_spans"])
        require(raw.hex() == item["raw_hex"], "Virtual/physical evidence mismatch")
        self.evidence_count += 1
        self.evidence_bytes += size
        item["id"] = self.evidence_count
        self.evf.write(json.dumps(item, separators=(",", ":")) + "\n")
        return self.evidence_count

    def cstring(self, address, limit=128):
        raw = bytearray()
        for i in range(limit):
            byte = self.b.bytes_at(address + i, 1)
            if byte == b"\0":
                return raw.decode("utf-8", "backslashreplace"), self.ev(address, i + 1)
            raw.extend(byte)
        raise ValueError("String not terminated within bound")

    def walk_list(self, head, kind, member, limit, label, *, link_issues=None, direction="next"):
        b = self.b
        require(direction in ("next", "prev"), "Invalid list direction")
        opposite = "prev" if direction == "next" else "next"
        headaddr = b.norm(head.vol.offset)
        self.ev(head)
        current, previous = int(getattr(head, direction)), headaddr
        seen = set()
        offset = b.kernel.get_type(kind).relative_child_offset(member)
        while b.norm(current) != headaddr:
            address = b.norm(current)
            require(address and address not in seen, f"Broken/cyclic {label} list")
            require(len(seen) < limit, f"{label} traversal limit")
            seen.add(address)
            obj = b.obj(kind, address - offset)
            link = getattr(obj, member)
            ev = self.ev(link)
            observed_previous = b.norm(int(getattr(link, opposite)))
            if observed_previous != previous:
                require(link_issues is not None, f"{label} reverse-link mismatch")
                link_issues.append({"stage": label + "_reverse_link", "address": hex(address),
                                    "walk_direction": direction,
                                    "expected_previous": hex(previous), "observed_previous": hex(observed_previous),
                                    "evidence": ev, "continued_forward": True})
            following = int(getattr(link, direction))
            yield obj, ev
            previous, current = address, following
        if b.norm(int(getattr(head, opposite))) != previous:
            require(link_issues is not None, f"{label} closing-link mismatch")
            link_issues.append({"stage": label + "_closing_link", "address": hex(headaddr),
                                "walk_direction": direction,
                                "expected_previous": hex(previous), "observed_previous": hex(b.norm(int(getattr(head, opposite)))),
                                "evidence": self.ev(head)})

    def inode_candidates(self, head, issues, limit=100000):
        """Try the other head link when a live-capture forward chain is broken."""
        seen = set()
        for direction in ("next", "prev"):
            try:
                for ino, ev in self.walk_list(head, "inode", "i_sb_list", limit, "inode",
                                              link_issues=issues, direction=direction):
                    address = self.b.norm(ino.vol.offset)
                    if address in seen:
                        continue
                    require(len(seen) < limit, "inode unique traversal limit")
                    seen.add(address)
                    yield ino, ev
            except Exception as exc:
                issues.append({"stage": "inode_walk", "direction": direction, "error": str(exc)})
            else:
                break

    def inventory(self):
        b = self.b
        head = b.kernel.object_from_symbol("super_blocks")
        self.root = {"symbol": "super_blocks", "address": hex(head.vol.offset), "evidence": self.ev(head)}
        with (self.output / "inodes.jsonl").open("x", encoding="utf-8") as inv:
            try:
                for sb, sb_link in self.walk_list(head, "super_block", "s_list", 2048, "superblock"):
                    sr = {"address": hex(sb.vol.offset), "list_evidence": sb_link, "issues": [], "counts": Counter()}
                    self.sbs.append(sr)
                    try:
                        sr["id"], sr["id_evidence"] = self.cstring(sb.s_id.vol.offset, 32)
                        st = sb.s_type.dereference()
                        sr["type"], sr["type_name_evidence"] = self.cstring(int(st.name), 64)
                        sr["type_evidence"] = self.ev(sb.s_type)
                        sr["root"] = hex(int(sb.s_root))
                        sr["root_evidence"] = self.ev(sb.s_root)
                        sr["device_raw"] = int(sb.s_dev)
                        sr["device_evidence"] = self.ev(sb.s_dev)
                        # A live capture can disagree on reverse links while retaining a
                        # usable forward chain. Keep the discrepancy and still validate
                        # each inode's i_sb, mapping.host and folio ownership separately.
                        for ino, link_ev in self.inode_candidates(sb.s_inodes, sr["issues"]):
                            row = {"inode": hex(ino.vol.offset), "superblock": sr["address"], "list_evidence": link_ev}
                            self.counters["inodes"] += 1
                            sr["counts"]["inodes"] += 1
                            try:
                                require(b.norm(int(ino.i_sb)) == b.norm(sb.vol.offset), "inode.i_sb mismatch")
                                row.update(mode=int(ino.i_mode), inode_number=int(ino.i_ino), size=int(ino.i_size),
                                           nlink=int(ino.i_nlink), mapping=hex(int(ino.i_mapping)))
                                require(0 <= row["size"] <= (1 << 50), "Invalid inode size")
                                if row["mode"] & 0xf000 == 0x8000:
                                    row["file_identity"] = inspect_identity(b, ino.vol.offset)
                                    self.counters["regular_inodes"] += 1
                                    sr["counts"]["regular"] += 1
                                    row["metadata_evidence"] = self.ev(ino.vol.offset, 152)
                                    if int(ino.i_mapping):
                                        mapping = ino.i_mapping.dereference()
                                        row["nrpages"] = int(mapping.nrpages)
                                        row["xa_head"] = hex(int(mapping.i_pages.xa_head))
                                        row["mapping_host"] = hex(int(mapping.host))
                                        if row["nrpages"] or int(mapping.i_pages.xa_head):
                                            row.update(fs_type=sr["type"], fs_id=sr["id"], fs_root=sr["root"],
                                                       mapping_evidence=self.ev(mapping.vol.offset, 112))
                                            self.files.append(row.copy())
                                            sr["counts"]["cache_candidates"] += 1
                            except Exception as exc:
                                row["error"] = str(exc)
                                self.counters["inode_metadata_errors"] += 1
                            inv.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n")
                    except Exception as exc:
                        sr["issues"].append(str(exc))
                    self.progress("inventory")
            except Exception as exc:
                self.issues.append({"stage": "super_blocks", "error": str(exc)})
        self.counters["superblocks"] = len(self.sbs)
        self.counters["cache_candidates"] = len(self.files)
        print(json.dumps({"stage": "inventory_complete", **self.counters}), flush=True)

    def progress(self, stage):
        now = time.monotonic()
        if now - self.last_progress >= 20:
            print(json.dumps({"stage": stage, "elapsed_seconds": round(now-self.start, 1), **self.counters}), flush=True)
            self.last_progress = now

    def tree(self, mapping, record):
        """Yield folio pointer and its XArray index, checking tags and node links."""
        b = self.b
        treeaddr = b.norm(mapping.i_pages.vol.offset)
        stack = [(int(mapping.i_pages.xa_head), 0, None, None, None, 0, record["mapping_evidence"])]
        seen, folios = set(), set()
        while stack:
            value, base, parent_addr, parent_shift, parent_slot, depth, evidence = stack.pop()
            kind = entry_kind(value)
            require(depth <= 12 and len(seen) <= 65536 and len(folios) <= 1000000, "XArray traversal bound")
            if kind in ("empty", "value"):
                record["entry_counts"][kind] += bool(value)
                if kind == "value":
                    record["exceptional_entries"].append({"index": base, "value": hex(value), "evidence": evidence})
                continue
            if kind != "node":
                require(kind == "folio", f"Unsupported root/internal XArray entry {value:#x}")
                require(b.norm(value) not in folios, "Duplicate folio pointer outside sibling encoding")
                folios.add(b.norm(value))
                yield value, base, evidence
                continue
            addr = b.norm(value - 2)
            require(addr not in seen, "Cyclic/duplicate XArray node")
            seen.add(addr)
            node = b.obj("xa_node", addr)
            raw = b.bytes_at(addr, 576)
            ev = self.ev(addr, 576)
            off = self.offsets["xa_node"]
            shift, offset, count = raw[off["shift"]], raw[off["offset"]], raw[off["count"]]
            parent = struct.unpack_from("<Q", raw, off["parent"])[0]
            array = struct.unpack_from("<Q", raw, off["array"])[0]
            require(shift <= 60 and shift % 6 == 0, "Invalid XArray shift")
            require(b.norm(array) == treeaddr, "XArray node.array mismatch")
            if parent_addr is None:
                require(parent == 0, "Root XArray node has parent")
            else:
                require(b.norm(parent) == parent_addr and shift + 6 == parent_shift and offset == parent_slot,
                        "XArray parent/shift/offset mismatch")
            slots = struct.unpack_from("<64Q", raw, off["slots"])
            require(sum(bool(v) for v in slots) == count, "XArray count mismatch")
            for n, item in enumerate(slots):
                if entry_kind(item) == "sibling":
                    target = item >> 2
                    require(target < n and entry_kind(slots[target]) in ("folio", "value"), "Invalid sibling target")
                    record["entry_counts"]["siblings"] += 1
                elif item:
                    stack.append((item, base + (n << shift), addr, shift, n, depth + 1, ev))
            record["entry_counts"]["nodes"] += 1

    def path_hint(self, row):
        b = self.b
        ino = b.obj("inode", int(row["inode"], 16))
        result = {"basis": "first inode dentry alias; filesystem-relative, not a process or host mount path", "evidence": []}
        try:
            result["evidence"].append(self.ev(ino.i_dentry))
            first = int(ino.i_dentry.first)
            if not first:
                result["status"] = "no_dentry_alias"
                return result
            dummy = b.obj("dentry", 0)
            alias_off = dummy.d_u.d_alias.vol.offset
            dent = b.obj("dentry", first - alias_off)
            require(b.norm(int(dent.d_inode)) == b.norm(ino.vol.offset), "Dentry alias inode mismatch")
            parts, seen = [], set()
            for _ in range(128):
                addr = b.norm(dent.vol.offset)
                require(addr not in seen, "Dentry path cycle")
                seen.add(addr)
                require(b.norm(int(dent.d_sb)) == b.norm(int(row["superblock"], 16)), "Dentry superblock mismatch")
                result["evidence"].append(self.ev(dent.vol.offset, 112))
                if addr == b.norm(int(row["fs_root"], 16)):
                    result.update(status="filesystem_root_reached", path="/" + "/".join(reversed(parts)))
                    return result
                length = int(dent.d_name.len)
                require(0 < length <= 255, "Invalid dentry name length")
                nameptr = int(dent.d_name.name)
                name = b.bytes_at(nameptr, length)
                result["evidence"].append(self.ev(nameptr, length))
                require(b"\0" not in name, "NUL inside dentry name")
                parts.append(name.decode("utf-8", "backslashreplace"))
                parent = int(dent.d_parent)
                if b.norm(parent) == addr:
                    result.update(status="disconnected_or_synthetic", path="/".join(reversed(parts)))
                    return result
                dent = b.obj("dentry", parent)
            raise ValueError("Dentry depth bound")
        except Exception as exc:
            result.update(status="partial", error=str(exc))
        return result

    def recover(self, row):
        b = self.b
        record = dict(row, entry_counts=Counter(), exceptional_entries=[], folios=[], issues=[], extents=[])
        record["file_identity"] = row.get("file_identity") or inspect_identity(b, row["inode"])
        ino = b.obj("inode", int(row["inode"], 16))
        mapping = ino.i_mapping.dereference()
        blocks = []
        previous_spans = []
        try:
            require(b.norm(int(mapping.host)) == b.norm(ino.vol.offset), "Mapping owned by a different inode; not followed")
            for ptr, expected_index, tree_ev in self.tree(mapping, record):
                fr = {"folio": hex(ptr), "tree_index": expected_index, "tree_evidence": tree_ev}
                record["folios"].append(fr)
                try:
                    phys = page_physical(ptr, self.vmemmap, b.layer.address_mask, self.page_size)
                    require(self.case.locate(phys) is not None, "Folio PFN outside recorded RAM")
                    f = b.obj("folio", ptr)
                    raw = b.bytes_at(ptr, 64)
                    fr["metadata_evidence"] = self.ev(ptr, 64)
                    off = self.offsets["folio"]
                    flags = int.from_bytes(raw[off["flags"]:off["flags"]+8], "little")
                    owner, index = struct.unpack_from("<QQ", raw, off["mapping"])
                    refcount = struct.unpack_from("<i", raw, off["_refcount"])[0]
                    compound = int.from_bytes(raw[8:16], "little")
                    require(compound & 1 == 0, "XArray points to a tail page")
                    require(b.norm(owner) == b.norm(mapping.vol.offset), "Folio mapping mismatch")
                    require(index == expected_index, "Folio/XArray index mismatch")
                    require(refcount > 0, "Non-positive folio reference count")
                    large = bool(flags & (1 << self.flags["PG_head"]))
                    pages = int(f._nr_pages) if large else 1
                    if large:
                        fr["large_pages_evidence"] = self.ev(f._nr_pages)
                    require(1 <= pages <= 262144 and pages & (pages-1) == 0, "Invalid folio page count")
                    require(index % pages == 0 and phys % (pages*PAGE) == 0, "Folio extent alignment mismatch")
                    fr.update(index=index, pages=pages, physical_address=hex(phys), flags=hex(flags), refcount=refcount,
                              uptodate=bool(flags & (1 << self.flags["PG_uptodate"])),
                              dirty=bool(flags & (1 << self.flags["PG_dirty"])))
                    self.counters["validated_folios"] += 1
                    self.counters["validated_cache_pages"] += pages
                    require(self.max_pages is None or self.counters["validated_cache_pages"] <= self.max_pages, "Global page bound")
                    start = index * PAGE
                    if start >= row["size"]:
                        fr["status"] = "beyond_observed_file_size"
                        continue
                    length = min(pages*PAGE, row["size"]-start)
                    spans = self.case.spans(phys, length)
                    fr["coverage"] = spans
                    fr["file_offset"] = start
                    if not fr["uptodate"]:
                        fr["status"] = "not_uptodate_not_exported"
                        continue
                    fr["status"] = "coverage_checked"
                    offset = start
                    for span in spans:
                        self.counters["bytes_" + span["status"]] += span["bytes"]
                        if span["status"] == "selected":
                            require(self.max_recovered_bytes is None or self.counters["recovered_bytes"] + span["bytes"] <= self.max_recovered_bytes, "Recovery byte bound")
                            data = self.physical([span])
                            pa = int(span["physical_address"], 16)
                            direct_data = b.layer.read(self.direct + pa, span["bytes"], pad=False)
                            require(data == direct_data, "Direct-map/raw LiME payload mismatch")
                            # Record only verified bytes; omitted extents never become zeros.
                            blocks.append((offset, data))
                            previous_spans.append({"file_offset": offset, "bytes": len(data),
                                                   "physical_address": span["physical_address"],
                                                   "dump_file_offset": span["file_offset"],
                                                   "sha256": hashlib.sha256(data).hexdigest(),
                                                   "folio": hex(ptr), "folio_evidence": fr["metadata_evidence"]})
                            self.counters["recovered_bytes"] += len(data)
                        offset += span["bytes"]
                except Exception as exc:
                    fr.update(status="error", error=str(exc))
                    record["issues"].append({"folio": hex(ptr), "error": str(exc)})
        except Exception as exc:
            record["issues"].append({"stage": "page_cache", "error": str(exc)})
        record["observed_pages"] = sum(f.get("pages", 0) for f in record["folios"])
        record["nrpages_match"] = record["observed_pages"] == row["nrpages"]
        if not record["nrpages_match"]:
            record["issues"].append({"stage": "nrpages", "recorded": row["nrpages"], "observed": record["observed_pages"]})
        blocks.sort(key=lambda p: p[0])
        try:
            missing = gaps(row["size"], [(s, s+len(d)) for s,d in blocks])
        except Exception as exc:
            record["issues"].append({"stage": "extents", "error": str(exc)})
            blocks, missing = [], [[0, row["size"]]] if row["size"] else []
        record["missing_file_ranges"] = missing
        record["recovered_bytes"] = sum(len(d) for _,d in blocks)
        record["payload_provenance"] = previous_spans
        record["path_hint"] = self.path_hint(row)
        if blocks:
            folder = self.output / "recovered" / ("inode-" + row["inode"][2:])
            if not self.scan_only:
                folder.mkdir(parents=True)
            merged = []
            for offset, data in blocks:
                if merged and merged[-1][0] + len(merged[-1][1]) == offset:
                    merged[-1][1].extend(data)
                else:
                    merged.append((offset, bytearray(data)))
            for offset, data in merged:
                name = "complete.bin" if not missing and not record["issues"] else f"extent-{offset:016x}-{len(data):x}.bin"
                dest = folder / name
                digest = hashlib.sha256(data).hexdigest()
                if not self.scan_only:
                    with dest.open("xb") as out:
                        out.write(data)
                    require(sha256_file(dest) == digest, "Export verification failed")
                record["extents"].append({"file_offset": offset, "bytes": len(data), "sha256": digest,
                                           "output": str(dest.relative_to(self.output)).replace("\\", "/")})
            record["status"] = "complete_observed_size" if not missing and not record["issues"] else "partial_content"
        else:
            record["status"] = "unresolved" if record["issues"] else "no_content_recovered"
        self.counters[record["status"]] += 1
        record["content_saved"] = not self.scan_only
        self.counters["files_analyzed"] += 1
        target = self.output / "files" / ("inode-" + row["inode"][2:] + ".json")
        target.write_text(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n", encoding="utf-8")
        brief = {k: record[k] for k in ("inode", "inode_number", "superblock", "fs_type", "fs_id", "size", "nlink", "nrpages", "status", "recovered_bytes", "path_hint", "extents")}
        brief["report"] = str(target.relative_to(self.output)).replace("\\", "/")
        brief["issue_count"] = len(record["issues"])
        return brief

    def close(self):
        self.evf.close()
        self.image.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    require(not output.exists(), "Output must be a new directory")
    for protected in (args.case.resolve(), args.symbols.resolve()):
        require(not output.is_relative_to(protected), "Cannot write inside evidence or symbols")
    case = DumpCase(args.case)
    b = LinuxBackend(case, args.symbols, Path(__file__).resolve().parents[1] / ".cache")
    output.mkdir(parents=True)
    (output / "files").mkdir()
    p = Probe(b, output)
    try:
        p.inventory()
        summaries = []
        with (output / "files.jsonl").open("x", encoding="utf-8") as out:
            # Small files first produces early checkable results; no name/content filters.
            for row in sorted(p.files, key=lambda r: (r["nrpages"], r["inode"])):
                summary = p.recover(row)
                summaries.append(summary)
                out.write(json.dumps(summary, ensure_ascii=True, separators=(",", ":")) + "\n")
                out.flush()
                p.progress("recovery")
        p.evf.flush()
        report = {"entry": "global super_blocks -> super_block.s_inodes -> inode.i_mapping -> i_pages XArray -> folio",
                  "process_or_fd_traversal": False, "provenance": case.provenance(), "root": p.root,
                  "summary": dict(p.counters), "superblocks": p.sbs, "issues": p.issues,
                  "address_constants_evidence": p.constants_evidence, "layout_offsets": p.offsets,
                  "evidence_verification": {"items": p.evidence_count, "bytes": p.evidence_bytes, "all_matched": True,
                                            "method": "Every saved raw metadata record compared with direct LiME reads; all exported payload compared through direct-map translation and file SHA256"},
                  "symbol_inputs": [{"path": str(f.resolve()), "sha256": sha256_file(f)} for f in args.symbols.rglob("isf.json")],
                  "source_sha256": _single_source_hashes(),
                  "elapsed_seconds": round(time.monotonic()-p.start, 3),
                  "limits": ["Selective non-atomic " + case.manifest["source"]["kernel_release"] + " x86-64 dump; not broad kernel support",
                             "Global list-reachable inodes only; no freed-object carving or disk reading",
                             "Only regular inode page caches; pseudo-files generated on read are not reconstructed",
                             "Dentry paths are filesystem-relative, not host/container mount paths; first alias only",
                             "No recovered bytes are synthesized; gaps are unknown, not zero-valued sparse holes",
                             "complete_observed_size covers 0..observed i_size only; not proof of disk equality or atomic file version",
                             "No identification of author, reader, deletion time, or execution history",
                             "XArray value entries are recorded, not dereferenced; swap/shadow content is not reconstructed",
                             "Bounds: 2048 superblocks, 100000 inodes per filesystem, 2 million pages, 256 MiB exported bytes"],
                  "references": ["https://github.com/torvalds/linux/blob/v6.18/include/linux/xarray.h",
                                 "https://github.com/torvalds/linux/blob/v6.18/include/linux/mm_types.h",
                                 "https://github.com/torvalds/linux/blob/v6.18/include/linux/mm.h"]}
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2)+"\n", encoding="utf-8")
        lines = ["PID-independent file-content recovery", json.dumps(report["summary"], indent=2), "",
                 "Paths are filesystem-relative. Complete means observed i_size covered, not disk equality.",
                 "Status | recovered / observed bytes | filesystem | inode address | path hint"]
        for row in sorted(summaries, key=lambda r: (-bool(r["recovered_bytes"]), r["status"], r["inode"])):
            hint = row["path_hint"].get("path", "(no resolved alias)").replace("\n", "\\n")
            lines.append(f'{row["status"]} | {row["recovered_bytes"]} / {row["size"]} | {row["fs_type"]} | {row["inode"]} | {hint}')
        (output / "summary.txt").write_text("\n".join(lines)+"\n", encoding="utf-8")
        print(json.dumps({"output": str(output), "summary": report["summary"], "evidence_verification": report["evidence_verification"], "elapsed_seconds": report["elapsed_seconds"]}), flush=True)
    finally:
        p.close()
        b.close()


if __name__ == "__main__":
    main()
'''

# ========================================================================
# diagnostics/salvage_tree_references.py
# ========================================================================
_SOURCES['diagnostics.salvage_tree_references'] = r'''"""Export tentative bytes from already-discovered inode/XArray references.

Folio validation failures are retained prominently.  A full-sized candidate
is not called a recovered original without separate corroboration.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from _kernel_file_recovery_embedded.dump_reader import DumpCase, require, sha256_file
from _kernel_file_recovery_embedded.diagnostics.file_recovery_probe import page_physical, gaps


def tree_extent(folio, inode, evidence, layout):
    """Infer the referenced extent from XArray slots, not mutable folio metadata.

    This preserves a stale tree's extent; it does not validate the present owner
    or contents of the referenced physical pages.
    """
    if folio["tree_evidence"] == inode["mapping_evidence"]:
        require(folio["tree_index"] == 0, "Direct XArray entry has nonzero index")
        return {"pages": 1, "basis": "direct_xarray_entry", "evidence": folio["tree_evidence"]}
    proof = evidence[folio["tree_evidence"]]
    raw = bytes.fromhex(proof["raw_hex"])
    require(len(raw) >= layout["slots"] + 64 * 8, "Truncated XArray node")
    shift = raw[layout["shift"]]
    require(shift % 6 == 0 and shift <= 24, "Unsupported XArray extent shift")
    slots = [int.from_bytes(raw[layout["slots"] + i * 8:layout["slots"] + (i + 1) * 8], "little")
             for i in range(64)]
    head = (folio["tree_index"] >> shift) & 63
    pointer = int(folio["folio"], 16)
    mask = (1 << 48) - 1
    require(pointer != 0 and pointer & 3 == 0, "Non-folio XArray entry")
    require(slots[head] & mask == pointer & mask, "XArray pointer/index mismatch")
    require(sum((s & mask) == (pointer & mask) for s in slots) == 1, "Duplicate folio pointer")
    marker = (head << 2) | 2
    siblings = [i for i, entry in enumerate(slots) if entry == marker]
    count = 1 + len(siblings)
    require(siblings == list(range(head + 1, head + count)), "Noncontiguous XArray siblings")
    require(count & (count - 1) == 0 and head % count == 0, "Unaligned or non-power-of-two XArray extent")
    pages = count << shift
    require(folio["tree_index"] % pages == 0, "File index is not extent-aligned")
    return {"pages": pages, "basis": "xarray_node_and_siblings", "evidence": folio["tree_evidence"],
            "shift": shift, "head_slot": head, "sibling_slots": siblings, "sibling_value": hex(marker)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--inode", action="append", required=True, help="Inode address from the prior global inventory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--use-tree-extent", action="store_true",
                        help="Infer tentative extent lengths from verified XArray sibling entries")
    args = parser.parse_args()
    case = DumpCase(args.case)
    prior = json.loads((args.analysis / "report.json").read_text())
    verification = json.loads((args.analysis / "verification.json").read_text())
    require(prior["process_or_fd_traversal"] is False and prior["provenance"]["lime_sha256"] == case.manifest["lime_sha256"],
            "Require the same dump's PID-free global inventory")
    require(verification["status"] == "passed" and verification["report_sha256"] == sha256_file(args.analysis / "report.json"),
            "Prior inventory verification is missing")
    selected = []
    wanted = {int(value, 16) for value in args.inode}
    for line in (args.analysis / "files.jsonl").open():
        brief = json.loads(line)
        if int(brief["inode"], 16) in wanted:
            selected.append(json.loads((args.analysis / brief["report"]).read_text()))
    require(len(selected) == len(wanted), "Missing or ambiguous inode selection")
    needed = {1, 2}
    for row in selected:
        for key in ("list_evidence", "metadata_evidence", "mapping_evidence"):
            needed.add(row[key])
        needed.update(row["path_hint"].get("evidence", []))
        for folio in row["folios"]:
            needed.update(folio[k] for k in ("tree_evidence", "metadata_evidence") if k in folio)
    evidence = {}
    for line in (args.analysis / "evidence.jsonl").open():
        row = json.loads(line)
        if row["id"] in needed:
            evidence[row["id"]] = row
    require(len(evidence) == len(needed), "Missing metadata evidence")
    for item in evidence.values():
        raw = b"".join(case.read_physical(int(span["physical_address"], 16), span["bytes"]) for span in item["physical_spans"])
        require(len(raw) == item["bytes"] and raw.hex() == item["raw_hex"], "Metadata differs from saved dump")
        for span in item["physical_spans"]:
            require(case.spans(int(span["physical_address"], 16), span["bytes"]) == [span], "Wrong metadata LiME offset")
    vmemmap = int.from_bytes(bytes.fromhex(evidence[1]["raw_hex"]), "little")
    require(not args.output.resolve().is_relative_to(case.directory), "Output must be outside the dump")
    args.output.mkdir(parents=True, exist_ok=False)
    result = {"input": case.provenance(), "pid_or_original_input": False,
        "use_tree_extent": args.use_tree_extent,
        "selection": "Previously discovered inode addresses; not a PID or content signature.",
        "prior_report_sha256": sha256_file(args.analysis / "report.json"),
        "metadata_evidence": evidence, "files": [],
        "limitations": ["Tentative XArray references may point to reused or changed physical pages.",
            "Folio ownership/index/tail failures are not waived; candidates remain explicitly unverified.",
            "No missing bytes are padded or copied from an original file."]}
    for original in selected:
        folder = args.output / ("inode-" + original["inode"][2:])
        folder.mkdir()
        blocks, pages = {}, []
        for folio in original["folios"]:
            start = folio["tree_index"] * 4096
            if start >= original["size"]:
                continue
            inferred = tree_extent(folio, original, evidence, prior["layout_offsets"]["xa_node"]) if args.use_tree_extent else None
            count = inferred["pages"] if inferred else folio.get("pages", 1)
            if inferred and "pages" in folio:
                require(count == folio["pages"], "Validated folio and XArray extent disagree")
            length = min(count * 4096, original["size"] - start)
            require(0 < length <= 1024 * 1024 * 1024, "Reference size bound")
            physical = page_physical(int(folio["folio"], 16), vmemmap, (1 << 48) - 1, 64)
            require(physical % (count * 4096) == 0, "Referenced physical extent is unaligned")
            row = {"file_offset": start, "bytes": length, "folio": folio["folio"],
                "physical_address": hex(physical), "original_validation": folio,
                "tree_extent": inferred,
                "coverage": case.spans(physical, length), "accepted_chunks": []}
            offset = start
            for span in row["coverage"]:
                if span["status"] == "selected":
                    data = case.read_physical(int(span["physical_address"], 16), span["bytes"])
                    require(offset not in blocks, "Duplicate candidate offset")
                    blocks[offset] = data
                    row["accepted_chunks"].append({"file_offset": offset, "bytes": len(data),
                        "physical_span": span, "sha256": hashlib.sha256(data).hexdigest()})
                offset += span["bytes"]
            pages.append(row)
        missing = gaps(original["size"], [(start, start + len(data)) for start, data in blocks.items()])
        runs = []
        for start, data in sorted(blocks.items()):
            if runs and runs[-1][0] + len(runs[-1][1]) == start:
                runs[-1][1].extend(data)
            else:
                runs.append((start, bytearray(data)))
        row = {"inode": original["inode"], "inode_number": original["inode_number"], "size": original["size"],
            "path_hint": original["path_hint"], "previous_status": original["status"],
            "previous_issues": original["issues"], "pages": pages, "missing_ranges": missing, "exports": [],
            "status": "unverified_full_size_candidate" if not missing else "unverified_partial_candidates"}
        for start, data in runs:
            name = "unverified-full-size-candidate.bin" if not missing else f"unverified-offset-{start}-length-{len(data)}.bin"
            output = folder / name
            output.write_bytes(data)
            row["exports"].append({"file_offset": start, "bytes": len(data), "sha256": sha256_file(output),
                                   "output": str(output.relative_to(args.output)).replace("\\", "/")})
        result["files"].append(row)
    (args.output / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps([{k: row[k] for k in ("inode", "size", "status", "missing_ranges", "exports")}
                      for row in result["files"]], indent=2))


if __name__ == "__main__":
    main()
'''

# ========================================================================
# recover_files.py
# ========================================================================
_SOURCES['recover_files'] = r'''"""List reachable regular-file content from a KernelDump case, then save selected IDs.

Page cache, per-process mapped views, and unverified stale XArray references stay
separate. Complete coverage is not proof of a historical disk version.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import nullcontext
import hashlib
import html
import json
from pathlib import Path
import sys
import time

from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require, sha256_file
from _kernel_file_recovery_embedded.linux_backend import LinuxBackend
from _kernel_file_recovery_embedded.diagnostics.file_recovery_probe import Probe, page_physical, gaps
from _kernel_file_recovery_embedded.diagnostics.salvage_tree_references import tree_extent
from _kernel_file_recovery_embedded.mapped_file_recovery import recover_all as recover_mappings, safe_name, save_json

LIMITATIONS = [
    "Only files reachable through global inode lists or reachable process-leader VMAs are discovered.",
    "No file type, system path, PID, process name or content signature filter is applied.",
    "Unlinked and path-unresolved files are retained. Names are hints, not file identities.",
    "Missing, omitted, swapped-out and overwritten bytes cannot be recreated; no zero padding.",
    "Process views, page cache and stale references are never merged into an asserted original.",
    "Candidates may contain reused physical pages and are not verified file recovery.",
    "Complete means coverage of observed size, not disk equality or a consistent atomic version.",
    "Exact Linux ISF required; existing x86-64, four-level paging and XArray layout restrictions apply.",
    "Freed-object carving, disconnected inode discovery and anonymous user-buffer carving are not implemented.",
    "Traversal corruption/bounds and route failures are reported; scan_completed does not mean all disk files exist in RAM.",
]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def rows(path):
    if path.exists():
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                yield json.loads(line)


def export_candidates(case, record, evidence, layout, vmemmap, mask, page_size, output, *, scan_only=False):
    """Export tree-referenced bytes in streaming runs, retaining all validation failures."""
    result = {"inode_address": record["inode"], "inode_number": record["inode_number"],
              "size": record["size"], "path_hint": record["path_hint"],
              "prior_status": record["status"], "prior_issues": record["issues"],
              "pages": [], "issues": [], "exports": [], "recovered_bytes": 0,
              "complete_file": None, "confidence": "unverified_tree_reference"}
    result["file_identity"] = record.get("file_identity")
    chunks = []
    for folio in record["folios"]:
        page = {"original_validation": folio}
        result["pages"].append(page)
        try:
            start = folio["tree_index"] * 4096
            if start >= record["size"]:
                continue
            extent = tree_extent(folio, record, evidence, layout)
            count = extent["pages"]
            if "pages" in folio:
                require(count == folio["pages"], "Folio/XArray extent length disagreement")
            physical = page_physical(int(folio["folio"], 16), vmemmap, mask, page_size)
            require(physical % (count * 4096) == 0, "Unaligned tree-referenced extent")
            length = min(count * 4096, record["size"] - start)
            coverage = case.spans(physical, length)
            page.update(tree_extent=extent, physical_address=hex(physical), coverage=coverage)
            offset = start
            for span in coverage:
                if span["status"] == "selected":
                    chunks.append({"file_offset": offset, "bytes": span["bytes"], "physical_span": span})
                offset += span["bytes"]
        except (EvidenceError, ValueError, KeyError, OSError) as exc:
            page["error"] = str(exc)
            result["issues"].append(str(exc))
    chunks.sort(key=lambda c: c["file_offset"])
    try:
        missing = gaps(record["size"], [(c["file_offset"], c["file_offset"] + c["bytes"]) for c in chunks])
    except EvidenceError as exc:
        # Keep the original references, but do not silently choose overlapping content.
        result["issues"].append(str(exc))
        chunks, missing = [], [[0, record["size"]]] if record["size"] else []
    result["missing_file_ranges"] = missing
    runs = []
    for chunk in chunks:
        if not runs or runs[-1][-1]["file_offset"] + runs[-1][-1]["bytes"] != chunk["file_offset"]:
            runs.append([])
        runs[-1].append(chunk)
    output.mkdir(parents=True, exist_ok=False)
    full = bool(chunks) and not missing and not result["issues"]
    for run in runs:
        offset, length = run[0]["file_offset"], sum(c["bytes"] for c in run)
        name = ("unverified-" + safe_name([record["path_hint"].get("path", "")])) if full else f"unverified-offset-{offset}-length-{length}.bin"
        digest = hashlib.sha256()
        with (nullcontext(None) if scan_only else (output / name).open("xb")) as stream:
            for chunk in run:
                span = chunk["physical_span"]
                pa = int(span["physical_address"], 16)
                for displacement in range(0, chunk["bytes"], 1024 * 1024):
                    data = case.read_physical(pa + displacement, min(1024 * 1024, chunk["bytes"] - displacement))
                    if stream is not None:
                        stream.write(data)
                    digest.update(data)
        if not scan_only:
            require(sha256_file(output / name) == digest.hexdigest(), "Candidate export hash mismatch")
        result["exports"].append({"file_offset": offset, "bytes": length, "sha256": digest.hexdigest(),
                                  "output": name, "source_chunks": run})
        result["recovered_bytes"] += length
    result["status"] = ("unverified_full_size_candidate" if full else "unverified_partial_candidate"
                        if chunks else "no_candidate_bytes")
    result["content_saved"] = not scan_only
    save_json(output / "report.json", result)
    return result


class RecoveryProbe(Probe):
    """Capture only the current file's XArray proofs for automatic candidate export."""
    def __init__(self, backend, output, candidates, *, scan_only=False):
        self.tree_proofs = {}
        self.candidate_output = candidates
        super().__init__(backend, output, max_pages=None, max_recovered_bytes=None, scan_only=scan_only)

    def ev(self, obj, size=None):
        identifier = super().ev(obj, size)
        if size == 576:
            address = obj.vol.offset if hasattr(obj, "vol") else obj
            self.tree_proofs[identifier] = {"raw_hex": self.b.bytes_at(address, size).hex()}
        return identifier

    def recover(self, row):
        self.tree_proofs.clear()
        brief = super().recover(row)
        record = read_json(self.output / brief["report"])
        # Missing capture bytes alone cannot be recovered by retrying another label.
        rejected = any(f.get("status") in ("error", "not_uptodate_not_exported") for f in record["folios"])
        if rejected and record["status"] != "complete_observed_size":
            folder = self.candidate_output / ("inode-" + row["inode"][2:])
            export_candidates(self.case, record, self.tree_proofs, self.offsets["xa_node"],
                              self.vmemmap, self.b.layer.address_mask, self.page_size, folder, scan_only=self.scan_only)
        return brief


def page_cache_route(backend, output, candidates, *, scan_only=False):
    output.mkdir()
    (output / "files").mkdir()
    probe = RecoveryProbe(backend, output, candidates, scan_only=scan_only)
    try:
        probe.inventory()
        with (output / "files.jsonl").open("x", encoding="utf-8") as stream:
            for row in sorted(probe.files, key=lambda r: (r["nrpages"], r["inode"])):
                brief = probe.recover(row)
                stream.write(json.dumps(brief, ensure_ascii=True) + "\n")
                stream.flush()
                probe.progress("recovery")
        partial = (probe.issues or any(sb["issues"] for sb in probe.sbs)
                   or probe.counters["inode_metadata_errors"] or probe.counters["unresolved"]
                   or any(r["issue_count"] for r in rows(output / "files.jsonl")))
        report = {"status": "partial_scan" if partial else "scan_completed", "provenance": backend.case.provenance(),
                  "summary": dict(probe.counters), "root": probe.root, "superblocks": probe.sbs,
                  "issues": probe.issues, "layout_offsets": probe.offsets,
                  "address_constants_evidence": probe.constants_evidence,
                  "process_or_fd_traversal": False,
                  "evidence_verification": {"items": probe.evidence_count, "bytes": probe.evidence_bytes, "all_matched": True},
                  "content_limits": None, "limits": LIMITATIONS, "content_saved": not scan_only}
        save_json(output / "report.json", report)
        return report
    finally:
        probe.close()


def build_catalog(output, *, scan_only=False):
    """Keep every view separate. Identical paths/content do not establish object identity."""
    catalog = []
    seen = set()
    for brief in rows(output / "page-cache" / "files.jsonl"):
        report_path = Path("page-cache") / brief["report"]
        r = read_json(output / report_path)
        seen.add(r["inode"])
        catalog.append({"route": "page_cache", "inode_address": r["inode"], "inode_number": r["inode_number"],
                        "superblock": r["superblock"], "paths": [r["path_hint"].get("path")] if r["path_hint"].get("path") else [],
                        "path_basis": r["path_hint"]["basis"], "size": r["size"], "status": r["status"],
                        "recovered_bytes": r["recovered_bytes"], "missing_file_ranges": r["missing_file_ranges"],
                        "unlinked_inode": r["nlink"] == 0, "report": report_path.as_posix(),
                        "file_identity": r.get("file_identity"), "mapping_address": r.get("mapping"),
                        "metadata_issue_count": len(r.get("issues", [])),
                        "exports": [dict(e, output=(Path("page-cache") / e["output"]).as_posix()) for e in r["extents"]]})
    # Preserve regular-file metadata even when no cached pages were retained.
    for r in rows(output / "page-cache" / "inodes.jsonl"):
        if r["inode"] in seen or r.get("mode", 0) & 0o170000 != 0o100000:
            continue
        catalog.append({"route": "inode_metadata", "inode_address": r["inode"], "inode_number": r.get("inode_number"),
                        "superblock": r["superblock"], "paths": [], "size": r.get("size"),
                        "status": "metadata_unresolved" if r.get("error") else "no_cached_content",
                        "recovered_bytes": 0, "exports": [], "metadata": r,
                        "file_identity": r.get("file_identity"),
                        "report": "page-cache/inodes.jsonl"})
    for r in rows(output / "mapped" / "files.jsonl"):
        path = Path("mapped") / r["report"]
        detail = read_json(output / path)
        catalog.append(dict(r, route="process_mapping", report=path.as_posix(),
                            missing_file_ranges=detail["missing_file_ranges"],
                            complete_file=(Path("mapped") / r["complete_file"]).as_posix() if r["complete_file"] else None,
                            exports=[dict(e, output=(Path("mapped") / e["output"]).as_posix()) for e in detail["exports"]]))
    for path in sorted((output / "candidates").glob("*/report.json")):
        r = read_json(path)
        folder = path.parent.relative_to(output)
        catalog.append({k: r[k] for k in ("inode_address", "inode_number", "size", "status", "recovered_bytes", "missing_file_ranges")}
                       | {"route": "unverified_candidate", "paths": [r["path_hint"].get("path")] if r["path_hint"].get("path") else [],
                          "report": path.relative_to(output).as_posix(),
                          "file_identity": r.get("file_identity"),
                          "exports": [dict(e, output=(folder / e["output"]).as_posix()) for e in r["exports"]]})
    if scan_only:
        from _kernel_file_recovery_embedded.file_selection import availability_row, assign_selection_ids, write_listing
        catalog = [availability_row(row, index) for index, row in enumerate(catalog)]
        assign_selection_ids(catalog)
        counts = Counter(views=len(catalog), views_with_available_content=sum(bool(r["save_plan"]) for r in catalog),
                         payload_files_written=0, payload_bytes_written=0)
        with (output / "files.jsonl").open("x", encoding="utf-8") as stream:
            for row in catalog:
                counts[row["status"]] += 1
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        write_listing(output / "index.html", catalog)
        return dict(counts)
    counts = Counter()
    with (output / "files.jsonl").open("x", encoding="utf-8") as stream:
        for index, r in enumerate(catalog):
            r["id"] = f"view-{index:06d}"
            stream.write(json.dumps(r, ensure_ascii=False) + "\n")
            counts[r["status"]] += 1
            counts["views"] += 1
            if r["exports"]:
                counts["views_with_exports"] += 1
                counts["export_files"] += len(r["exports"])
                key = "candidate_output_bytes" if r["route"] == "unverified_candidate" else "validated_route_output_bytes"
                counts[key] += sum(e["bytes"] for e in r["exports"])
    # Static escaped HTML, with generated relative links only. No recovered file is executed.
    with (output / "index.html").open("x", encoding="utf-8") as stream:
        stream.write('<!doctype html><meta charset="utf-8"><title>파일 복구 결과</title><style>body{font:14px sans-serif;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:8px;text-align:left}td{overflow-wrap:anywhere}</style>')
        stream.write('<h1>파일 복구 결과</h1><p>각 행은 복구 경로별 파일 관측입니다. 같은 파일의 여러 프로세스 사본이 포함될 수 있습니다. unverified 후보는 검증된 복구본이 아닙니다. 누락 구간을 채우지 않았습니다.</p><p><a href="report.json">전체 보고서</a> | <a href="files.jsonl">전체 목록</a></p><table><tr><th>상태</th><th>경로와 식별자</th><th>확보 / 관측 크기</th><th>파일 내려받기</th><th>근거</th></tr>')
        for r in catalog:
            if not r["exports"]:
                continue
            links = ' '.join(f'<a download href="{html.escape(e["output"], quote=True)}">{e["file_offset"]}부터 {e["bytes"]}바이트</a>' for e in r["exports"])
            stream.write(f'<tr><td>{html.escape(r["status"])}</td><td>{html.escape(json.dumps(r["paths"], ensure_ascii=False))}<br>{r["id"]} {html.escape(r["route"])}</td><td>{r["recovered_bytes"]} / {r["size"]}</td><td>{links}</td><td><a href="{html.escape(r["report"], quote=True)}">상세</a></td></tr>')
        stream.write('</table>')
    return dict(counts)


def run(backend, output, *, scan_only=True):
    require(backend.layer.address_mask == (1 << 48) - 1, "Only four-level x86-64 addressing supported")
    output.mkdir(parents=True, exist_ok=False)
    (output / "candidates").mkdir()
    started = time.monotonic()
    routes = {}
    for name, action in (
        ("page_cache", lambda: page_cache_route(backend, output / "page-cache", output / "candidates", scan_only=scan_only)),
        ("process_mapping", lambda: recover_mappings(backend, output / "mapped", max_file_bytes=sys.maxsize,
                                                     max_read_bytes=sys.maxsize, max_output_bytes=sys.maxsize, scan_only=scan_only)),
    ):
        print(f"Starting {name}", flush=True)
        try:
            route = action()
            routes[name] = {"status": route["status"], "report": "page-cache/report.json" if name == "page_cache" else "mapped/report.json"}
        except Exception as exc:
            # A broken route must not prevent the other route from saving evidence.
            routes[name] = {"status": "failed", "error": str(exc), "error_type": type(exc).__name__}
            print(json.dumps(routes[name]), flush=True)
        save_json(output / (name + "-status.json"), routes[name])
    counts = build_catalog(output, scan_only=scan_only)
    report = {"schema": 1, "tool": "recover_files", "input": backend.case.provenance(),
              "decoder": backend.provenance(), "routes": routes, "counts": counts,
              "status": "partial_scan" if any(r["status"] != "scan_completed" for r in routes.values())
                        or backend.case.manifest["status"] != "complete_for_policy" else "scan_completed",
              "pid_input": None, "path_input": None, "filters": [], "content_byte_limits": None,
              "mode": "scan_only" if scan_only else "export", "content_saved": not scan_only,
              "elapsed_seconds": time.monotonic() - started, "limitations": LIMITATIONS,
              "source_sha256": _single_source_hashes()}
    save_json(output / "report.json", report)
    (output / "summary.txt").write_text("파일 복구 결과\n" + json.dumps({k: report[k] for k in ("status", "counts", "routes")}, ensure_ascii=False, indent=2)
                                       + "\n\n" + "\n".join(LIMITATIONS) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    from _kernel_file_recovery_embedded.file_selection import cli
    return cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
'''

# ========================================================================
# file_selection.py
# ========================================================================
_SOURCES['file_selection'] = r'''"""List recoverable content first; read and save payload only on explicit selection."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import html
import json
from pathlib import Path
import re
import sys

from _kernel_file_recovery_embedded.dump_reader import DumpCase, EvidenceError, require, sha256_file
from _kernel_file_recovery_embedded.file_evidence import identity_from_row, classify_content

STATUS = {
    "complete_observed_size": "complete_available", "complete_mapped_content": "complete_available",
    "partial_content": "partial_available", "partial_mapped_content": "partial_available",
    "conflicting_mapped_content": "conflicting_available",
    "unverified_full_size_candidate": "unverified_full_size_available",
    "unverified_partial_candidate": "unverified_partial_available",
}
LABELS = {"complete_available": "전체 가능", "partial_available": "부분 가능",
          "unverified_fragments_available": "미검증 조각",
          "size_unknown_available": "크기 미확인",
          "conflicting_available": "내용 충돌", "unverified_full_size_available": "미검증 전체 후보",
          "unverified_partial_available": "미검증 부분 후보"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def contained(root, relative):
    path = (root / relative).resolve()
    require(path.is_relative_to(root.resolve()), "Report path escaped scan directory")
    return path


def availability_row(row, index):
    result = dict(row)
    plans = result.pop("save_plan", None)
    if plans is None:
        plans = result.pop("exports", [])
    intervals = sorted((p["file_offset"], p["file_offset"] + p["bytes"]) for p in plans)
    covered, end = 0, 0
    for start, stop in intervals:
        covered += max(0, stop - max(start, end))
        end = max(end, stop)
    result.update(id=row.get("id", f"view-{index:06d}"), status=STATUS.get(row["status"], row["status"]),
                  available_bytes=covered, planned_output_bytes=sum(p["bytes"] for p in plans),
                  recovered_bytes=0, output_bytes=0, content_saved=False, complete_file=None,
                  save_plan=plans, exports=[])
    result["content_classification"] = classify_content(row.get("size"), intervals,
        ownership_verified=row.get("route") != "unverified_candidate",
        metadata_conflict=bool(row.get("content_metadata_conflict")) or row.get("content_classification") == "unverified_fragments",
        content_conflict=row["status"] in ("conflicting_mapped_content", "conflicting_available"))
    if result["content_classification"] == "unverified_fragments" and row.get("route") != "unverified_candidate":
        result["source_recovery_status"] = row.get("source_recovery_status", row["status"])
        result["status"] = "unverified_fragments_available"
    elif result["content_classification"] == "size_unknown" and plans:
        result["status"] = "size_unknown_available"
    result.setdefault("process_links", [])
    result.setdefault("process_link_status", "not_assessed")
    return result


def load_catalog(root):
    # Legacy export catalogs can be browsed without reading their saved payloads.
    image = read_json(root / "report.json")["input"]["lime_sha256"]
    with (root / "files.jsonl").open(encoding="utf-8") as stream:
        catalog = [availability_row(json.loads(line), i) for i, line in enumerate(stream)]
    for row in catalog:
        row["file_identity"] = row.get("file_identity") or identity_from_row(row, image)
    assign_selection_ids(catalog)
    return catalog


def assign_selection_ids(catalog):
    """Short catalog-local IDs stay fixed when paging or filtering the loaded list."""
    number = 0
    for index, row in enumerate(catalog):
        row.setdefault("record_id", row["id"])
        if row["save_plan"]:
            number += 1
            row["id"] = str(number)
        else:
            row["id"] = f"metadata-{index}"


def original_basename(row):
    paths = row.get("paths") or []
    name = paths[0].replace("\\", "/").rsplit("/", 1)[-1] if paths else "recovered.bin"
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).rstrip(" .")
    if name in ("", ".", ".."):
        name = "recovered.bin"
    if re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])", name.split(".")[0].rstrip()):
        name = "recovered-" + name
    suffix = Path(name).suffix[:20]
    return name if len(name) <= 140 else name[:120] + suffix


def write_listing(path, catalog):
    with path.open("x", encoding="utf-8") as out:
        out.write('<!doctype html><meta charset="utf-8"><title>복구 가능한 파일</title><style>body{font:14px sans-serif;margin:24px}td,th{padding:8px;border:1px solid #ccc;text-align:left}table{border-collapse:collapse}</style><h1>복구 가능한 파일</h1><p>본문은 아직 저장하지 않았습니다. PowerShell 목록에서 ID를 선택하여 save 명령을 입력할 때만 저장합니다. 미검증 후보는 정상 복구본이 아닙니다.</p><table><tr><th>ID</th><th>상태</th><th>가능 / 관측 크기</th><th>경로</th></tr>')
        for row in catalog:
            if row["save_plan"]:
                out.write(f'<tr><td>{html.escape(row["id"])}</td><td>{html.escape(LABELS.get(row["status"], row["status"]))}</td><td>{row["available_bytes"]} / {row["size"]}</td><td>{html.escape(json.dumps(row.get("paths", []), ensure_ascii=False))}</td></tr>')
        out.write('</table>')


def source_plans(root, row):
    """Reconstruct physical source ranges from metadata, never from prior payload files."""
    detail = read_json(contained(root, row["report"]))
    if row["route"] == "page_cache":
        sources = detail["payload_provenance"]
    elif row["route"] == "process_mapping":
        sources = [p for p in detail["pages"] if p["status"] == "recovered"]
    elif row["route"] == "unverified_candidate":
        sources = []
    else:
        raise EvidenceError("This item has no recoverable content")
    by_offset = defaultdict(list)
    for source in sources:
        by_offset[source["file_offset"]].append(source)
    plans = []
    for export in row["save_plan"]:
        start, end = export["file_offset"], export["file_offset"] + export["bytes"]
        require(0 <= start < end and (row["size"] is None or end <= row["size"]), "Invalid file extent")
        require(re.fullmatch(r"[0-9a-f]{64}", export["sha256"]) is not None, "Invalid planned digest")
        if row["route"] == "unverified_candidate":
            chunks = [dict(c, physical_address=c["physical_span"]["physical_address"])
                      for c in export["source_chunks"]]
        else:
            chunks, cursor = [], start
            while cursor < end:
                choices = by_offset.get(cursor, [])
                if export.get("kind") == "conflicting_variant":
                    choices = [p for p in choices if p["sha256"] == export["sha256"] and p["bytes"] == export["bytes"]]
                else:
                    require(len({p["sha256"] for p in choices}) <= 1, "Ambiguous source content in an accepted extent")
                require(bool(choices), "Missing physical source for planned extent")
                chunk = choices[0]
                require(0 < chunk["bytes"] <= end - cursor, "Invalid source length")
                chunks.append(chunk)
                cursor += chunk["bytes"]
        cursor = start
        for chunk in chunks:
            require(chunk["file_offset"] == cursor and 0 < chunk["bytes"] <= end - cursor, "Source gap or overlap")
            cursor += chunk["bytes"]
        require(cursor == end, "Incomplete source coverage")
        name = Path(export["output"]).name
        require(re.fullmatch(r"[A-Za-z0-9._-]+", name) is not None and name not in (".", ".."), "Unsafe output filename")
        filename = "saved-" + name
        if row["content_classification"] == "full_observed_size" and len(row["save_plan"]) == 1:
            filename = original_basename(row)
        plans.append(dict(export, filename=filename, source_chunks=chunks))
    require(len({p["filename"] for p in plans}) == len(plans), "Conflicting output filenames")
    return plans


def save_selected(case, root, ids, destination):
    """Only called after an explicit save command. Return a receipt for selected IDs."""
    from _kernel_file_recovery_embedded.mapped_file_recovery import save_json
    root, destination = root.resolve(), destination.resolve()
    report = read_json(root / "report.json")
    for key in ("lime_sha256", "manifest_sha256", "ranges_sha256"):
        require(report["input"][key] == case.provenance()[key], "Scan belongs to a different dump")
    require(not destination.exists(), "Choose a new save directory")
    require(not destination.is_relative_to(case.directory) and not destination.is_relative_to(root),
            "Save outside the evidence and scan directories")
    catalog = {r["id"]: r for r in load_catalog(root)}
    ids = list(dict.fromkeys(ids))
    require(bool(ids), "Select at least one file ID")
    require(all(i in catalog and re.fullmatch(r"[1-9]\d*", i) for i in ids), "Unknown file ID")
    selected = []
    for identifier in ids:
        row = catalog[identifier]
        require(bool(row["save_plan"]), f"No recoverable bytes for {identifier}")
        selected.append((row, source_plans(root, row)))
    # Validate all requested IDs and source plans before creating any output.
    destination.mkdir(parents=True, exist_ok=False)
    receipt = {"status": "saving", "input": case.provenance(), "scan": str(root), "selected_ids": ids,
               "catalog_sha256": sha256_file(root / "files.jsonl"), "files": [],
               "meaning": "Selected captured content only; candidates remain unverified and holes remain unknown."}
    try:
        with case.image.open("rb") as image:
            for row, plans in selected:
                folder = destination / row["id"]
                folder.mkdir()
                saved = {"id": row["id"], "record_id": row["record_id"], "status": row["status"], "route": row["route"],
                         "file_identity": row.get("file_identity"), "content_classification": row.get("content_classification"),
                         "process_links": row.get("process_links", []),
                         "paths": row.get("paths", []), "size": row["size"],
                         "missing_file_ranges": row.get("missing_file_ranges"), "exports": []}
                receipt["files"].append(saved)
                for plan in plans:
                    target = folder / plan["filename"]
                    temporary = target.with_name(target.name + ".partial")
                    digest = hashlib.sha256()
                    with temporary.open("xb") as stream:
                        for chunk in plan["source_chunks"]:
                            chunk_digest = hashlib.sha256()
                            pa = int(chunk["physical_address"], 16)
                            for displacement in range(0, chunk["bytes"], 1024 * 1024):
                                length = min(1024 * 1024, chunk["bytes"] - displacement)
                                for span in case.spans(pa + displacement, length):
                                    require(span["status"] == "selected", "Requested bytes were not captured")
                                    image.seek(int(span["file_offset"], 16))
                                    data = image.read(span["bytes"])
                                    require(len(data) == span["bytes"], "Input was truncated")
                                    stream.write(data)
                                    digest.update(data)
                                    chunk_digest.update(data)
                            if chunk.get("sha256"):
                                require(chunk_digest.hexdigest() == chunk["sha256"], "Source changed since scan")
                    require(temporary.stat().st_size == plan["bytes"] and digest.hexdigest() == plan["sha256"],
                            "Content differs from scan; kept as .partial")
                    require(sha256_file(temporary) == digest.hexdigest(), "Saved file hash mismatch")
                    temporary.rename(target)
                    saved["exports"].append({"file_offset": plan["file_offset"], "bytes": plan["bytes"],
                                             "sha256": digest.hexdigest(), "output": target.relative_to(destination).as_posix(),
                                             "source_chunks": plan["source_chunks"]})
        receipt["status"] = "saved"
    except Exception as exc:
        receipt.update(status="incomplete", error=str(exc))
        raise
    finally:
        save_json(destination / "save-report.json", receipt)
    return receipt


def show_page(catalog, page=0, search="", page_size=25):
    selected = [r for r in catalog if r["save_plan"] and
                search.casefold() in (r["id"] + " " + " ".join(r.get("paths", []))).casefold()]
    pages = max(1, (len(selected) + page_size - 1) // page_size)
    page = min(max(0, page), pages - 1)
    print(f"\n복구 가능 항목 {len(selected):,}건 | {page + 1}/{pages} 페이지 | 목록 조회는 본문을 저장하지 않음")
    print("ID | 상태 | 가능 / 관측 크기(B) | 경로")
    for row in selected[page * page_size:(page + 1) * page_size]:
        paths = json.dumps(row.get("paths") or ["경로 미확인"], ensure_ascii=False)
        print(f"{row['id']} | {LABELS.get(row['status'], row['status'])} | {row['available_bytes']} / {row['size']} | {paths}")
    return page


def browse(root, *, case=None, interactive=True):
    catalog = load_catalog(root)
    report = read_json(root / "report.json")
    page, search = show_page(catalog), ""
    if not interactive:
        return
    print("명령: n 다음 | p 이전 | find 검색어 | all 검색 해제 | save ID[,ID] 선택 저장 | q 종료")
    while True:
        try:
            command = input("파일 목록> ").strip()
            if command in ("q", "quit", "exit"):
                return
            if command.startswith("save "):
                ids = command[5:].replace(",", " ").split()
                destination = input("새 저장 폴더의 전체 경로: ").strip().strip('"')
                if not destination:
                    print("저장을 취소했습니다.")
                    continue
                if case is None:
                    print("저장 전에 원본 덤프의 무결성을 확인합니다.", flush=True)
                    case = DumpCase(Path(report["input"]["directory"]))
                receipt = save_selected(case, root, ids, Path(destination))
                print(f"선택한 {len(receipt['files'])}건 저장 완료: {destination}")
                continue
            if command == "n": page += 1
            elif command == "p": page -= 1
            elif command.startswith("find "): search, page = command[5:], 0
            elif command == "all": search, page = "", 0
            else:
                print("n, p, find 검색어, all, save ID, q 중 입력하십시오.")
                continue
            page = show_page(catalog, page, search)
        except (EOFError, KeyboardInterrupt):
            print("\n목록 조회를 종료합니다.")
            return
        except (EvidenceError, OSError, ValueError, KeyError) as exc:
            print(f"실행하지 못했습니다: {exc}")


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path)
    parser.add_argument("--symbols", type=Path)
    parser.add_argument("--output", "--scan-dir", dest="output", type=Path, help="New metadata-only scan directory")
    parser.add_argument("--browse", type=Path, help="Open an existing scan or legacy result without exporting content")
    parser.add_argument("--select", nargs="+", help="Explicit file IDs to save")
    parser.add_argument("--save-to", type=Path, help="New destination, required with --select")
    parser.add_argument("--no-interactive", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=Path(__file__).parent / ".cache")
    args = parser.parse_args(argv)
    if bool(args.select) != bool(args.save_to):
        parser.error("--select and --save-to must be supplied together")
    if not args.browse and not all((args.case, args.symbols, args.output)):
        parser.error("Supply --case, --symbols and --output to scan, or --browse to list an existing result")
    if args.browse and (args.symbols or args.output):
        parser.error("--browse does not accept --symbols or --output; use --save-to only for explicit saves")
    backend, case = None, None
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if args.browse:
            root = args.browse.resolve(strict=True)
            report = read_json(root / "report.json")
        else:
            from _kernel_file_recovery_embedded.linux_backend import LinuxBackend
            from _kernel_file_recovery_embedded.recover_files import run
            case_dir, symbols = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
            for path in (args.output.resolve(), args.cache_dir.resolve()):
                require(not path.is_relative_to(case_dir) and not path.is_relative_to(symbols),
                        "Metadata/cache must be outside evidence and symbols")
            require(not args.output.exists(), "Scan directory already exists; use --browse")
            print("목록만 분석합니다. 선택 저장 전에는 복구 본문 파일을 만들지 않습니다.", flush=True)
            case = DumpCase(case_dir)
            backend = LinuxBackend(case, symbols, args.cache_dir.resolve())
            root = args.output.resolve()
            report = run(backend, root, scan_only=True)
            backend.close()
            backend = None
        if args.select:
            if case is None:
                case = DumpCase(args.case or Path(report["input"]["directory"]))
            receipt = save_selected(case, root, args.select, args.save_to)
            print(f"선택한 {len(receipt['files'])}건 저장 완료: {args.save_to.resolve()}")
        else:
            browse(root, case=case, interactive=not args.no_interactive and sys.stdin.isatty())
        return 2 if not args.browse and not args.select and report["status"] == "partial_scan" else 0
    except (EvidenceError, OSError, ValueError, KeyError) as exc:
        print(f"파일 조회/저장 실패: {exc}", file=sys.stderr)
        return 1
    finally:
        if backend is not None:
            backend.close()
'''

# ========================================================================
# file_process_links.py
# ========================================================================
_SOURCES['file_process_links'] = r'''"""Attach requested FD/VMA references after verifying them in the same saved dump.

This validates only supplied process references using existing decoders. It does
not run a new global process-analysis collector or infer historical file use.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from _kernel_file_recovery_embedded.dump_reader import DumpCase, require, sha256_file
from _kernel_file_recovery_embedded.file_evidence import inspect_identity, normalized_address, same_file_object
from _kernel_file_recovery_embedded.file_selection import load_catalog
from _kernel_file_recovery_embedded.mapped_file_recovery import save_json
from _kernel_file_recovery_embedded.process_fds import FdBackend, list_process_fds
from _kernel_file_recovery_embedded.process_maps import list_process_maps


def validate_reference(backend, requested, cache):
    pid, kind = requested["host_pid"], requested["kind"]
    require(type(pid) is int and pid > 0 and kind in ("fd", "vma"), "Invalid process reference selector")
    require(requested.get("task_address"), "Task address is required in addition to PID")
    key = (pid, kind)
    if key not in cache:
        backend.issues = []
        cache[key] = list_process_fds(backend, pid) if kind == "fd" else list_process_maps(backend, pid)
    report = cache[key]
    process = report.get("process")
    require(process and normalized_address(process["task_address"]) == normalized_address(requested["task_address"]),
            "PID/task identity mismatch or process is not reachable")
    task = backend.obj("task_struct", int(process["task_address"], 16))
    task_proof = {name: backend.evidence(task.member(name)) for name in
                  ("pid", "tgid", "files" if kind == "fd" else "mm")}
    if kind == "fd":
        require(type(requested.get("fd")) is int and requested["fd"] >= 0, "Invalid FD")
        matches = [r for r in report["fds"] if r["fd"] == requested["fd"]]
        require(len(matches) == 1, "Requested FD was not found")
        row = matches[0]
        require(row["slot_state"] == "installed" and row["open_bit"] is True and row.get("file"),
                "FD installation or allocation evidence is unresolved")
        location = {"fd": row["fd"]}
        chain = "task.files -> files.fdt -> fdtable.fd[fd] -> file.f_inode"
    else:
        matches = [r for r in report["maps"] if normalized_address(r["vma_address"]) == normalized_address(requested.get("vma_address"))]
        require(len(matches) == 1 and not matches[0]["errors"], "VMA index/owner/range evidence is unresolved")
        row = matches[0]
        location = {"vma_address": normalized_address(row["vma_address"]), "start": row["start"], "end": row["end"]}
        chain = "task.mm -> indexed VMA -> vm_file -> file_user_path.dentry.d_inode"
    inode_address = row["file"].get("inode_address")
    require(inode_address, "No verified inode identity in the requested reference")
    identity = inspect_identity(backend, inode_address)
    require(identity["inode_number"] is not None and identity["superblock_address"] is not None,
            "Inode identity metadata is unavailable")
    return {"file_identity": identity, "task_address": normalized_address(process["task_address"]),
            "host_pid": pid, "host_tgid": pid, "comm": process.get("comm"), "kind": kind, **location,
            "file_address": row["file"].get("file_address"), "link_confidence": "same_dump_reference_verified",
            "reference_chain": chain, "evidence": {"process": process, "reference": row,
                "task_fields": task_proof,
                "table": report.get("table"), "decoder_issues": report.get("issues", [])},
            "meaning": "Captured reference to this file object, not proof of creation, reading, execution, or access to another process view's bytes."}


def associate(backend, catalog, request):
    image = backend.case.manifest["lime_sha256"]
    require(request.get("image_sha256") == image, "Process references belong to a different dump")
    require(all(r.get("file_identity", {}).get("image_sha256") == image for r in catalog),
            "File catalog belongs to a different dump")
    result = {"schema": 1, "image_sha256": image, "input": backend.case.provenance(),
              "files": [deepcopy(row) for row in catalog], "unmatched": [], "rejected": [],
              "source_sha256": _single_source_hashes()}
    cache = {}
    for requested in request.get("references", []):
        try:
            link = validate_reference(backend, requested, cache)
            matches = [r for r in result["files"] if same_file_object(r["file_identity"], link["file_identity"])]
            if not matches:
                result["unmatched"].append(link)
            for row in matches:
                links = row.setdefault("process_links", [])
                if link not in links:
                    links.append(link)
        except (KeyError, TypeError, *backend.errors) as exc:
            result["rejected"].append({"requested": requested, "error": str(exc)})
    for row in result["files"]:
        row["process_link_status"] = "linked" if row.get("process_links") else "not_linked_by_supplied_references"
    result["limitations"] = ["Pathnames are never used for identity matching.",
        "Unlinked results are retained; missing links do not establish absence or non-use.",
        "Only supplied references were assessed; this is not a complete process-link inventory.",
        "File-content confidence and process-reference confidence remain independent.",
        "Inode layers are not equated without explicit object evidence. Capture is non-atomic."]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("case", "symbols", "scan", "references", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for protected in (args.case.resolve(), args.symbols.resolve()):
        require(not args.output.resolve().is_relative_to(protected), "Cannot write inside evidence or symbols")
    require(not args.output.exists(), "Output already exists")
    backend = FdBackend(DumpCase(args.case), args.symbols, Path(__file__).parent / ".cache")
    try:
        request = json.loads(args.references.read_text(encoding="utf-8"))
        result = associate(backend, load_catalog(args.scan), request)
        save_json(args.output, result)
        print(json.dumps({"linked_views": sum(bool(r["process_links"]) for r in result["files"]),
                          "rejected_references": len(result["rejected"])}))
    finally:
        backend.close()


if __name__ == "__main__":
    main()
'''

# ========================================================================
# diagnostics/verify_all_files.py
# ========================================================================
_SOURCES['diagnostics.verify_all_files'] = r'''"""Verify every catalog export against raw captured physical bytes, without a kernel decoder."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import sys

from _kernel_file_recovery_embedded.dump_reader import DumpCase, require, sha256_file
from _kernel_file_recovery_embedded.recover_files import rows, read_json, save_json


def verify(case, root):
    with case.image.open("rb") as image:
        return verify_with_image(case, root, image)


def verify_with_image(case, root, image):
    report = read_json(root / "report.json")
    require(report["input"]["lime_sha256"] == case.manifest["lime_sha256"], "Wrong dump")
    counts = Counter()
    for row in rows(root / "files.jsonl"):
        if not row["exports"]:
            continue
        detail = read_json(root / row["report"])
        # Build a file's source index once, even when it has thousands of extents.
        shared_index = {}
        if row["route"] == "page_cache":
            sources = detail["payload_provenance"]
        elif row["route"] == "process_mapping":
            sources = [p for p in detail["pages"] if p["status"] == "recovered"]
        else:
            sources = []
        for source in sources:
            shared_index.setdefault(source["file_offset"], []).append(source)
        for export in row["exports"]:
            path = (root / export["output"]).resolve()
            require(path.is_relative_to(root.resolve()), "Export escaped result directory")
            require(path.stat().st_size == export["bytes"] and sha256_file(path) == export["sha256"], "Export size/hash mismatch")
            start, end = export["file_offset"], export["file_offset"] + export["bytes"]
            require(0 <= start < end <= row["size"], "Export outside observed file size")
            indexed = shared_index
            if row["route"] == "unverified_candidate":
                indexed = {}
                sources = [dict(c, physical_address=c["physical_span"]["physical_address"])
                           for c in export["source_chunks"]]
                for source in sources:
                    indexed.setdefault(source["file_offset"], []).append(source)
            cursor = start
            with path.open("rb") as stream:
                while cursor < end:
                    possibilities = indexed.get(cursor, [])
                    require(bool(possibilities), "Missing source evidence for export range")
                    matched = None
                    for source in possibilities:
                        size = source["bytes"]
                        require(cursor + size <= end, "Source exceeds export range")
                        pa = int(source["physical_address"], 16)
                        equal = True
                        stream.seek(cursor - start)
                        digest = hashlib.sha256()
                        for displacement in range(0, size, 1024 * 1024):
                            length = min(1024 * 1024, size - displacement)
                            raw = bytearray()
                            for span in case.spans(pa + displacement, length):
                                require(span["status"] == "selected", "Source bytes were not captured")
                                image.seek(int(span["file_offset"], 16))
                                block = image.read(span["bytes"])
                                require(len(block) == span["bytes"], "Truncated source image")
                                raw.extend(block)
                            digest.update(raw)
                            if raw != stream.read(length):
                                equal = False
                                break
                        if equal:
                            if "sha256" in source:
                                require(digest.hexdigest() == source["sha256"], "Source hash mismatch")
                            matched = size
                            break
                    require(matched is not None, "Export differs from all recorded source variants")
                    cursor += matched
                    counts["source_spans"] += 1
            counts["exports"] += 1
            counts["bytes"] += export["bytes"]
            counts[row["route"] + "_exports"] += 1
            if counts["exports"] % 5000 == 0:
                print(f"Verified {counts['exports']} exports ({counts['bytes']} bytes)", flush=True)
        if row["status"] in ("complete_observed_size", "complete_mapped_content"):
            require(len(row["exports"]) == 1 and row["exports"][0]["file_offset"] == 0
                    and row["exports"][0]["bytes"] == row["size"] and not row["missing_file_ranges"],
                    "False complete coverage")
    return {"status": "passed", "counts": dict(counts), "image_sha256": case.manifest["lime_sha256"],
            "report_sha256": sha256_file(root / "report.json"), "catalog_sha256": sha256_file(root / "files.jsonl"),
            "verifier_sha256": sha256_file(Path(__file__)),
            "meaning": "All exported bytes match recorded physical sources; this does not validate candidate ownership or disk equality."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    case = DumpCase(args.case)
    result = verify(case, args.result.resolve())
    save_json(args.result / "verification.json", result)
    print(result)


if __name__ == "__main__":
    main()
'''


def _single_source_hashes():
    result = {"embedded:" + name.replace(".", "/") + ".py":
              _hashlib.sha256(source.encode("utf-8")).hexdigest()
              for name, source in _SOURCES.items()}
    result["distribution:" + _DISTRIBUTION_PATH.name] = _hashlib.sha256(_DISTRIBUTION_PATH.read_bytes()).hexdigest()
    return result


class _EmbeddedSources(_importlib_abc.MetaPathFinder, _importlib_abc.Loader):
    """Only handle this distribution's private namespace; other imports are normal."""
    def find_spec(self, fullname, path=None, target=None):
        if fullname in (_PREFIX, _PREFIX + ".diagnostics"):
            return _importlib_util.spec_from_loader(fullname, self, is_package=True)
        if fullname.startswith(_PREFIX + ".") and fullname[len(_PREFIX) + 1:] in _SOURCES:
            return _importlib_util.spec_from_loader(fullname, self)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        module.__file__ = str(_DISTRIBUTION_PATH)
        if module.__spec__.submodule_search_locations is not None:
            module.__path__ = []
            return
        name = module.__name__[len(_PREFIX) + 1:]
        module.__dict__["_single_source_hashes"] = _single_source_hashes
        exec(compile(_SOURCES[name], str(_DISTRIBUTION_PATH) + "::" + name, "exec"), module.__dict__)

    def get_source(self, fullname):
        return _SOURCES.get(fullname[len(_PREFIX) + 1:])


_sys.meta_path.insert(0, _EmbeddedSources())


def load_module(name):
    if name not in _SOURCES and name != "diagnostics":
        raise ImportError("Unknown embedded module: " + name)
    return _importlib.import_module(_PREFIX + "." + name)


def main(argv=None):
    args = list(_sys.argv[1:] if argv is None else argv)
    modes = {"process-maps": "process_maps", "process-fds": "process_fds",
             "link-processes": "file_process_links"}
    if args and args[0] in modes:
        module = load_module(modes[args.pop(0)])
        previous = _sys.argv
        try:
            _sys.argv = [str(_DISTRIBUTION_PATH)] + args
            return module.main()
        finally:
            _sys.argv = previous
    return load_module("file_selection").cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
