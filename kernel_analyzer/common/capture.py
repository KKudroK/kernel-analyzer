"""Read and verify KernelDump schema 2 collections without inventing hole bytes."""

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
