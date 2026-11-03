"""Process-centred Linux KernelDump relationships in one standalone script.

Usage: python process_relations.py -s SYMBOLS -f MEMORY -m MANIFEST -o relations.json
Only Python's standard library is required. No adjacent Python files are needed.
Built from the development components under tools/lib/process_relations.
"""
from __future__ import annotations
from types import SimpleNamespace as _Component

_components = {}


# ---- analysis_contracts ----
def _load_analysis_contracts():
    """Explicit input ports and stage outputs; no analyzer implementation imports.

    Addresses are integers inside readers, hex strings only in evidence records.
    Input maps are borrowed read-only views for one dump, not cross-dump identities.
    Only each service's own caches may be mutated. Process updates are returned by
    stage APIs and merged by the pipeline. See module_contracts.md for record fields."""

    from dataclasses import dataclass
    from typing import Any, Callable, Iterable, Mapping, Protocol, TypedDict


    # Shared Linux x86-64 syscall names and target categories.
    SYSCALLS = {
        0: ('read', 'fd'), 1: ('write', 'fd'), 19: ('readv', 'fd'), 20: ('writev', 'fd'),
        17: ('pread64', 'fd'), 18: ('pwrite64', 'fd'),
        34: ('pause', 'signal'), 35: ('nanosleep', 'timer'), 42: ('connect', 'fd'), 43: ('accept', 'fd'),
        44: ('sendto', 'fd'), 45: ('recvfrom', 'fd'), 46: ('sendmsg', 'fd'),
        47: ('recvmsg', 'fd'), 61: ('wait4', 'child'), 202: ('futex', 'futex'),
        230: ('clock_nanosleep', 'timer'), 232: ('epoll_wait', 'epoll'),
        128: ('rt_sigtimedwait', 'signal'), 130: ('rt_sigsuspend', 'signal'),
        247: ('waitid', 'child'), 281: ('epoll_pwait', 'epoll'),
        288: ('accept4', 'fd'), 441: ('epoll_pwait2', 'epoll'),
        2: ('open', 'pathname'), 85: ('creat', 'pathname'),
        257: ('openat', 'pathname'), 437: ('openat2', 'pathname'),
        87: ('unlink', 'pathname'), 263: ('unlinkat', 'pathname'),
        10: ('mprotect', 'memory'), 329: ('pkey_mprotect', 'memory'),
        11: ('munmap', 'memory'),
        101: ('ptrace', 'process'),
        310: ('process_vm_readv', 'process'), 311: ('process_vm_writev', 'process'),
    }

    # ---- analysis_contracts ----

    # Linux x86-64 syscall ABI roles, independent of userspace language/runtime.
    # These describe requests, never transferred byte counts or recovered contents.
    IO_REQUESTS = {
        0: ('resource_to_user', 'direct'), 17: ('resource_to_user', 'direct'),
        45: ('resource_to_user', 'direct'),
        1: ('user_to_resource', 'direct'), 18: ('user_to_resource', 'direct'),
        44: ('user_to_resource', 'direct'),
        19: ('resource_to_user', 'iovec'), 20: ('user_to_resource', 'iovec'),
        46: ('user_to_resource', 'msghdr'), 47: ('resource_to_user', 'msghdr'),
    }

    Record = dict[str, Any]
    ThreadWalk = Callable[[int, int], Iterable[tuple[int, int]]]
    OwnerLookup = Callable[..., list[Record]]
    PathLookup = Callable[[int], Record]


    class MemoryReader(Protocol):
        """Shared bounded virtual/physical reader, owned and closed by the session."""
        base: Any
        memory: Any
        layout: Any
        levels: int
        def read(self, address: int, size: int) -> bytes: ...
        def uint(self, address: int, size: int = 8) -> int: ...
        def value(self, address: int, typ: str, field: str) -> int: ...
        def physical(self, address: int) -> int: ...


    @dataclass(frozen=True)
    class ActivityInputs:
        r: MemoryReader
        tasks: Mapping[int, int]
        threads: ThreadWalk
        tables: Mapping[int, Record]
        files: Mapping[int, Record]


    @dataclass(frozen=True)
    class MemoryInputs:
        r: MemoryReader
        tasks: Mapping[int, int]
        threads: ThreadWalk
        path: PathLookup


    @dataclass(frozen=True)
    class FileInputs:
        r: MemoryReader
        files: Mapping[int, Record]
        inode_files: Mapping[str, set[int]]
        decode_file: Callable[[int], Record]
        path: PathLookup
        owners: OwnerLookup
        owner_index_complete: bool


    @dataclass(frozen=True)
    class ExecutionInputs(FileInputs):
        tasks: Mapping[int, int]
        threads: ThreadWalk


    @dataclass(frozen=True)
    class PendingInputs:
        r: MemoryReader
        tasks: Mapping[int, int]
        threads: ThreadWalk
        files: Mapping[int, Record]
        sockets: Mapping[int, Record]
        decode_file: Callable[[int], Record]
        path: PathLookup
        owners: OwnerLookup
        socket_owners: Callable[[int, int], list[Record]]
        owner_index_complete: bool


    class StageArtifacts(TypedDict, total=False):
        files: dict[str, Record]


    class StageResult(StageArtifacts):
        """Stage-local process patches plus coverage; pipeline applies the patches."""
        processes: dict[str, Record]
        scope: Record


    @dataclass(frozen=True)
    class MappingSnapshot:
        """Read-only VMA observations, not the live memory analyzer."""
        mms: Mapping[int, Record]
        mm_users: Mapping[int, Mapping[int, list[int]]]
        paths: bool
        errors: tuple[Record, ...]


    def collect_stage(processes: Mapping[str, Record], field: str,
                      populate: Callable[[dict[str, Record]], Record]) -> StageResult:
        """Isolate top-level stage writes; populate only assigns its declared field."""
        workspace = {pid: dict(record) for pid, record in processes.items()}
        scope = populate(workspace)
        return {'processes': {pid: {field: record[field]} for pid, record in workspace.items() if field in record},
                'scope': scope}


    def apply_stage(processes: dict[str, Record], result: StageResult) -> None:
        """Merge only returned top-level fields; never widen the selected PID scope."""
        unknown = result['processes'].keys() - processes.keys()
        if unknown:
            raise ValueError(f'Stage returned unselected PIDs: {sorted(unknown)}')
        for pid, patch in result['processes'].items():
            processes[pid].update(patch)
    return _Component(**locals())

_components['analysis_contracts'] = _load_analysis_contracts()


# ---- kernel_io ----
def _load_kernel_io():
    """Shared dump, symbol and kernel address reading."""

    import struct
    import re
    import bisect
    import hashlib
    import json
    import mmap
    import os
    import tempfile
    import base64
    import gzip
    import lzma
    from pathlib import Path
    from typing import Any


    # ---- Kernel constants ----

    SCHEMA = 2
    CACHE_VERSION = 4
    KERNEL_IMAGE_BASE = 0xFFFFFFFF80000000
    U32 = struct.Struct('<I')
    I32 = struct.Struct('<i')
    U64 = struct.Struct('<Q')
    PAIR = struct.Struct('<QQ')
    LIME_HEADER = struct.Struct('<IIQQQ')
    COLUMNS = ('process_name', 'host_pid', 'host_ppid', 'namespace_pid',
               'pid_namespace_inum', 'container_id', 'pod_uid', 'cgroup')
    POD_PATTERN = re.compile(
        r'(?:^|-)pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}'
        r'[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32})(?:\.slice)?$', re.I)
    CONTAINER_PATTERN = re.compile(
        r'^(?:(?:cri-containerd|crio|docker|libpod)-)?([0-9a-f]{64})(?:\.scope)?$', re.I)


    # ---- Dump input and cache ----


    class AnalysisError(RuntimeError):
        """An unavailable byte, unsupported layout, or inconsistent structure."""

    class MissingBytes(AnalysisError):
        pass

    def file_identity(path: Path) -> dict[str, Any]:
        stat = path.stat()
        return {'path': str(path.resolve()), 'size': stat.st_size,
                'mtime_ns': stat.st_mtime_ns, 'ctime_ns': stat.st_ctime_ns}

    class Cache:
        """Small JSON metadata only; never pickle, dump bytes, or process results."""

        def __init__(self, directory: Path | None):
            self.directory = directory
            self.warnings: list[str] = []

        def path(self, kind: str, identity: dict[str, Any]) -> Path | None:
            if self.directory is None:
                return None
            key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
            return self.directory / f'{kind}_{key}.json'

        def get(self, kind: str, identity: dict[str, Any], max_bytes: int = 128 * 1024) -> dict | None:
            path = self.path(kind, identity)
            if path is None or not path.is_file():
                return None
            try:
                if path.stat().st_size > max_bytes:
                    raise ValueError('oversized metadata cache')
                data = json.loads(path.read_bytes())
                if data['version'] == CACHE_VERSION and data['identity'] == identity:
                    return data['value']
            except (OSError, ValueError, KeyError, TypeError) as exc:
                self.warnings.append(f'Ignoring invalid {kind} cache: {exc}')
            return None

        def put(self, kind: str, identity: dict[str, Any], value: dict) -> None:
            path = self.path(kind, identity)
            if path is None:
                return
            temporary = None
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                                 dir=path.parent, suffix='.tmp', delete=False) as out:
                    temporary = Path(out.name)
                    json.dump({'version': CACHE_VERSION, 'identity': identity, 'value': value}, out)
                os.replace(temporary, path)
            except OSError as exc:
                self.warnings.append(f'Could not save {kind} cache: {exc}')
            finally:
                if temporary is not None and temporary.exists():
                    temporary.unlink()

    class SparseLime:
        """Read-only mmap plus physical extent index; omitted pages stay missing."""

        def __init__(self, path: Path):
            self.file = path.open('rb')
            self.mem: mmap.mmap | None = None
            self.ranges: list[tuple[int, int, int]] = []
            self.starts: list[int] = []
            self.file_starts: list[int] = []
            self.last = -1
            self.stats = {'read_calls': 0, 'read_bytes': 0, 'unpack_calls': 0,
                          'unpack_bytes': 0, 'zero_copy_unpacks': 0,
                          'string_search_bytes': 0, 'bootstrap_scan_bytes': 0,
                          'bootstrap_candidates_checked': 0}
            try:
                self.mem = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)
                offset = 0
                while offset < len(self.mem):
                    if offset + LIME_HEADER.size > len(self.mem):
                        raise AnalysisError(f'Truncated LiME header at {offset:#x}')
                    magic, version, start, end, _ = LIME_HEADER.unpack_from(self.mem, offset)
                    if magic != 0x4C694D45 or version != 1 or end < start:
                        raise AnalysisError(f'Invalid LiME header at {offset:#x}')
                    payload = offset + LIME_HEADER.size
                    next_offset = payload + end - start + 1
                    if next_offset > len(self.mem):
                        raise AnalysisError(f'Truncated LiME payload at {offset:#x}')
                    if self.ranges and start < self.ranges[-1][1]:
                        raise AnalysisError('LiME physical extents overlap or are not sorted')
                    self.ranges.append((start, end + 1, payload))
                    self.starts.append(start)
                    self.file_starts.append(payload)
                    offset = next_offset
                if not self.ranges:
                    raise AnalysisError('Empty LiME image')
            except BaseException:
                self.close()
                raise

        def close(self) -> None:
            if self.mem is not None:
                self.mem.close()
                self.mem = None
            self.file.close()

        def locate(self, address: int) -> tuple[int, int, int]:
            if self.last >= 0:
                span = self.ranges[self.last]
                if span[0] <= address < span[1]:
                    return span
            index = bisect.bisect_right(self.starts, address) - 1
            if index < 0 or address >= self.ranges[index][1]:
                raise MissingBytes(f'Physical bytes not collected at {address:#x}')
            self.last = index
            return self.ranges[index]

        def read(self, address: int, size: int) -> bytes:
            if size < 0 or size > 65536:
                raise AnalysisError(f'Invalid bounded read size: {size}')
            self.stats['read_calls'] += 1
            self.stats['read_bytes'] += size
            chunks = []
            while size:
                start, end, offset = self.locate(address)
                take = min(size, end - address)
                position = offset + address - start
                chunks.append(self.mem[position:position + take])
                size -= take
                address += take
            return b''.join(chunks)

        def availability(self, address: int, length: int) -> tuple[bool, int]:
            """Contiguous captured extent or known hole, using LiME headers only."""
            if address < 0 or length <= 0:
                raise AnalysisError('Invalid physical availability interval')
            index = bisect.bisect_right(self.starts, address) - 1
            if index >= 0 and address < self.ranges[index][1]:
                return True, min(length, self.ranges[index][1] - address)
            following = index + 1
            end = self.starts[following] if following < len(self.starts) else address + length
            return False, min(length, end - address)

        def unpack(self, address: int, compiled: struct.Struct) -> tuple:
            self.stats['unpack_calls'] += 1
            self.stats['unpack_bytes'] += compiled.size
            start, end, offset = self.locate(address)
            if address + compiled.size <= end:
                self.stats['zero_copy_unpacks'] += 1
                return compiled.unpack_from(self.mem, offset + address - start)
            return compiled.unpack(self.read(address, compiled.size))

        def file_to_physical(self, offset: int) -> int:
            index = bisect.bisect_right(self.file_starts, offset) - 1
            if index >= 0:
                start, end, base = self.ranges[index]
                if base <= offset < base + end - start:
                    return start + offset - base
            raise MissingBytes(f'File offset {offset:#x} is a LiME header, not memory')


    # ---- Identity symbol layout ----


    class Layout:
        """Compile a large ISF once to the few offsets used by this reader."""

        REQUIRED = {
            'task_struct': ('tasks', 'pid', 'tgid', 'real_parent', 'thread_pid', 'comm', 'cgroups'),
            'list_head': ('next', 'prev'), 'pid': ('level', 'numbers'),
            'upid': ('nr', 'ns'), 'pid_namespace': ('level', 'ns'),
            'ns_common': ('inum',),
            'cgroup': ('kn',), 'kernfs_node': ('name', 'parent'),
        }
        OPTIONAL = {
            'task_struct': ('start_boottime',),
            'css_set': ('dfl_cgrp', 'cgrp_links'),
            'cgrp_cset_link': ('cgrp_link', 'cgrp', 'cset'),
        }

        def __init__(self, data: dict):
            self.data = data
            self.fields = data['fields']
            self.symbols = data['symbols']
            self.banner = base64.b64decode(data['banner'], validate=True)
            if not self.banner.startswith(b'Linux version ') or len(self.banner) > 4096:
                raise AnalysisError('Invalid ISF linux_banner')
            for typ, names in self.REQUIRED.items():
                for name in names:
                    item = self.fields[f'{typ}.{name}']
                    if not isinstance(item['offset'], int) or not 0 <= item['offset'] < 65536:
                        raise AnalysisError(f'Invalid ISF offset: {typ}.{name}')
            if data['sizes']['upid'] < 12 or data['sizes']['upid'] > 256:
                raise AnalysisError('Unsupported upid size')
            if self.fields['list_head.next']['offset'] != 0 or self.fields['list_head.prev']['offset'] != 8:
                raise AnalysisError('Unsupported list_head layout')
            if not any(f'css_set.{name}' in self.fields for name in ('dfl_cgrp', 'cgrp_links')):
                raise AnalysisError('ISF has neither css_set.dfl_cgrp nor cgrp_links')

        def off(self, typ: str, name: str) -> int:
            return self.fields[f'{typ}.{name}']['offset']

        def has(self, typ: str, name: str) -> bool:
            return f'{typ}.{name}' in self.fields

        @classmethod
        def load(cls, path: Path, cache: Cache) -> tuple[Layout, bool]:
            identity = file_identity(path)
            cached = cache.get('isf', identity)
            if cached is not None:
                try:
                    return cls(cached), True
                except (AnalysisError, KeyError, ValueError, TypeError):
                    cache.warnings.append('Recompiling unusable ISF metadata cache')
            opener = path.open
            if path.suffix == '.xz':
                import lzma
                opener = lambda mode: lzma.open(path, mode)
            elif path.suffix == '.gz':
                import gzip
                opener = lambda mode: gzip.open(path, mode)
            with opener('rb') as stream:
                raw = json.load(stream)
            bases = raw['base_types']
            if bases.get('pointer', {}).get('size') != 8:
                raise AnalysisError('Only 64-bit Linux ISF files are supported')
            if bases.get('int', {}).get('size') != 4 or bases['int'].get('endian') != 'little':
                raise AnalysisError('Only little-endian x86-64 ISF files are supported')
            types = raw['user_types']

            def field(typ: str, name: str, visited: tuple = ()) -> dict:
                if typ in visited:
                    raise KeyError(name)
                fields = types[typ]['fields']
                if name in fields:
                    return fields[name]
                # New kernels renamed this member; its pointer semantics are the same.
                if typ == 'kernfs_node' and name == 'parent' and '__parent' in fields:
                    return fields['__parent']
                matches = []
                for item in fields.values():
                    desc = item['type']
                    if item.get('anonymous') and desc['kind'] in ('struct', 'union'):
                        try:
                            found = dict(field(desc['name'], name, visited + (typ,)))
                        except KeyError:
                            continue
                        found['offset'] += item['offset']
                        matches.append(found)
                if len(matches) != 1:
                    raise KeyError(f'{typ}.{name}: {len(matches)} matches')
                return matches[0]

            fields = {}
            for required, mapping in ((True, cls.REQUIRED), (False, cls.OPTIONAL)):
                for typ, names in mapping.items():
                    for name in names:
                        try:
                            fields[f'{typ}.{name}'] = field(typ, name)
                        except KeyError as exc:
                            if required:
                                raise AnalysisError(f'Required ISF field missing: {typ}.{name}') from exc
            symbols = {}
            for name in ('init_task', 'linux_banner', 'phys_base', 'page_offset_base', '_stext'):
                if name not in raw['symbols']:
                    raise AnalysisError(f'Required x86-64 ISF symbol missing: {name}')
                symbols[name] = raw['symbols'][name]['address']
            encoded = raw['symbols']['linux_banner'].get('constant_data')
            if not encoded:
                raise AnalysisError('ISF linux_banner.constant_data is required for identity validation')
            data = {'fields': fields, 'symbols': symbols, 'banner': encoded,
                    'sizes': {name: types[name]['size'] for name in ('task_struct', 'upid')}}
            result = cls(data)
            cache.put('isf', identity, data)
            return result, False

    def choose_isf(source: Path, manifest: dict | None) -> Path:
        if source.is_file():
            return source
        if not source.is_dir():
            raise AnalysisError(f'Symbol path does not exist: {source}')
        candidates = sorted(p for p in source.rglob('*') if p.is_file() and
                            (p.name.endswith(('.json', '.json.xz', '.json.gz'))) and
                            p.name not in {'verification.json', 'schema_validation.json'})
        named = [p for p in candidates if p.name in ('isf.json', 'isf.json.xz', 'isf.json.gz')]
        if named:
            candidates = named
        if len(candidates) == 1:
            return candidates[0]
        banner = (manifest or {}).get('source', {}).get('kernel_banner', '').strip()
        matched = []
        if banner:
            for p in candidates:
                hint = p.parent / 'kernel_banner.txt'
                if hint.is_file() and hint.read_text(encoding='utf-8').strip() == banner:
                    matched.append(p)
        if len(matched) == 1:
            return matched[0]
        raise AnalysisError('Cannot choose exactly one ISF. Pass an ISF file with -s. '
                            f'Candidates: {[str(p) for p in candidates]}')


    # ---- Kernel bootstrap ----


    class KernelReader:
        def __init__(self, memory: SparseLime, layout: Layout, init_physical: int):
            self.memory, self.layout = memory, layout
            delta = lambda name: layout.symbols[name] - layout.symbols['init_task']
            self.init_physical = init_physical
            self.phys_base = memory.unpack(init_physical + delta('phys_base'), U64)[0]
            self.direct_base = memory.unpack(init_physical + delta('page_offset_base'), U64)[0]
            if not (self.phys_base < 1 << 52 and self.phys_base % 0x200000 == 0):
                raise AnalysisError('Invalid x86-64 phys_base')
            self.init_virtual = KERNEL_IMAGE_BASE + init_physical - self.phys_base
            self.slide = self.init_virtual - layout.symbols['init_task']
            if self.slide < 0 or self.slide >= 1 << 31 or self.slide % 0x200000:
                raise AnalysisError('Invalid x86-64 kernel virtual slide')
            if not (0xFF00000000000000 <= self.direct_base < KERNEL_IMAGE_BASE):
                raise AnalysisError('Invalid x86-64 direct mapping base')
            self.direct_span = 1 << (46 if self.direct_base >= 0xFFFF000000000000 else 55)
            banner = memory.read(init_physical + delta('linux_banner'), len(layout.banner))
            if banner != layout.banner:
                raise AnalysisError('Kernel banner does not match the ISF')
            comm_offset = layout.off('task_struct', 'comm')
            if memory.read(init_physical + comm_offset, 16).split(b'\0', 1)[0] != b'swapper/0':
                raise AnalysisError('Bootstrap candidate is not init_task')
            if self.i32(self.init_virtual + layout.off('task_struct', 'pid')) != 0:
                raise AnalysisError('init_task PID is not zero')
            if self.i32(self.init_virtual + layout.off('task_struct', 'tgid')) != 0:
                raise AnalysisError('init_task TGID is not zero')
            self.head = self.init_virtual + layout.off('task_struct', 'tasks')
            forward, backward = self.unpack(self.head, PAIR)
            validated = 0
            for pointer, member_offset in ((forward, 8), (backward, 0)):
                try:
                    validated += self.u64(pointer + member_offset) == self.head
                except AnalysisError:
                    # The other direction can bootstrap a damaged acquisition.
                    # ProcessAnalyzer reports the broken traversal as partial.
                    continue
            if not validated:
                raise AnalysisError('init_task list backlinks do not match')

        def physical(self, address: int) -> int:
            if KERNEL_IMAGE_BASE <= address < (1 << 64):
                return address - KERNEL_IMAGE_BASE + self.phys_base
            if self.direct_base <= address < self.direct_base + self.direct_span:
                return address - self.direct_base
            raise MissingBytes(f'Unsupported virtual mapping {address:#x}; no page-table fallback')

        def read(self, address: int, size: int) -> bytes:
            return self.memory.read(self.physical(address), size)

        def unpack(self, address: int, compiled: struct.Struct) -> tuple:
            return self.memory.unpack(self.physical(address), compiled)

        def u64(self, address: int) -> int:
            return self.unpack(address, U64)[0]

        def i32(self, address: int) -> int:
            return self.unpack(address, I32)[0]

        def field_pointer(self, address: int, typ: str, field: str) -> int:
            return self.u64(address + self.layout.off(typ, field))

        def cstring(self, address: int, limit: int = 256) -> str:
            # Search bounded captured extents directly, without byte-at-a-time reads.
            physical = self.physical(address)
            chunks = []
            while limit:
                start, end, offset = self.memory.locate(physical)
                take = min(limit, end - physical)
                position = offset + physical - start
                nul = self.memory.mem.find(b'\0', position, position + take)
                self.memory.stats['string_search_bytes'] += nul - position + 1 if nul >= 0 else take
                if nul >= 0:
                    chunks.append(self.memory.mem[position:nul])
                    try:
                        return b''.join(chunks).decode('utf-8')
                    except UnicodeDecodeError as exc:
                        raise AnalysisError(f'Invalid UTF-8 cgroup name at {address:#x}') from exc
                chunks.append(self.memory.mem[position:position + take])
                physical += take
                limit -= take
            raise AnalysisError(f'Unterminated cgroup name at {address:#x}')

    def bootstrap(memory: SparseLime, layout: Layout, cache: Cache,
                  identity: dict) -> tuple[KernelReader, bool]:
        cached = cache.get('bootstrap', identity)
        if cached is not None:
            try:
                return KernelReader(memory, layout, int(cached['init_physical'])), True
            except (AnalysisError, KeyError, ValueError, TypeError):
                cache.warnings.append('Cached bootstrap did not validate; searching acquired bytes')
        # x86-64 kernel physical relocation and virtual KASLR use 2 MiB alignment.
        # Therefore init_task.comm has a known residue modulo 2 MiB even before
        # either slide is known. Probe only those positions in captured extents,
        # rather than scanning a gigabyte for a string or scanning page tables.
        alignment = 0x200000
        comm_offset = layout.off('task_struct', 'comm')
        residue = (layout.symbols['init_task'] - KERNEL_IMAGE_BASE + comm_offset) % alignment
        marker = b'swapper/0\0'
        for start, end, offset in memory.ranges:
            position = start + (residue - start) % alignment
            while position < end:
                memory.stats['bootstrap_candidates_checked'] += 1
                if position + len(marker) <= end:
                    found = memory.mem[offset + position - start:offset + position - start + len(marker)]
                else:
                    try:
                        found = memory.read(position, len(marker))
                    except MissingBytes:
                        position += alignment
                        continue
                if found == marker:
                    try:
                        physical = position - comm_offset
                        reader = KernelReader(memory, layout, physical)
                    except (AnalysisError, struct.error):
                        position += alignment
                        continue
                    cache.put('bootstrap', identity, {'init_physical': physical})
                    return reader, False
                position += alignment
        raise AnalysisError('Cannot find a validated init_task. The image may omit bootstrap '
                            'pages, use different symbols, or use an unsupported architecture.')


    # ---- Resource symbol layout ----


    LAYOUT_VERSION = 5
    FIELDS = {
        'task_struct': 'files signal thread_node nsproxy',
        'signal_struct': 'thread_head',
        'files_struct': 'fdt',
        'fdtable': 'max_fds fd open_fds',
        'file': 'f_inode f_path f_pos f_flags f_mode private_data f_op f_mapping',
        'path': 'mnt dentry',
        'dentry': 'd_parent d_name.name d_name.len d_inode d_flags d_hash.pprev',
        'inode': 'i_ino i_mode i_sb i_nlink i_pipe i_mapping i_size',
        'super_block': 's_dev s_magic',
        'mount': 'mnt mnt_parent mnt_mountpoint',
        'vfsmount': 'mnt_root',
        'socket': 'sk file type state',
        'socket_alloc': 'socket vfs_inode',
        'sock': '__sk_common sk_protocol sk_type sk_socket sk_receive_queue.qlen sk_write_queue.qlen',
        'sock_common': 'skc_family skc_state skc_net.net skc_rcv_saddr skc_daddr skc_num skc_dport skc_v6_rcv_saddr skc_v6_daddr skc_bound_dev_if skc_ipv6only',
        'inet_sock': 'inet_saddr',
        'mptcp_sock': 'first conn_list',
        'mptcp_subflow_context': 'node tcp_sock conn',
        'unix_sock': 'sk peer addr',
        'unix_address': 'len name',
        'sockaddr_un': 'sun_path',
        'net': 'ns.inum',
        'nsproxy': 'net_ns mnt_ns ipc_ns uts_ns user_ns',
        'mnt_namespace': 'ns.inum',
        'ipc_namespace': 'ns.inum',
        'uts_namespace': 'ns.inum',
        'pipe_inode_info': 'readers writers',
        'nf_conn': 'tuplehash ct_net.net status zone.id zone.dir',
        'nf_conntrack_tuple_hash': 'hnnode tuple',
        'nf_conntrack_tuple': 'src.u3 src.u.all src.l3num dst.u3 dst.u.all dst.protonum dst.dir',
        'module': 'list name kallsyms',
        'mod_kallsyms': 'num_symtab symtab strtab',
        'Elf64_Sym': 'st_name st_value st_info st_shndx',
    }
    SYMBOLS = ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir', 'pgtable_l5_enabled',
               '__pgtable_l5_enabled', 'modules', 'nf_conntrack_hash',
               'nf_conntrack_htable_size', 'socket_file_ops', 'pipefifo_fops', '_end')

    class RelationLayout:
        """Compile only named fields; anonymous unions and bitfields use ISF data."""
        def __init__(self, data):
            self.data = data
            self.fields = data['fields']
            self.symbols = data['symbols']
            self.sizes = data['sizes']

        def has(self, typ, field):
            return typ + '.' + field in self.fields

        def field(self, typ, field):
            try:
                return self.fields[typ + '.' + field]
            except KeyError as exc:
                raise AnalysisError('Unsupported ISF field: ' + typ + '.' + field) from exc

        def off(self, typ, field):
            return self.field(typ, field)['offset']

        @classmethod
        def load(cls, path, cache):
            key = {'source': file_identity(path), 'relation_layout': LAYOUT_VERSION}
            cached = cache.get('relations_isf', key)
            if cached:
                return cls(cached), True
            opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                raw = json.load(stream)
            result = cls.compile(raw, FIELDS, SYMBOLS)
            for typ, names in {'task_struct': 'files signal thread_node', 'signal_struct': 'thread_head',
                               'files_struct': 'fdt', 'fdtable': 'max_fds fd open_fds',
                               'file': 'f_inode f_mode f_path private_data',
                               'inode': 'i_mode i_ino i_sb'}.items():
                for name in names.split():
                    result.field(typ, name)
            cache.put('relations_isf', key, result.data)
            return result, False

        @classmethod
        def compile(cls, raw, field_names, symbol_names):
            """Compile a capability's requested fields without guessed offsets."""
            types, bases = raw['user_types'], raw['base_types']

            def find(typ, name, visited=()):
                if typ in visited or typ not in types:
                    raise KeyError(name)
                fields = types[typ]['fields']
                if name in fields:
                    return fields[name]
                matches = []
                for value in fields.values():
                    desc = value['type']
                    # Some ISFs omit anonymous=true but retain unnamed_field_*.
                    if desc['kind'] in ('struct', 'union') and (
                            value.get('anonymous') or desc['name'].startswith('unnamed_')):
                        try:
                            sub = dict(find(desc['name'], name, visited + (typ,)))
                            sub['offset'] += value['offset']
                            matches.append(sub)
                        except KeyError:
                            pass
                if len(matches) != 1:
                    raise KeyError(name)
                return matches[0]

            def size(desc):
                kind = desc['kind']
                if kind == 'pointer':
                    return 8
                if kind == 'base':
                    return bases[desc['name']]['size']
                if kind == 'enum':
                    return raw['enums'][desc['name']]['size']
                if kind == 'bitfield':
                    return size(desc['type'])
                if kind == 'array':
                    return desc['count'] * size(desc['subtype'])
                return types[desc['name']]['size']

            fields = {}
            for typ, names in field_names.items():
                for name in names.split():
                    current, offset = typ, 0
                    try:
                        for part in name.split('.'):
                            item = find(current, part)
                            offset += item['offset']
                            desc = item['type']
                            current = desc.get('name')
                        fields[typ + '.' + name] = {'offset': offset, 'size': size(desc),
                                                    'kind': desc['kind']}
                        if desc['kind'] == 'bitfield':
                            fields[typ + '.' + name].update(
                                bit_position=desc['bit_position'], bit_length=desc['bit_length'])
                    except KeyError:
                        # Optional capabilities report unsupported at use, never guessed offsets.
                        continue
            result = cls({'fields': fields,
                          'symbols': {s: raw['symbols'][s]['address'] for s in symbol_names if s in raw['symbols']},
                          'sizes': {t: types[t]['size'] for t in field_names if t in types}})
            return result


    # ---- Shared address reader ----


    class Reader:
        """Direct-map arithmetic first; cached page-table translation for vmalloc/modules."""
        def __init__(self, kernel, layout):
            self.base, self.layout, self.memory = kernel, layout, kernel.memory
            self.page_cache = {}
            self.table_cache = {}
            self.pt_walks = 0
            self.root = None
            self.levels = 4
            self.image_end = self.symbol('_end') if '_end' in layout.symbols else kernel.init_virtual + 64 * 1024 * 1024
            self.direct_end = kernel.direct_base + max(end for _, end, _ in self.memory.ranges)
            for name in ('__pgtable_l5_enabled', 'pgtable_l5_enabled'):
                if name in layout.symbols:
                    self.levels = 5 if int.from_bytes(kernel.read(self.symbol(name), 4), 'little') else 4
                    break
            for name in ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir'):
                if name in layout.symbols:
                    self.root = kernel.physical(self.symbol(name))
                    break

        def symbol(self, name):
            if name not in self.layout.symbols:
                raise AnalysisError('ISF symbol unavailable: ' + name)
            return self.layout.symbols[name] + self.base.slide

        def linear(self, address):
            if self.base.direct_base <= address < self.direct_end:
                return address - self.base.direct_base
            if KERNEL_IMAGE_BASE <= address < self.image_end:
                return address - KERNEL_IMAGE_BASE + self.base.phys_base
            return None

        def physical(self, address):
            direct = self.linear(address)
            if direct is not None:
                return direct
            if address < 0xFF00000000000000 or address >= 1 << 64 or not self.root:
                raise MissingBytes(f'Unsupported kernel VA {address:#x}')
            page, offset = address & ~4095, address & 4095
            if page in self.page_cache:
                return self.page_cache[page] + offset
            table = self.root
            self.pt_walks += 1
            for shift in ([48] if self.levels == 5 else []) + [39, 30, 21, 12]:
                if table not in self.table_cache:
                    self.table_cache[table] = self.memory.read(table, 4096)
                entry = struct.unpack_from('<Q', self.table_cache[table], ((address >> shift) & 511) * 8)[0]
                if not entry & 1:
                    raise MissingBytes(f'Non-present page-table entry for {address:#x}, level {shift}')
                if shift in (30, 21) and entry & 128:
                    result = (entry & 0x000FFFFFFFFFF000 & ~((1 << shift) - 1)) + (address & ((1 << shift) - 1))
                    self.page_cache[page] = result - offset
                    return result
                table = entry & 0x000FFFFFFFFFF000
            self.page_cache[page] = table
            return table + offset

        def read(self, address, size):
            if not 0 <= size <= 16 * 1024 * 1024:
                raise AnalysisError('Read size outside bound')
            direct = self.linear(address)
            if direct is not None:
                return self.memory.read(direct, size)
            parts = []
            while size:
                take = min(size, 4096 - (address & 4095))
                parts.append(self.memory.read(self.physical(address), take))
                address += take
                size -= take
            return b''.join(parts)

        def uint(self, address, size=8):
            return int.from_bytes(self.read(address, size), 'little')

        def value(self, address, typ, name):
            field = self.layout.field(typ, name)
            size = field['size']
            if not 1 <= size <= 8:
                raise AnalysisError(f'Not a scalar: {typ}.{name}')
            value = self.uint(address + field['offset'], size)
            if field['kind'] == 'bitfield':
                value = (value >> field['bit_position']) & ((1 << field['bit_length']) - 1)
            return value

        def bytes_field(self, address, typ, name, size=None):
            field = self.layout.field(typ, name)
            return self.read(address + field['offset'], field['size'] if size is None else size)

        def cstring(self, address, bound=256):
            parts = []
            while bound:
                # Small chunks avoid requiring an unneeded next page/extent.
                physical = self.physical(address)
                start, end, _ = self.memory.locate(physical)
                take = min(bound, end - physical, 4096 - (address & 4095), 128)
                data = self.memory.read(physical, take)
                if b'\0' in data:
                    return b''.join(parts + [data.split(b'\0', 1)[0]])
                parts.append(data)
                address += take
                bound -= take
            raise AnalysisError('Unterminated string within bound')


    # ---- Field access ----
    class FieldAccess:
        def __init__(self, reader, layout):
            self.r, self.l = reader, layout

        def value(self, address, typ, field):
            # Reuse the relation reader's page translations, with this capability's layout.
            desc = self.l.field(typ, field)
            if not 1 <= desc['size'] <= 8:
                raise AnalysisError('Not scalar: ' + typ + '.' + field)
            value = self.r.uint(address + desc['offset'], desc['size'])
            if desc['kind'] == 'bitfield':
                value = (value >> desc['bit_position']) & ((1 << desc['bit_length']) - 1)
            return value

        def symbol(self, name):
            if name not in self.l.symbols:
                raise AnalysisError('Activity ISF symbol unavailable: ' + name)
            return self.l.symbols[name] + self.r.base.slide


    # ---- Bounded content recovery shared by files, sockets and current IO ----

    def content_layout(path, cache, fields, symbols, kind):
        key = {'source': file_identity(path), 'content_layout': 4}
        data = cache.get(kind, key, max_bytes=1024 * 1024)
        if data:
            return RelationLayout(data)
        opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rb') as stream:
            raw = json.load(stream)
        result = RelationLayout.compile(raw, fields, symbols)
        result.data['pageflags'] = raw.get('enums', {}).get('pageflags', {}).get('constants', {})
        cache.put(kind, key, result.data)
        return result


    class ContentBudget:
        def __init__(self, per_resource, total, nodes):
            self.per_resource, self.total, self.nodes = per_resource, total, nodes
            self.attempted = self.recovered = self.not_collected = 0


    class ContentCapture:
        """Sparse byte extents. Every recovered byte refers to the input LiME file.

        Missing pages are never zero-filled, and later bytes retain their offsets.
        Attempts, including failed reads, consume the shared byte budget.
        """
        def __init__(self, reader, budget):
            self.r, self.budget = reader, budget
            self.extents, self.errors = [], []
            self.attempted = self.recovered = self.not_collected = 0
            self.limit_reached = False

        @property
        def remaining(self):
            return max(0, min(self.budget.per_resource - self.attempted,
                              self.budget.total - self.budget.attempted))

        def issue(self, offset, length, status, **source):
            self.extents.append({'offset': offset, 'length': length, 'status': status, **source})

        def read(self, address, length, offset=0, *, physical=False, translate=None, **source):
            if length < 0 or length > (1 << 63) or offset < 0:
                raise AnalysisError('Invalid content interval')
            while length:
                step = min(length, 4096 - (address & 4095))
                pa, translation_error = None, None
                try:
                    pa = address if physical else (translate(address) if translate else self.r.physical(address))
                except AnalysisError as exc:
                    translation_error = exc
                # A LiME header already proves these physical bytes absent. No data
                # read is attempted, so preserve the hole without spending IO budget.
                if pa is not None and hasattr(self.r.memory, 'availability'):
                    present, span = self.r.memory.availability(pa, length if physical else step)
                    if not present:
                        location = {'physical_address': hex(pa), **source}
                        if not physical:
                            location['virtual_address'] = hex(address)
                        self.issue(offset, span, 'not_collected', **location)
                        self.not_collected += span
                        self.budget.not_collected += span
                        address += span
                        offset += span
                        length -= span
                        continue
                take = min(step, self.remaining)
                if not take:
                    self.limit_reached = True
                    self.issue(offset, length, 'byte_limit', **source)
                    break
                self.attempted += take
                self.budget.attempted += take
                row = {'offset': offset, 'length': take, **source}
                if not physical:
                    row['virtual_address'] = hex(address)
                try:
                    if translation_error is not None:
                        raise translation_error
                    row['physical_address'] = hex(pa)
                    start, end, file_offset = self.r.memory.locate(pa)
                    # Keep each source extent within one LiME physical range.
                    if take > end - pa:
                        excess = take - (end - pa)
                        take -= excess
                        row['length'] = take
                        self.attempted -= excess
                        self.budget.attempted -= excess
                    row['dump_offset'] = file_offset + pa - start
                    data = self.r.memory.read(pa, take)
                    if len(data) != take:
                        raise MissingBytes('Short content read')
                    row.update(status='recovered', data_hex=data.hex(), sha256=hashlib.sha256(data).hexdigest())
                    self.recovered += take
                    self.budget.recovered += take
                except AnalysisError as exc:
                    row.update(status='unavailable', error=str(exc))
                self.extents.append(row)
                address += take
                offset += take
                length -= take

        def result(self):
            return {'extents': self.extents, 'recovered_bytes': self.recovered,
                    'attempted_bytes': self.attempted, 'byte_limit_reached': self.limit_reached,
                    'not_collected_bytes': self.not_collected,
                    'errors': self.errors}


    def page_physical(reader, access, page):
        base = reader.uint(access.symbol('vmemmap_base'))
        size = access.l.sizes.get('page', 0)
        if not size or page < base or (page - base) % size:
            raise AnalysisError('Invalid vmemmap page reference')
        return (page - base) // size * 4096


    def user_physical(reader, access, mm, address):
        """Translate only this requested user page, including 2MiB/1GiB leaves."""
        if not mm or not 0 <= address < (1 << (56 if reader.levels == 5 else 47)):
            raise AnalysisError('Invalid user address or mm')
        table = reader.physical(access.value(mm, 'mm_struct', 'pgd'))
        for shift in ([48] if reader.levels == 5 else []) + [39, 30, 21, 12]:
            entry = int.from_bytes(reader.memory.read(table + ((address >> shift) & 511) * 8, 8), 'little')
            if not entry & 1:
                raise MissingBytes(f'User page not present: {address:#x}, level {shift}')
            if not entry & 4:
                raise AnalysisError('Supervisor page in user buffer')
            if shift == 12 or (shift in (30, 21) and entry & 128):
                return (entry & 0x000FFFFFFFFFF000 & ~((1 << shift) - 1)) + (address & ((1 << shift) - 1))
            table = entry & 0x000FFFFFFFFFF000
        raise AnalysisError('Invalid user page table')
    return _Component(**locals())

_components['kernel_io'] = _load_kernel_io()


# ---- process_identity ----
def _load_process_identity():
    """Process IDs, cgroups, PodDump membership and thread catalog."""

    import argparse
    import base64
    import bisect
    import hashlib
    import json
    import mmap
    import os
    import re
    import struct
    import sys
    import tempfile
    import time
    identity = _components['kernel_io']
    AnalysisError = _components['kernel_io'].AnalysisError; KernelReader = _components['kernel_io'].KernelReader; PAIR = _components['kernel_io'].PAIR; POD_PATTERN = _components['kernel_io'].POD_PATTERN; CONTAINER_PATTERN = _components['kernel_io'].CONTAINER_PATTERN; SCHEMA = _components['kernel_io'].SCHEMA; CACHE_VERSION = _components['kernel_io'].CACHE_VERSION; KERNEL_IMAGE_BASE = _components['kernel_io'].KERNEL_IMAGE_BASE; U32 = _components['kernel_io'].U32; I32 = _components['kernel_io'].I32; U64 = _components['kernel_io'].U64; LIME_HEADER = _components['kernel_io'].LIME_HEADER; COLUMNS = _components['kernel_io'].COLUMNS; MissingBytes = _components['kernel_io'].MissingBytes; file_identity = _components['kernel_io'].file_identity; Cache = _components['kernel_io'].Cache; SparseLime = _components['kernel_io'].SparseLime; Layout = _components['kernel_io'].Layout; choose_isf = _components['kernel_io'].choose_isf; bootstrap = _components['kernel_io'].bootstrap
    from pathlib import Path
    from typing import Any
    from collections import defaultdict


    # ---- Cgroup membership ----

    class CgroupReader:
        def __init__(self, kernel: KernelReader):
            self.kernel = kernel
            self.layout = kernel.layout
            self.paths: dict[int, str] = {}
            self.css: dict[int, dict] = {}
            self.stats = {'css_cache_hits': 0, 'css_sets_decoded': 0,
                          'kernfs_nodes_decoded': 0, 'kernfs_cache_hits': 0}

        def path(self, node: int) -> str:
            if not node:
                raise AnalysisError('cgroup.kernfs_node is null')
            if node in self.paths:
                self.stats['kernfs_cache_hits'] += 1
                return self.paths[node]
            chain = []
            seen = set()
            current = node
            while current and current not in self.paths:
                if current in seen or len(seen) >= 64:
                    raise AnalysisError('cgroup kernfs parent cycle or depth limit')
                seen.add(current)
                parent = self.kernel.field_pointer(current, 'kernfs_node', 'parent')
                if not parent:
                    self.paths[current] = '/'
                    break
                name_pointer = self.kernel.field_pointer(current, 'kernfs_node', 'name')
                name = self.kernel.cstring(name_pointer)
                if not name or '/' in name or any(ord(c) < 32 for c in name):
                    raise AnalysisError(f'Invalid cgroup component at {current:#x}')
                chain.append((current, name))
                self.stats['kernfs_nodes_decoded'] += 1
                current = parent
            result = self.paths.get(current, '/')
            for pointer, name in reversed(chain):
                result = result.rstrip('/') + '/' + name
                if len(result) > 4096:
                    raise AnalysisError('cgroup path exceeds 4096 characters')
                self.paths[pointer] = result
            return self.paths[node]

        @staticmethod
        def ids(paths: list[str]) -> tuple[str | None, str | None, list[str]]:
            containers, pods = set(), set()
            for path in paths:
                for component in path.split('/'):
                    container = CONTAINER_PATTERN.fullmatch(component)
                    pod = POD_PATTERN.search(component)
                    if container:
                        containers.add(container[1].lower())
                    if pod:
                        pods.add(pod[1].replace('_', '-').lower())
            errors = []
            if len(containers) > 1:
                errors.append('Ambiguous container IDs in captured cgroup paths')
            if len(pods) > 1:
                errors.append('Ambiguous Pod UIDs in captured cgroup paths')
            return (next(iter(containers)) if len(containers) == 1 else None,
                    next(iter(pods)) if len(pods) == 1 else None, errors)

        def resolve(self, pointer: int) -> dict:
            if pointer in self.css:
                self.stats['css_cache_hits'] += 1
                return self.css[pointer]
            self.stats['css_sets_decoded'] += 1
            paths, errors, groups = [], [], set()

            def add(group: int) -> None:
                if not group or group in groups:
                    return
                groups.add(group)
                try:
                    node = self.kernel.field_pointer(group, 'cgroup', 'kn')
                    path = self.path(node)
                    if path not in paths:
                        paths.append(path)
                except AnalysisError as exc:
                    errors.append(str(exc))

            if not pointer:
                errors.append('task_struct.cgroups is null')
            else:
                try:
                    if self.layout.has('css_set', 'dfl_cgrp'):
                        add(self.kernel.field_pointer(pointer, 'css_set', 'dfl_cgrp'))
                    # cgrp_links includes both the default hierarchy and v1 hierarchies.
                    if self.layout.has('css_set', 'cgrp_links'):
                        if not self.layout.has('cgrp_cset_link', 'cgrp_link'):
                            raise AnalysisError('cgrp_cset_link layout is unsupported')
                        head = pointer + self.layout.off('css_set', 'cgrp_links')
                        current = self.kernel.u64(head)
                        seen = set()
                        previous = head
                        while current != head:
                            if current in seen or len(seen) >= 64:
                                raise AnalysisError('cgroup hierarchy list cycle or limit')
                            seen.add(current)
                            forward, backward = self.kernel.unpack(current, PAIR)
                            if backward != previous:
                                raise AnalysisError('cgroup hierarchy backlink mismatch')
                            link = current - self.layout.off('cgrp_cset_link', 'cgrp_link')
                            if self.layout.has('cgrp_cset_link', 'cset') and self.kernel.field_pointer(
                                    link, 'cgrp_cset_link', 'cset') != pointer:
                                raise AnalysisError('cgroup link points to a different css_set')
                            add(self.kernel.field_pointer(link, 'cgrp_cset_link', 'cgrp'))
                            previous, current = current, forward
                        if self.kernel.u64(head + 8) != previous:
                            raise AnalysisError('cgroup hierarchy tail mismatch')
                except AnalysisError as exc:
                    errors.append(str(exc))
            if not paths and not errors:
                errors.append('No readable cgroup hierarchy')
            container, pod, conflicts = self.ids(paths)
            errors.extend(conflicts)
            result = {'cgroup': paths, 'container_id': container, 'pod_uid': pod,
                      'errors': errors}
            self.css[pointer] = result
            return result


    # ---- Process identity ----
    #!/usr/bin/env python3


    class ProcessAnalyzer:
        def __init__(self, kernel: KernelReader, max_tasks: int = 1_000_000):
            self.kernel, self.layout = kernel, kernel.layout
            self.max_tasks = max_tasks
            self.cgroups = CgroupReader(kernel)
            self.errors: list[dict] = []
            self.parent_pids: dict[int, int] = {kernel.init_virtual: 0}
            self.namespace_levels: dict[int, int] = {}
            self.namespace_inums: dict[int, int] = {}

        def pid_namespace(self, pointer: int, host_pid: int) -> tuple[int, int]:
            if not pointer:
                raise AnalysisError('task_struct.thread_pid is null')
            level = self.kernel.unpack(pointer + self.layout.off('pid', 'level'), U32)[0]
            if level > 32:
                raise AnalysisError(f'Invalid PID namespace level {level}')
            numbers = pointer + self.layout.off('pid', 'numbers')
            nr_offset = self.layout.off('upid', 'nr')
            if self.kernel.i32(numbers + nr_offset) != host_pid:
                raise AnalysisError('pid.numbers[0].nr does not match host_pid')
            current = numbers + level * self.layout.data['sizes']['upid']
            nr = self.kernel.i32(current + nr_offset)
            ns = self.kernel.u64(current + self.layout.off('upid', 'ns'))
            if ns not in self.namespace_levels:
                self.namespace_levels[ns] = self.kernel.unpack(
                    ns + self.layout.off('pid_namespace', 'level'), U32)[0]
            if self.namespace_levels[ns] != level or nr <= 0:
                raise AnalysisError('PID namespace level or number is inconsistent')
            return nr, ns

        def namespace_inum(self, namespace: int) -> int:
            if namespace not in self.namespace_inums:
                common = namespace + self.layout.off('pid_namespace', 'ns')
                inum = self.kernel.unpack(common + self.layout.off('ns_common', 'inum'), U32)[0]
                if not inum:
                    raise AnalysisError('PID namespace inum is zero')
                self.namespace_inums[namespace] = inum
            return self.namespace_inums[namespace]

        def analyze(self, pids: list[int] | None = None) -> dict:
            self.errors = []
            wanted = set(pids) if pids is not None else None
            head = self.kernel.head
            seen: set[int] = set()
            selected: dict[int, dict] = {}
            all_pids: dict[int, int] = {}
            closed = False
            tasks_offset = self.layout.off('task_struct', 'tasks')
            # Forward is the normal single pass. Reverse is only attempted after a
            # broken forward traversal; its results always retain partial status.
            for direction in (0, 1):
                current = self.kernel.unpack(head, PAIR)[direction]
                previous = head
                local_seen = set()
                while current != head:
                    if current in local_seen or len(seen) >= self.max_tasks:
                        self.errors.append({'kind': 'task_list', 'message': 'Task list cycle or limit',
                                            'address': hex(current)})
                        break
                    local_seen.add(current)
                    try:
                        links = self.kernel.unpack(current, PAIR)
                    except AnalysisError as exc:
                        self.errors.append({'kind': 'task_list', 'message': str(exc),
                                            'address': hex(current)})
                        break
                    if links[1 - direction] != previous:
                        self.errors.append({'kind': 'task_list', 'message': 'Task list backlink mismatch',
                                            'address': hex(current)})
                    if current not in seen:
                        seen.add(current)
                        task = current - tasks_offset
                        try:
                            pid = self.kernel.i32(task + self.layout.off('task_struct', 'pid'))
                            tgid = self.kernel.i32(task + self.layout.off('task_struct', 'tgid'))
                            if pid <= 0 or pid != tgid:
                                raise AnalysisError('Task is not a valid process leader')
                            if pid in all_pids and all_pids[pid] != task:
                                raise AnalysisError(f'Duplicate host PID {pid}')
                            all_pids[pid] = task
                            self.parent_pids[task] = tgid
                            if wanted is None or pid in wanted:
                                selected[task] = self.extract(task, pid)
                        except AnalysisError as exc:
                            self.errors.append({'kind': 'task', 'message': str(exc),
                                                'address': hex(task)})
                    previous, current = current, links[direction]
                else:
                    if self.kernel.unpack(head, PAIR)[1 - direction] != previous:
                        self.errors.append({'kind': 'task_list', 'message': 'List tail mismatch'})
                    closed = True
                    break
                # A second pass is a recovery, never a claim of complete enumeration.
            records, evidence = [], []
            for task, item in selected.items():
                record, detail = item['record'], item['evidence']
                parent = detail.pop('_parent', None)
                if parent is not None:
                    try:
                        if parent not in self.parent_pids:
                            self.parent_pids[parent] = self.kernel.i32(
                                parent + self.layout.off('task_struct', 'tgid'))
                        record['host_ppid'] = self.parent_pids[parent]
                        if record['host_ppid'] < 0:
                            raise AnalysisError('Negative parent TGID')
                        detail['field_status']['host_ppid'] = 'read'
                    except AnalysisError as exc:
                        record['host_ppid'] = None
                        detail['field_status']['host_ppid'] = 'read_error'
                        detail['errors'].append(str(exc))
                records.append(record)
                evidence.append(detail)
            paired = sorted(zip(records, evidence), key=lambda pair: pair[0]['host_pid'])
            records = [pair[0] for pair in paired]
            evidence = [pair[1] for pair in paired]
            missing = sorted(wanted - {record['host_pid'] for record in records}) if wanted else []
            partial = not closed or bool(self.errors) or bool(missing) or any(d['errors'] for d in evidence)
            return {'schema_version': SCHEMA, 'status': 'partial' if partial else 'complete',
                    'scope': 'process leaders reachable through init_task.tasks; excludes PID 0; '
                             'not a hidden-process scan or full-RAM completeness claim',
                    'task_list_closed': closed, 'tasks_walked': len(seen),
                    'requested_pids': sorted(wanted) if wanted is not None else None,
                    'not_found_in_walk': missing, 'records': records, 'evidence': evidence,
                    'errors': self.errors, 'cgroup_stats': self.cgroups.stats}

        def extract(self, task: int, pid: int) -> dict:
            record = dict.fromkeys(COLUMNS)
            record['host_pid'] = pid
            detail = {'host_pid': pid, 'task_address': hex(task),
                      'field_status': {'host_pid': 'read'}, 'errors': []}

            def attempt(name: str, operation) -> None:
                try:
                    record[name] = operation()
                    detail['field_status'][name] = 'read'
                except AnalysisError as exc:
                    detail['field_status'][name] = 'read_error'
                    detail['errors'].append(f'{name}: {exc}')

            def process_name() -> str:
                size = self.layout.fields['task_struct.comm']['type']['count']
                if not 1 <= size <= 256:
                    raise AnalysisError('Invalid task comm size')
                value = self.kernel.read(task + self.layout.off('task_struct', 'comm'), size)
                detail['process_name_bytes_hex'] = value.hex()
                try:
                    text = value.split(b'\0', 1)[0].decode('utf-8')
                except UnicodeDecodeError as exc:
                    raise AnalysisError('Process comm contains non-UTF-8 bytes') from exc
                return text

            attempt('process_name', process_name)
            try:
                detail['_parent'] = self.kernel.field_pointer(task, 'task_struct', 'real_parent')
            except AnalysisError as exc:
                detail['field_status']['host_ppid'] = 'read_error'
                detail['errors'].append(f'host_ppid: {exc}')
            try:
                namespace_pid, namespace = self.pid_namespace(
                    self.kernel.field_pointer(task, 'task_struct', 'thread_pid'), pid)
                record['namespace_pid'] = namespace_pid
                detail['field_status']['namespace_pid'] = 'read'
                detail['pid_namespace_address'] = hex(namespace)
                attempt('pid_namespace_inum', lambda: self.namespace_inum(namespace))
            except AnalysisError as exc:
                detail['field_status']['namespace_pid'] = 'read_error'
                detail['field_status']['pid_namespace_inum'] = 'namespace_unresolved'
                detail['errors'].append(f'namespace_pid: {exc}')
            try:
                result = self.cgroups.resolve(self.kernel.field_pointer(task, 'task_struct', 'cgroups'))
                for name in ('container_id', 'pod_uid', 'cgroup'):
                    record[name] = result[name]
                    detail['field_status'][name] = (
                        'partial' if result['errors'] else
                        'read' if result[name] else 'not_present_in_supported_cgroup_names')
                detail['errors'].extend(result['errors'])
            except AnalysisError as exc:
                for name in ('container_id', 'pod_uid', 'cgroup'):
                    detail['field_status'][name] = 'read_error'
                detail['errors'].append(f'cgroup: {exc}')
            if self.layout.has('task_struct', 'start_boottime'):
                try:
                    detail['start_boottime_ns'] = self.kernel.u64(
                        task + self.layout.off('task_struct', 'start_boottime'))
                except AnalysisError as exc:
                    detail['errors'].append(f'start_boottime: {exc}')
            return {'record': record, 'evidence': detail}


    def analyze_dump(dump_path: str | Path, symbol_path: str | Path,
                     pids: list[int] | None = None, cache_dir: str | Path | None = None,
                     max_tasks: int = 1_000_000) -> dict:
        """Shared Python API. None means all process leaders; [] means no targets.

        The caller owns input selection and any Core-to-kernel identity comparison.
        This function never deletes or modifies an input.
        """
        started = time.perf_counter()
        if max_tasks <= 0:
            raise AnalysisError('max_tasks must be positive')
        dump = Path(dump_path).resolve()
        if pids is not None and any(pid <= 0 for pid in pids):
            raise AnalysisError('Host PID arguments must be positive integers')
        manifest_path = dump.parent / 'manifest.json'
        manifest = json.loads(manifest_path.read_bytes()) if manifest_path.is_file() else None
        if manifest and manifest.get('artifact') not in (None, dump.name):
            raise AnalysisError('Adjacent manifest refers to a different artifact')
        if manifest and manifest.get('file_bytes', dump.stat().st_size) != dump.stat().st_size:
            raise AnalysisError('Dump size differs from adjacent manifest')
        cache = Cache(Path(cache_dir) if cache_dir is not None else None)
        isf_path = choose_isf(Path(symbol_path).resolve(), manifest)
        layout, layout_cached = Layout.load(isf_path, cache)
        loaded = time.perf_counter()
        input_identity = file_identity(dump)
        bootstrap_identity = {'dump': input_identity, 'isf': file_identity(isf_path)}
        memory = SparseLime(dump)
        try:
            indexed = time.perf_counter()
            kernel, bootstrap_cached = bootstrap(memory, layout, cache, bootstrap_identity)
            source = (manifest or {}).get('source', {})
            # Metadata is a cross-check, not the authority for structure values.
            if source.get('kernel_banner') and source['kernel_banner'].strip() != layout.banner.rstrip(b'\0').decode().strip():
                raise AnalysisError('Manifest and captured kernel banner disagree')
            if 'page_offset_base' in source and source['page_offset_base'] != kernel.direct_base:
                raise AnalysisError('Manifest and captured direct mapping base disagree')
            for name, address in source.get('symbols', {}).items():
                if name in layout.symbols and layout.symbols[name] + kernel.slide != address:
                    raise AnalysisError(f'Manifest and captured symbol address disagree: {name}')
            bootstrapped = time.perf_counter()
            analyzer = ProcessAnalyzer(kernel, max_tasks)
            result = analyzer.analyze(pids)
            analyzed = time.perf_counter()
            if file_identity(dump) != input_identity:
                raise AnalysisError('Input changed during analysis')
            result['input'] = {**input_identity, 'isf': str(isf_path),
                               'manifest': str(manifest_path) if manifest else None,
                               'manifest_scope': (manifest or {}).get('scope'),
                               'manifest_hash_verified': False}
            result['kernel'] = {'banner': layout.banner.rstrip(b'\0').decode().strip(),
                                'slide': hex(kernel.slide), 'phys_base': hex(kernel.phys_base),
                                'page_offset_base': hex(kernel.direct_base),
                                'init_task': hex(kernel.init_virtual)}
            result['stats'] = {'isf_cache_hit': layout_cached, 'bootstrap_cache_hit': bootstrap_cached,
                               'lime_extents': len(memory.ranges), **memory.stats,
                               'seconds': {'symbols': loaded - started, 'index': indexed - loaded,
                                           'bootstrap': bootstrapped - indexed,
                                           'processes': analyzed - bootstrapped,
                                           'total': analyzed - started}}
            result['warnings'] = cache.warnings
            return result
        finally:
            memory.close()


    def render_table(records: list[dict]) -> str:
        def display(value: Any) -> str:
            if value is None:
                return '-'
            if isinstance(value, list):
                return ' | '.join(value) or '-'
            return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' for c in str(value))

        rows = [[display(record[column]) for column in COLUMNS] for record in records]
        widths = [max([len(name)] + [len(row[i]) for row in rows]) for i, name in enumerate(COLUMNS)]
        line = lambda row: '  '.join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        return '\n'.join([line(COLUMNS), line(['-' * width for width in widths]), *map(line, rows)])




    # ---- PodDump acquisition records ----

    def load_manifests(paths):
        """Read real PodDump schema 2. A directory selects nested manifest.json files."""
        sources, targets = [], defaultdict(list)
        expanded = []
        for path in paths:
            path = Path(path).resolve()
            expanded.extend(sorted(path.rglob('manifest.json')) if path.is_dir() else [path])
        for path in sorted(set(expanded)):
            raw = path.read_bytes()
            data = json.loads(raw)
            if data.get('tool', '').lower() != 'poddump':
                if len(expanded) == 1:
                    raise AnalysisError(f'Not a PodDump manifest: {path}')
                continue
            if data.get('schema', data.get('schema_version')) != 2 or not isinstance(data.get('processes'), list):
                raise AnalysisError(f'Unsupported PodDump schema: {path}')
            source = {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
                      'node': data.get('node'), 'boot_id': data.get('boot_id'),
                      'pod_uid': data.get('pod_uid'), 'begin_ns': data.get('begin_ns'),
                      'end_ns': data.get('end_ns'), 'version': data.get('version')}
            sources.append(source)
            for process in data['processes']:
                item = process.get('identity', {})
                pid = item.get('pid')
                if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                    raise AnalysisError(f'Invalid host PID in {path}')
                targets[pid].append({'manifest': str(path), 'identity': item,
                                     'status': process.get('status'), 'file': process.get('file'),
                                     'node': source['node'], 'boot_id': source['boot_id'],
                                     'pod_uid': source['pod_uid'],
                                     'thread_identities': process.get('details', {}).get('thread_identities', [])})
        if not sources:
            raise AnalysisError('No PodDump manifests found')
        return sources, dict(targets)


    def match_manifest(record, evidence, inputs, kernel_source, ticks):
        matches = []
        for item in inputs:
            checks, conflicts, unknown = {}, [], []
            expected = item['identity']
            pairs = {'boot_id': (item.get('boot_id'), kernel_source.get('boot_id')),
                     'node': (item.get('node'), kernel_source.get('node')),
                     'pod_uid': (item.get('pod_uid'), record.get('pod_uid')),
                     'container_id': (expected.get('container_id'), record.get('container_id')),
                     'starttime_ticks': (expected.get('starttime'),
                                         evidence.get('start_boottime_ns', -1) * ticks // 1_000_000_000
                                         if evidence.get('start_boottime_ns') is not None else None)}
            for name, (wanted, observed) in pairs.items():
                if wanted is None or observed is None or wanted == '' or observed == '':
                    checks[name] = 'unverified'
                    unknown.append(name)
                else:
                    equal = str(wanted) == str(observed)
                    checks[name] = 'match' if equal else 'mismatch'
                    if not equal:
                        conflicts.append(name)
            # Empty container fields are not positive identity evidence.
            status = 'conflict' if conflicts else 'matched' if not unknown else 'unverified'
            matches.append({**item, 'match_status': status, 'checks': checks,
                            'conflicts': conflicts, 'unverified_fields': unknown})
        return matches


    def acquisition_metadata(dump, cache):
        """Bind an adjacent acquisition record to this dump, including moved bundles."""
        manifest = dump.parent / 'manifest.json'
        if manifest.is_file():
            data = json.loads(manifest.read_bytes())
            expected = data.get('lime_sha256')
            if expected is None:
                return data, manifest, False
            record = manifest
        else:
            record = dump.parent / 'collection.json'
            if not record.is_file():
                return {}, None, False
            data = json.loads(record.read_bytes())
            expected = data.get('kernel_sha256')
        if not isinstance(expected, str) or len(expected) != 64:
            raise AnalysisError('Collection record has no usable kernel SHA-256')
        try:
            int(expected, 16)
        except ValueError as exc:
            raise AnalysisError('Invalid kernel SHA-256 in collection record') from exc
        before = identity.file_identity(dump)
        key = {'dump': before, 'sha256': expected.lower()}
        cached = cache.get('verified_payload', key)
        if not cached or cached.get('sha256') != expected.lower():
            digest = hashlib.sha256()
            with dump.open('rb') as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    digest.update(block)
            if identity.file_identity(dump) != before:
                raise AnalysisError('Dump changed while verifying collection record')
            if digest.hexdigest() != expected.lower():
                raise AnalysisError('Dump SHA-256 differs from collection record; refusing process attribution')
            cache.put('verified_payload', key, {'sha256': digest.hexdigest()})
        if data.get('boot_id_after', data.get('boot_id')) != data.get('boot_id'):
            raise AnalysisError('Collection crosses different boot IDs')
        if record == manifest:
            return data, manifest, True
        return {'artifact': dump.name, 'file_bytes': before['size'],
                'lime_sha256': expected.lower(),
                'source': {'node': data.get('node'), 'boot_id': data.get('boot_id')},
                'metadata_origin': 'verified_collection_record'}, record, True


    # ---- Tasks and threads ----

    class TaskCatalog:
        def __init__(self, reader, process_result, max_tasks=1_000_000):
            self.r, self.l, self.max_tasks = reader, reader.layout, max_tasks
            self.identities = {p['host_pid']: p for p in process_result['records']}
            self.evidence = {p['host_pid']: p for p in process_result['evidence']}
            self.tasks = {pid: int(e['task_address'], 16) for pid, e in self.evidence.items()}
            self.complete = process_result['task_list_closed'] and not process_result['errors']

        def threads(self, pid, task):
            r, l = self.r, self.l
            yield task, pid
            signal = r.value(task, 'task_struct', 'signal')
            if not signal:
                return
            head = signal + l.off('signal_struct', 'thread_head')
            current = r.uint(head)
            seen, previous = set(), head
            while current != head:
                if not current or current in seen or len(seen) >= self.max_tasks:
                    raise AnalysisError('Thread list cycle/limit/null')
                seen.add(current)
                next_node, backward = struct.unpack('<QQ', r.read(current, 16))
                if backward != previous:
                    raise AnalysisError('Thread list backlink mismatch')
                thread = current - l.off('task_struct', 'thread_node')
                if thread != task:
                    tid = self.r.base.i32(thread + self.r.base.layout.off('task_struct', 'pid'))
                    tgid = self.r.base.i32(thread + self.r.base.layout.off('task_struct', 'tgid'))
                    if tid <= 0 or tgid != pid:
                        raise AnalysisError('Thread PID/TGID mismatch')
                    yield thread, tid
                previous, current = current, next_node
    return _Component(**locals())

_components['process_identity'] = _load_process_identity()


# ---- process_network ----
def _load_process_network():
    """Network endpoints, sockets, communication peers and NAT."""

    import ipaddress
    import struct
    from collections import defaultdict
    AnalysisError = _components['kernel_io'].AnalysisError; FieldAccess = _components['kernel_io'].FieldAccess; ContentCapture = _components['kernel_io'].ContentCapture; content_layout = _components['kernel_io'].content_layout; page_physical = _components['kernel_io'].page_physical


    CONTENT_FIELDS = {
        'sock': 'sk_receive_queue sk_write_queue tcp_rtx_queue.rb_node',
        'udp_sock': 'reader_queue', 'sk_buff_head': 'next prev qlen',
        'sk_buff': 'next prev rbnode len data_len data head tail end cb transport_header headers.transport_header',
        'skb_shared_info': 'nr_frags frags frag_list',
        'skb_frag_t': 'netmem bv_page offset len bv_offset bv_len', 'page': '',
        'tcp_sock': 'copied_seq rcv_nxt snd_una snd_nxt write_seq out_of_order_queue.rb_node',
        'tcp_skb_cb': 'seq end_seq tcp_flags', 'unix_skb_parms': 'consumed',
        'rb_node': 'rb_left rb_right',
    }


    class SocketContents:
        """Recover referenced socket queues, keeping skb boundaries and TCP sequence.

        Payload buffers are not a historical packet capture. Send queues and user
        requests never prove peer delivery. Sequence gaps/overlap remain explicit.
        """
        def __init__(self, reader, layout, budget):
            self.r, self.l, self.budget = reader, layout, budget
            self.a = FieldAccess(reader, layout)

        @staticmethod
        def layout(path, cache):
            return content_layout(path, cache, CONTENT_FIELDS, ('vmemmap_base',), 'socket_content_isf')

        def queue(self, head):
            a = self.a
            node, prev, seen = a.value(head, 'sk_buff_head', 'next'), head, set()
            while node != head:
                if not node or node in seen or len(seen) >= self.budget.nodes:
                    raise AnalysisError('Socket queue cycle/null/node limit')
                seen.add(node)
                if a.value(node, 'sk_buff', 'prev') != prev:
                    raise AnalysisError('Socket queue backlink mismatch')
                yield node
                prev, node = node, a.value(node, 'sk_buff', 'next')
            if a.value(head, 'sk_buff_head', 'prev') != prev or a.value(head, 'sk_buff_head', 'qlen') != len(seen):
                raise AnalysisError('Socket queue tail/length mismatch')

        def tree(self, root):
            todo, seen = [root], set()
            while todo:
                node = todo.pop()
                if not node:
                    continue
                if node in seen or len(seen) >= self.budget.nodes:
                    raise AnalysisError('Socket skb tree cycle/node limit')
                seen.add(node)
                yield node - self.l.off('sk_buff', 'rbnode')
                todo.extend((self.a.value(node, 'rb_node', 'rb_right'), self.a.value(node, 'rb_node', 'rb_left')))

        def pieces(self, skb, seen=None, depth=0):
            """skb_copy_bits layout, with separate physical provenance for fragments."""
            seen = set() if seen is None else seen
            if skb in seen or len(seen) >= self.budget.nodes or depth > 32:
                raise AnalysisError('skb frag_list cycle/depth/node limit')
            seen.add(skb)
            a, l = self.a, self.l
            length, nonlinear, data, head, tail, end = (a.value(skb, 'sk_buff', f)
                for f in ('len', 'data_len', 'data', 'head', 'tail', 'end'))
            linear = length - nonlinear
            if not 0 <= nonlinear <= length <= 16 * 1024 * 1024 or not head <= data <= head + tail <= head + end or data + linear != head + tail:
                raise AnalysisError('Invalid skb linear/nonlinear allocation bounds')
            if linear:
                yield 0, linear, data, False, {'skb_address': hex(skb), 'storage': 'linear'}
            if not nonlinear:
                return
            info = head + end
            count, frag_size = a.value(info, 'skb_shared_info', 'nr_frags'), l.sizes.get('skb_frag_t', 0)
            if not frag_size or count > l.field('skb_shared_info', 'frags')['size'] // frag_size:
                raise AnalysisError('Invalid skb fragment count')
            position = linear
            for i in range(count):
                frag = info + l.off('skb_shared_info', 'frags') + i * frag_size
                field = 'netmem' if l.has('skb_frag_t', 'netmem') else 'bv_page'
                page = a.value(frag, 'skb_frag_t', field)
                offset = a.value(frag, 'skb_frag_t', 'offset' if l.has('skb_frag_t', 'offset') else 'bv_offset')
                size = a.value(frag, 'skb_frag_t', 'len' if l.has('skb_frag_t', 'len') else 'bv_len')
                if position + size > length or offset + size > 16 * 1024 * 1024:
                    raise AnalysisError('Fragment exceeds skb data bounds')
                if field == 'netmem' and page & 1:
                    raise AnalysisError('Device net_iov fragment is not a RAM page')
                yield position, size, page_physical(self.r, a, page) + offset, True, {
                    'skb_address': hex(skb), 'fragment_address': hex(frag), 'page_address': hex(page), 'storage': 'page_fragment'}
                position += size
            child = a.value(info, 'skb_shared_info', 'frag_list')
            while child:
                child_len = a.value(child, 'sk_buff', 'len')
                if position + child_len > length:
                    raise AnalysisError('frag_list exceeds parent skb length')
                for off, n, address, physical, source in self.pieces(child, seen, depth + 1):
                    yield position + off, n, address, physical, source
                position += child_len
                child = a.value(child, 'sk_buff', 'next')
            if position != length:
                raise AnalysisError('skb nonlinear length not fully represented')

        def packet(self, skb, role, socket, capture, seq):
            a, l = self.a, self.l
            out = {'skb_address': hex(skb), 'queue': role, 'extent_indices': []}
            first = len(capture.extents)
            try:
                length = a.value(skb, 'sk_buff', 'len')
                start, end = 0, length
                if socket.get('protocol') == 'tcp':
                    cb = skb + l.off('sk_buff', 'cb')
                    begin, finish, flags = (a.value(cb, 'tcp_skb_cb', f) for f in ('seq', 'end_seq', 'tcp_flags'))
                    syn, fin = bool(flags & 2), bool(flags & 1)
                    if ((finish - begin) & 0xffffffff) != length + syn + fin:
                        raise AnalysisError('TCP control sequence differs from skb payload length')
                    data_seq = (begin + syn) & 0xffffffff
                    out.update(seq=begin, end_seq=finish, data_seq=data_seq, tcp_flags=flags)
                    if role == 'receive_unread':
                        delta = (seq['copied_seq'] - data_seq) & 0xffffffff
                        start = min(length, delta) if delta < 1 << 31 else 0
                    elif role in ('send_queue', 'retransmit_queue'):
                        delta = (seq['snd_una'] - data_seq) & 0xffffffff
                        start = min(length, delta) if delta < 1 << 31 else 0
                    out['payload_seq'] = (data_seq + start) & 0xffffffff
                elif socket.get('family') == 1 and socket.get('socket_type') == 1:
                    start = a.value(skb + l.off('sk_buff', 'cb'), 'unix_skb_parms', 'consumed')
                    if start > length:
                        raise AnalysisError('UNIX consumed count exceeds skb length')
                elif socket.get('protocol') == 'udp':
                    data, head = (a.value(skb, 'sk_buff', f) for f in ('data', 'head'))
                    transport = a.value(skb, 'sk_buff', 'transport_header' if l.has('sk_buff', 'transport_header') else 'headers.transport_header')
                    header = head + transport
                    src, dst, udp_length, checksum = struct.unpack('!4H', self.r.read(header, 8))
                    if udp_length < 8 or data < header or data > header + 8:
                        raise AnalysisError('Unsupported UDP header/data placement')
                    start = max(0, header + 8 - data)
                    if length - start != udp_length - 8:
                        raise AnalysisError('UDP aggregate/length mismatch; no single datagram asserted')
                    out.update(source_port=src, destination_port=dst, udp_length=udp_length)
                out.update(skb_length=length, consumed_prefix_bytes=start, payload_length=end - start)
                for off, n, address, physical, source in self.pieces(skb):
                    lo, hi = max(start, off), min(end, off + n)
                    if hi > lo:
                        capture.read(address + lo - off, hi - lo, lo - start, physical=physical,
                                     queue=role, packet_address=hex(skb), **source)
                out['layout_complete'] = True
            except AnalysisError as exc:
                out.update(layout_complete=False, error=str(exc))
            out['extent_indices'] = list(range(first, len(capture.extents)))
            return out

        def recover(self, sk, socket, file_addresses):
            capture = ContentCapture(self.r, self.budget)
            out = {'sk_address': hex(sk), 'file_addresses': sorted(file_addresses),
                   'family': socket.get('family'), 'protocol': socket.get('protocol'),
                   'local': socket.get('local'), 'remote': socket.get('remote'),
                   'queues': [], 'packets': [], 'sequences': None}
            if socket.get('state') == 'LISTEN':
                return {**out, **capture.result(), 'status': 'listening_socket_not_data_queue'}
            tcp = socket.get('protocol') == 'tcp' and socket.get('socket_protocol') != 'mptcp'
            udp = socket.get('protocol') == 'udp'
            unix = socket.get('family') == 1 and socket.get('socket_type') in (1, 2, 5)
            if not (tcp or udp or unix):
                return {**out, **capture.result(), 'status': 'unsupported_socket_layout'}
            try:
                queues = [('receive_unread', sk + self.l.off('sock', 'sk_receive_queue'), False)]
                if tcp:
                    out['sequences'] = {f: self.a.value(sk, 'tcp_sock', f)
                        for f in ('copied_seq', 'rcv_nxt', 'snd_una', 'snd_nxt', 'write_seq')}
                    queues += [('send_queue', sk + self.l.off('sock', 'sk_write_queue'), False),
                        ('retransmit_queue', self.a.value(sk, 'sock', 'tcp_rtx_queue.rb_node'), True),
                        ('receive_out_of_order', self.a.value(sk, 'tcp_sock', 'out_of_order_queue.rb_node'), True)]
                if udp:
                    queues.append(('udp_reader_queue', sk + self.l.off('udp_sock', 'reader_queue'), False))
                for role, root, tree in queues:
                    q = {'role': role, 'address': hex(root), 'complete': False, 'packet_count': 0}
                    out['queues'].append(q)
                    try:
                        for skb in (self.tree(root) if tree else self.queue(root)):
                            out['packets'].append(self.packet(skb, role, socket, capture, out['sequences']))
                            q['packet_count'] += 1
                        q['complete'] = True
                    except AnalysisError as exc:
                        q['error'] = str(exc)
            except AnalysisError as exc:
                capture.errors.append(str(exc))
            out.update(capture.result())
            out['status'] = 'partial' if (capture.errors or capture.limit_reached or
                any(not q['complete'] for q in out['queues']) or any(not p['layout_complete'] for p in out['packets']) or
                any(e['status'] != 'recovered' for e in capture.extents)) else 'read_in_queue_scope'
            return out


    # ---- Endpoints and connection keys ----

    TCP_STATES = {1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
                  5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
                  9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING', 12: 'NEW_SYN_RECV'}

    def normalize_ip(raw):
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(address)


    def tuple_key(proto, local, remote):
        return proto, local['address'], local['port'], remote['address'], remote['port']


    def reverse_key(key):
        return key[0], key[3], key[4], key[1], key[2]


    def endpoint(address, port):
        return {'address': address, 'port': port}


    def namespace_compatible(a, b):
        """Loopback/link-local tuples are meaningful only in a known equal netns."""
        local_addresses = [ipaddress.ip_address(x) for x in (a['local']['address'], a['remote']['address'])]
        scoped = any(x.is_loopback or x.is_link_local for x in local_addresses)
        if scoped:
            return a.get('netns_address') is not None and a.get('netns_address') == b.get('netns_address')
        # Ordinary addresses can cross namespaces on this node. Multiple matches stay ambiguous.
        return True


    # ---- NAT connections ----


    class ConntrackIndex:
        def __init__(self, reader):
            self.r, self.l = reader, reader.layout
            self.ct_index = defaultdict(list)
            self.conntrack = {'status': 'not_analyzed', 'errors': [], 'entries': 0}

        def module_symbols(self, wanted):
            r, l = self.r, self.l
            found = {name: r.symbol(name) for name in wanted if name in l.symbols}
            if len(found) == len(wanted):
                return found
            head = r.symbol('modules')
            current, seen, previous = r.uint(head), set(), head
            while current != head:
                if not current or current in seen or len(seen) >= 4096:
                    raise AnalysisError('Module list cycle/limit/null')
                seen.add(current)
                following, backward = struct.unpack('<QQ', r.read(current, 16))
                if backward != previous:
                    raise AnalysisError('Module list backlink mismatch')
                module = current - l.off('module', 'list')
                name = r.bytes_field(module, 'module', 'name').split(b'\0')[0]
                if name == b'nf_conntrack':
                    kallsyms = r.value(module, 'module', 'kallsyms')
                    count = r.value(kallsyms, 'mod_kallsyms', 'num_symtab')
                    table = r.value(kallsyms, 'mod_kallsyms', 'symtab')
                    strings = r.value(kallsyms, 'mod_kallsyms', 'strtab')
                    if not 0 < count <= 200000:
                        raise AnalysisError('Module symbol count outside bound')
                    size = l.sizes['Elf64_Sym']
                    for i in range(count):
                        symbol = table + i * size
                        offset = r.value(symbol, 'Elf64_Sym', 'st_name')
                        value = r.value(symbol, 'Elf64_Sym', 'st_value')
                        if offset > 16 * 1024 * 1024:
                            raise AnalysisError('Module symbol name offset outside bound')
                        if value:
                            text = r.cstring(strings + offset).decode('ascii', 'replace')
                            if text in wanted:
                                found[text] = value
                    break
                previous, current = current, following
            return found

        def ct_tuple(self, address):
            r = self.r
            family = r.value(address, 'nf_conntrack_tuple', 'src.l3num')
            if family not in (2, 10):
                return None
            proto = r.value(address, 'nf_conntrack_tuple', 'dst.protonum')
            if proto not in (6, 17):
                return None
            size = 4 if family == 2 else 16
            source = normalize_ip(r.bytes_field(address, 'nf_conntrack_tuple', 'src.u3', size))
            dest = normalize_ip(r.bytes_field(address, 'nf_conntrack_tuple', 'dst.u3', size))
            sport = int.from_bytes(r.bytes_field(address, 'nf_conntrack_tuple', 'src.u.all'), 'big')
            dport = int.from_bytes(r.bytes_field(address, 'nf_conntrack_tuple', 'dst.u.all'), 'big')
            return ('tcp' if proto == 6 else 'udp', source, sport, dest, dport)

        def index_conntrack(self, max_entries=1_000_000, max_buckets=1_048_576):
            r, l = self.r, self.l
            errors, count, seen_connections = [], 0, set()
            buckets_read = 0
            try:
                symbols = self.module_symbols(('nf_conntrack_hash', 'nf_conntrack_htable_size'))
                if len(symbols) != 2:
                    self.conntrack = {'status': 'unavailable_symbols', 'entries': 0, 'errors': [],
                                      'reason': 'Kernel/module symbols absent in acquired bytes'}
                    return
                base = r.uint(symbols['nf_conntrack_hash'])
                buckets = r.uint(symbols['nf_conntrack_htable_size'], 4)
                if not base or not 0 < buckets <= max_buckets:
                    raise AnalysisError(f'Conntrack hash invalid or exceeds bucket limit: {buckets}')
                hash_size = l.sizes['nf_conntrack_tuple_hash']
                for first in range(0, buckets, 512):
                    try:
                        data = r.read(base + first * 8, min(512, buckets - first) * 8)
                    except AnalysisError as exc:
                        errors.append({'bucket_start': first, 'error': str(exc)})
                        continue
                    buckets_read += len(data) // 8
                    for index, (pointer,) in enumerate(struct.iter_unpack('<Q', data)):
                        bucket = first + index
                        visited = set()
                        while pointer and not pointer & 1:
                            try:
                                if pointer in visited or count >= max_entries * 2:
                                    raise AnalysisError('Conntrack chain cycle/entry limit')
                                visited.add(pointer)
                                count += 1
                                th = pointer - l.off('nf_conntrack_tuple_hash', 'hnnode')
                                tup = th + l.off('nf_conntrack_tuple_hash', 'tuple')
                                direction = r.value(tup, 'nf_conntrack_tuple', 'dst.dir')
                                if direction not in (0, 1):
                                    raise AnalysisError('Invalid conntrack tuple direction')
                                ct = th - l.off('nf_conn', 'tuplehash') - direction * hash_size
                                following = r.uint(pointer)
                                if ct not in seen_connections:
                                    seen_connections.add(ct)
                                    original = self.ct_tuple(ct + l.off('nf_conn', 'tuplehash') + l.off('nf_conntrack_tuple_hash', 'tuple'))
                                    reply = self.ct_tuple(ct + l.off('nf_conn', 'tuplehash') + hash_size + l.off('nf_conntrack_tuple_hash', 'tuple'))
                                    if original and reply:
                                        net = r.value(ct, 'nf_conn', 'ct_net.net')
                                        item = {'address': hex(ct), 'original': original, 'reply': reply,
                                                'netns_address': hex(net), 'zone': r.value(ct, 'nf_conn', 'zone.id'),
                                                'status_bits': r.value(ct, 'nf_conn', 'status'),
                                                'translated': original != reverse_key(reply)}
                                        # Both socket-visible orientations, before and after NAT.
                                        for key in set((original, reply, reverse_key(original), reverse_key(reply))):
                                            self.ct_index[key].append(item)
                                pointer = following
                            except AnalysisError as exc:
                                errors.append({'bucket': bucket, 'error': str(exc)})
                                break
                        if pointer & 1 and pointer >> 1 != bucket:
                            errors.append({'bucket': bucket, 'error': 'nulls marker changed during acquisition'})
                self.conntrack = {'status': 'partial' if errors else 'complete_in_hash',
                                  'entries': len(seen_connections), 'buckets': buckets,
                                  'buckets_read': buckets_read, 'errors': errors}
            except AnalysisError as exc:
                self.conntrack = {'status': 'unavailable' if not count else 'partial',
                                  'entries': len(seen_connections), 'errors': errors + [{'error': str(exc)}]}


    # ---- Sockets and peers ----


    class SocketRelations:
        def __init__(self, reader, files, owners, conntrack):
            self.r, self.l, self.files, self.owners = reader, reader.layout, files, owners
            self.ct_index = conntrack
            self.sockets = {}
            self.socket_files, self.subflow_parents = defaultdict(set), defaultdict(set)
            self.socket_index, self.bound_index = defaultdict(list), defaultdict(list)

        def index_sockets(self):
            for address, file in self.files.items():
                if file.get('kind') == 'socket' and file.get('sk_address'):
                    self.socket_files[int(file['sk_address'], 16)].add(address)
            for sk in list(self.socket_files):
                self.sockets[sk] = self.decode_socket(sk)
            for sk, value in list(self.sockets.items()):
                if value.get('socket_protocol') == 'mptcp':
                    self.index_mptcp(sk, value)
            for sk, value in self.sockets.items():
                if value.get('protocol') in ('tcp', 'udp'):
                    if not value.get('subflow_sk_addresses'):
                        self.socket_index[tuple_key(value['protocol'], value['local'], value['remote'])].append(sk)
                    self.bound_index[(value['protocol'], value['local']['port'])].append(sk)

        def decode_socket(self, sk):
            r, l = self.r, self.l
            result = {'sk_address': hex(sk), 'errors': []}
            try:
                common = sk + l.off('sock', '__sk_common')
                family = r.value(common, 'sock_common', 'skc_family')
                state = r.value(common, 'sock_common', 'skc_state')
                result.update(family=family, socket_type=r.value(sk, 'sock', 'sk_type'), state_number=state)
                net = r.value(common, 'sock_common', 'skc_net.net')
                result['netns_address'] = hex(net) if net else None
                result['net_namespace_inum'] = r.value(net, 'net', 'ns.inum') if net else None
                result['receive_queue_packets'] = r.value(sk, 'sock', 'sk_receive_queue.qlen')
                result['write_queue_packets'] = r.value(sk, 'sock', 'sk_write_queue.qlen')
                if family in (2, 10):
                    proto = r.value(sk, 'sock', 'sk_protocol')
                    result['socket_protocol_number'] = proto
                    result['socket_protocol'] = {6: 'tcp', 17: 'udp', 262: 'mptcp'}.get(proto, str(proto))
                    result['protocol'] = {6: 'tcp', 17: 'udp', 262: 'tcp'}.get(proto, f'ip_protocol_{proto}')
                    result['state'] = TCP_STATES.get(state, str(state)) if proto in (6, 262) else str(state)
                    result['bound_device_index'] = r.value(common, 'sock_common', 'skc_bound_dev_if')
                    if family == 2:
                        local = normalize_ip(r.bytes_field(common, 'sock_common', 'skc_rcv_saddr'))
                        remote = normalize_ip(r.bytes_field(common, 'sock_common', 'skc_daddr'))
                        if local == '0.0.0.0':
                            # A wildcard bound UDP socket may have a selected source address.
                            selected = normalize_ip(r.bytes_field(sk, 'inet_sock', 'inet_saddr'))
                            result['selected_source_address'] = selected
                    else:
                        raw_local = r.bytes_field(common, 'sock_common', 'skc_v6_rcv_saddr', 16)
                        raw_remote = r.bytes_field(common, 'sock_common', 'skc_v6_daddr', 16)
                        local, remote = normalize_ip(raw_local), normalize_ip(raw_remote)
                        result['raw_ipv6_addresses'] = {'local': str(ipaddress.IPv6Address(raw_local)),
                                                         'remote': str(ipaddress.IPv6Address(raw_remote))}
                        result['ipv6_only'] = bool(r.value(common, 'sock_common', 'skc_ipv6only'))
                    lport = r.value(common, 'sock_common', 'skc_num')
                    dport = int.from_bytes(r.bytes_field(common, 'sock_common', 'skc_dport'), 'big')
                    result['local'], result['remote'] = endpoint(local, lport), endpoint(remote, dport)
                    result['connected'] = bool(dport and not ipaddress.ip_address(remote).is_unspecified and state != 10)
                elif family == 1:
                    result['protocol'], result['state'] = 'unix', str(state)
                    result['peer_sk_address'] = hex(r.value(sk, 'unix_sock', 'peer'))
                    address = r.value(sk, 'unix_sock', 'addr')
                    if address:
                        length = r.value(address, 'unix_address', 'len')
                        path_offset = l.off('unix_address', 'name') + l.off('sockaddr_un', 'sun_path')
                        size = length - l.off('sockaddr_un', 'sun_path')
                        if not 0 <= size <= 108:
                            raise AnalysisError('Invalid UNIX address length')
                        raw = r.read(address + path_offset, size)
                        result['name_bytes_hex'] = raw.hex()
                        result['name'] = ('@' + raw[1:].decode('utf-8', 'backslashreplace') if raw.startswith(b'\0')
                                          else raw.rstrip(b'\0').decode('utf-8', 'backslashreplace'))
                else:
                    result['protocol'] = f'address_family_{family}'
                    result['peer_status'] = 'unsupported_family'
            except AnalysisError as exc:
                result['errors'].append(str(exc))
            result['status'] = 'partial' if result['errors'] else 'read'
            return result

        def index_mptcp(self, sk, value):
            r, l = self.r, self.l
            flows = set()
            try:
                first = r.value(sk, 'mptcp_sock', 'first')
                if first:
                    flows.add(first)
                head = sk + l.off('mptcp_sock', 'conn_list')
                current, previous, seen = r.uint(head), head, set()
                while current != head:
                    if not current or current in seen or len(seen) >= 4096:
                        raise AnalysisError('MPTCP subflow cycle/limit/null')
                    seen.add(current)
                    following, backward = struct.unpack('<QQ', r.read(current, 16))
                    if backward != previous:
                        raise AnalysisError('MPTCP subflow list backlink mismatch')
                    context = current - l.off('mptcp_subflow_context', 'node')
                    if r.value(context, 'mptcp_subflow_context', 'conn') != sk:
                        raise AnalysisError('MPTCP subflow owner mismatch')
                    flow = r.value(context, 'mptcp_subflow_context', 'tcp_sock')
                    if flow:
                        flows.add(flow)
                    previous, current = current, following
                value['subflow_status'] = 'read'
            except AnalysisError as exc:
                value['errors'].append(str(exc))
                value['status'], value['subflow_status'] = 'partial', 'partial'
            value['subflow_sk_addresses'] = [hex(f) for f in sorted(flows) if f != sk]
            for flow in flows - {sk}:
                self.subflow_parents[flow].add(sk)
                self.socket_files[flow].update(self.socket_files[sk])
                if flow not in self.sockets:
                    self.sockets[flow] = self.decode_socket(flow)

        def socket_owners(self, sk, pid):
            owners = self.owners(self.socket_files.get(sk, ()), pid)
            if sk in self.subflow_parents:
                for owner in owners:
                    owner['ownership'] = 'mptcp_parent_fd'
                    owner['parent_sk_addresses'] = [hex(p) for p in sorted(self.subflow_parents[sk])]
            return owners

        def peers(self, sk, pid):
            socket = self.sockets[sk]
            result = {'peers': [], 'conntrack': [], 'bound_endpoint_candidates': [], 'resolution': 'unresolved'}
            if socket.get('protocol') == 'unix':
                peer = int(socket.get('peer_sk_address', '0'), 16)
                if peer:
                    result['peers'].append({'method': 'unix_peer_pointer', 'confidence': 'kernel_pointer',
                                            'sk_address': hex(peer), 'owners': self.socket_owners(peer, pid),
                                            'reciprocal': self.sockets.get(peer, {}).get('peer_sk_address') == hex(sk)})
                    result['resolution'] = 'peer_object_read' if self.socket_files.get(peer) else 'peer_without_indexed_fd_owner'
                else:
                    result['resolution'] = 'no_current_peer_pointer'
                return result
            if socket.get('protocol') not in ('tcp', 'udp'):
                result['resolution'] = 'unsupported_family_or_protocol'
                return result
            if not socket.get('connected'):
                result['resolution'] = 'listening_or_unconnected'
                return result
            key = tuple_key(socket['protocol'], socket['local'], socket['remote'])
            candidates = [other for other in self.socket_index.get(reverse_key(key), []) if
                          other != sk and namespace_compatible(socket, self.sockets[other]) and
                          self.sockets[other].get('connected')]
            for other in candidates:
                result['peers'].append({'method': 'reciprocal_socket_tuple',
                                        'confidence': 'unique_tuple_candidate' if len(candidates) == 1 else 'ambiguous_tuple_candidate',
                                        'sk_address': hex(other), 'owners': self.socket_owners(other, pid),
                                        'net_namespace_inum': self.sockets[other].get('net_namespace_inum')})
            for ct in self.ct_index.get(key, []):
                original, reply = tuple(ct['original']), tuple(ct['reply'])
                # Reverse translated leg is the peer socket; never equate listeners with connected peers.
                if key in (original, reverse_key(reply)):
                    opposite_keys = {reply, reverse_key(original)}
                else:
                    opposite_keys = {original, reverse_key(reply)}
                ct_peers = sorted({other for k in opposite_keys for other in self.socket_index.get(k, [])
                                   if other != sk and self.sockets[other].get('connected') and
                                   namespace_compatible(socket, self.sockets[other])})
                result['conntrack'].append({**ct, 'peer_candidates': [
                    {'sk_address': hex(other), 'owners': self.socket_owners(other, pid)} for other in ct_peers],
                    'confidence': 'conntrack_mapping_candidate',
                    'namespace_note': 'Conntrack may belong to a forwarding namespace; zones and namespaces retained'})
            # A UDP server normally has no connected tuple; a listener is never the
            # established peer. Expose possible local endpoint owners in a separate
            # list, explicitly without claiming delivery, accept(), or packet history.
            destinations = {(key[3], key[4])}
            for ct in result['conntrack']:
                original, reply = tuple(ct['original']), tuple(ct['reply'])
                destinations.add((reply[1], reply[2]) if key in (original, reverse_key(reply)) else (original[1], original[2]))
            for host, port in sorted(destinations):
                for other in self.bound_index.get((socket['protocol'], port), []):
                    value = self.sockets[other]
                    if other == sk or value.get('connected'):
                        continue
                    bound = value['local']['address']
                    address = ipaddress.ip_address(host)
                    wildcard = ipaddress.ip_address(bound).is_unspecified
                    same_family = value['family'] == (2 if address.version == 4 else 10)
                    dualstack = value['family'] == 10 and not value.get('ipv6_only', True)
                    if bound != host and not (wildcard and (same_family or dualstack)):
                        continue
                    if not namespace_compatible(socket, value):
                        continue
                    result['bound_endpoint_candidates'].append({
                        'sk_address': hex(other), 'owners': self.socket_owners(other, pid),
                        'destination': endpoint(host, port), 'method': 'bound_address_port',
                        'confidence': 'possible_endpoint_only'})
            if result['peers']:
                result['resolution'] = 'tuple_candidates'
            elif any(c['peer_candidates'] for c in result['conntrack']):
                result['resolution'] = 'conntrack_candidates'
            else:
                result['resolution'] = 'no_peer_owner_in_acquired_scope'
            result['history'] = 'current_kernel_state_only'
            return result

        def network_relations(self, sk, pid):
            result = self.peers(sk, pid)
            remote = []
            for peer in result['peers']:
                for owner in peer['owners']:
                    remote.append({**owner, 'peer_sk_address': peer['sk_address'],
                                   'method': peer['method'], 'confidence': peer['confidence']})
            for ct in result['conntrack']:
                for peer in ct['peer_candidates']:
                    for owner in peer['owners']:
                        remote.append({**owner, 'peer_sk_address': peer['sk_address'],
                                       'method': 'conntrack_original_reply',
                                       'confidence': 'conntrack_mapping_candidate',
                                       'conntrack_address': ct.get('address'), 'zone': ct['zone']})
            result['remote_processes'] = remote
            return result
    return _Component(**locals())

_components['process_network'] = _load_process_network()


# ---- memory_context ----
def _load_memory_context():
    """Virtual mappings, address-space owners and optional physical sharing."""

    import bisect
    import struct
    import gzip
    import lzma
    import json
    identity = _components['kernel_io']
    import time
    from dataclasses import dataclass
    AnalysisError = _components['kernel_io'].AnalysisError
    MemoryInputs = _components['analysis_contracts'].MemoryInputs; MappingSnapshot = _components['analysis_contracts'].MappingSnapshot; StageResult = _components['analysis_contracts'].StageResult; collect_stage = _components['analysis_contracts'].collect_stage
    from types import MappingProxyType
    from collections import defaultdict


    # ---- Physical intervals ----

    PAGE = 4096

    PFN_MASK = 0x000ffffffffff000

    TABLE = struct.Struct('<512Q')

    def union_intervals(intervals):
        result = []
        for start, end in sorted(intervals):
            if start >= end:
                continue
            if result and start <= result[-1][1]:
                result[-1] = (result[-1][0], max(end, result[-1][1]))
            else:
                result.append((start, end))
        return result

    def interval_pages(intervals):
        if isinstance(intervals, set):
            if all(isinstance(value, int) for value in intervals):
                return len(intervals)
            intervals = [(value, value + 1) if isinstance(value, int) else value for value in intervals]
        return sum(end - start for start, end in union_intervals(intervals))

    def add_physical(intervals, start, end):
        intervals.add(start if end == start + 1 else (start, end))

    def append_piece(ranges, local_va, peer_va, pfn, count, profile):
        """Merge in numeric form while streaming; no repeated hex parsing per page."""
        if ranges:
            prev = ranges[-1]
            size = prev[2] * PAGE
            if prev[3] == profile and prev[0] + size == local_va and prev[1] + size == peer_va:
                prev[2] += count
                physical = prev[4]
                if physical[-1][0] + physical[-1][1] == pfn:
                    physical[-1][1] += count
                else:
                    physical.append([pfn, count])
                return
        ranges.append([local_va, peer_va, count, profile, [[pfn, count]]])

    @dataclass(slots=True)
    class Span:
        mm: int
        vma: int
        va: int
        pfn: int
        count: int
        permissions: int  # bit0 writable, bit1 user-accessible, bit2 executable
        pkey: int
        leaf_shift: int

        @property
        def end(self):
            return self.pfn + self.count

    class PhysicalFilter:
        def __init__(self, spans):
            self.ranges = union_intervals((s.pfn, s.end) for s in spans)
            self.starts = [r[0] for r in self.ranges]
            self.quick = ({pfn for lo, hi in self.ranges for pfn in range(lo, hi)}
                          if sum(hi - lo for lo, hi in self.ranges) <= 500000 else None)

        def intersect(self, start, end):
            index = max(0, bisect.bisect_right(self.starts, start) - 1)
            while index < len(self.ranges):
                lo, hi = self.ranges[index]
                if lo >= end:
                    break
                if hi > start:
                    yield max(start, lo), min(end, hi)
                index += 1

    class SpanIndex:
        """PFN -> compact span indices, retaining only cross-process sharing."""
        def __init__(self, spans, users=None):
            self.spans, self.pages = spans, {}
            for i, span in enumerate(spans):
                for pfn in range(span.pfn, span.end):
                    old = self.pages.get(pfn)
                    if old is None:
                        self.pages[pfn] = i
                    elif isinstance(old, int):
                        self.pages[pfn] = [old, i]
                    else:
                        old.append(i)
            if users is not None:
                self.pages = {pfn: values for pfn, values in self.pages.items()
                    if len({pid for i in ([values] if isinstance(values, int) else values)
                            for pid in users[spans[i].mm]}) > 1}

        def overlaps(self, start, end):
            if end == start + 1:
                values = self.pages.get(start)
                if values is None:
                    return
                for i in ([values] if isinstance(values, int) else values):
                    yield self.spans[i], start, end
                return
            found = set()
            for pfn in range(start, end):
                values = self.pages.get(pfn)
                if isinstance(values, int):
                    found.add(values)
                elif values:
                    found.update(values)
            for i in sorted(found):
                span = self.spans[i]
                yield span, max(start, span.pfn), min(end, span.end)

    def current_permissions(span):
        return {'writable': bool(span.permissions & 1), 'user_accessible': bool(span.permissions & 2),
                'executable': bool(span.permissions & 4), 'protection_key': span.pkey}

    def write_status(vma, span):
        if not vma['flags'] & 2:
            return 'not_writable_in_vma'
        if not span.permissions & 2:
            return 'not_user_accessible_in_page_tables'
        return 'page_tables_allow_write' if span.permissions & 1 else 'write_protected_in_page_tables'


    # ---- Virtual memory areas ----


    def maple_range_slot_count(maximum, last_pivot, node_max, metadata_end):
        # The last slot overlays metadata when the final pivot is the node's bound.
        return metadata_end + 1 if not last_pivot else maximum - 1 if last_pivot == node_max else maximum

    def mapping_permissions(flags):
        return {'read': bool(flags & 1), 'write': bool(flags & 2), 'execute': bool(flags & 4)}

    def walk_vmas(reader, layout, read_value, report_error, max_nodes, mm, meta):
        root = read_value(mm, 'mm_struct', 'mm_mt.ma_root')
        todo, seen, found = [(root, 0, bool(root & 2), 0, (1 << 64) - 1)], set(), []
        while todo:
            entry, depth, is_node, node_min, node_max = todo.pop()
            if not entry:
                continue
            if entry in seen or depth > 31 or len(seen) >= max_nodes:
                raise AnalysisError('Maple tree cycle/depth/node limit')
            seen.add(entry)
            if not is_node:
                if entry < PAGE:
                    raise AnalysisError('Reserved Maple tree value in VMA slot')
                if read_value(entry, 'vm_area_struct', 'vm_mm') != mm:
                    raise AnalysisError('VMA mm backlink mismatch')
                start, end, flags, file, pgoff = (read_value(entry, 'vm_area_struct', n)
                    for n in ('vm_start', 'vm_end', 'vm_flags', 'vm_file', 'vm_pgoff'))
                if start >= end or start % PAGE or end % PAGE:
                    raise AnalysisError('Invalid VMA interval')
                found.append({'address': entry, 'start': start, 'end': end,
                              'flags': flags, 'file': file, 'file_page_offset': pgoff})
                continue
            node, kind = entry & ~255, (entry >> 3) & 15
            if read_value(node, 'maple_node', 'parent') & ~255 == node:
                raise AnalysisError('Retired Maple node')
            if kind == 0:
                member = 'slot'
                count = layout.field('maple_node', member)['size'] // 8
            elif kind in (1, 2):
                member = 'mr64.slot'
                maximum = layout.field('maple_node', member)['size'] // 8
                last_pivot = node + layout.off('maple_node', 'mr64.pivot') + (maximum - 2) * 8
                last = reader.uint(last_pivot)
                count = maple_range_slot_count(maximum, last, node_max,
                    read_value(node, 'maple_node', 'mr64.meta.end') if not last else 0)
                if not 0 < count <= maximum:
                    raise AnalysisError('Maple range slot count invalid')
            elif kind == 3:
                member = 'ma64.slot'
                count = read_value(node, 'maple_node', 'ma64.meta.end') + 1
                if not 0 < count <= layout.field('maple_node', member)['size'] // 8:
                    raise AnalysisError('Maple allocation slot count invalid')
            else:
                raise AnalysisError('Unsupported Maple node type')
            data = reader.read(node + layout.off('maple_node', member), count * 8)
            pivots = (struct.unpack('<' + 'Q' * (count - 1), reader.read(node + layout.off('maple_node',
                       'ma64.pivot' if kind == 3 else 'mr64.pivot'), (count - 1) * 8)) if kind else ())
            lower = node_min
            for i, (value,) in enumerate(struct.iter_unpack('<Q', data)):
                upper = pivots[i] if i < len(pivots) else node_max
                if upper < lower or upper > node_max:
                    raise AnalysisError('Invalid Maple pivot interval')
                if value:
                    todo.append((value, depth + 1, kind >= 2, lower, upper))
                lower = upper + 1
        found.sort(key=lambda v: v['start'])
        if any(a['end'] > b['start'] for a, b in zip(found, found[1:])):
            raise AnalysisError('Overlapping VMA intervals')
        if layout.has('mm_struct', 'map_count') and read_value(mm, 'mm_struct', 'map_count') != len(found):
            report_error('vma_count', 'Maple VMA count differs from mm.map_count', meta)
        return found


    # ---- Memory symbol layout ----

    FIELDS = {
        'task_struct': 'mm', 'mm_struct': 'mm_mt.ma_root pgd map_count',
        'vm_area_struct': 'vm_mm vm_start vm_end vm_flags vm_file vm_pgoff',
        'maple_node': 'parent slot mr64.slot mr64.pivot mr64.meta.end ma64.slot ma64.pivot ma64.meta.end',
    }

    SYMBOLS = ('empty_zero_page', 'huge_zero_pfn', 'sme_me_mask')

    class MemoryLayout:
        @staticmethod
        def load(path, cache, compiler):
            key = {'source': identity.file_identity(path), 'memory_layout': 2}
            data = cache.get('memory_isf', key)
            if data:
                return compiler(data), True
            opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                raw = json.load(stream)
            result = compiler.compile(raw, FIELDS, SYMBOLS)
            cache.put('memory_isf', key, result.data)
            return result, False


    # ---- Page table traversal ----


    class UserPageTables:
        def __init__(self, reader, value, error, max_pages, max_tables, stats):
            self.r, self.value, self.error = reader, value, error
            self.max_pages, self.max_tables, self.stats = max_pages, max_tables, stats
            self.tables, self.zero_ranges, self.page_limit_hit = {}, [], False
            self.user_end = 1 << (56 if reader.levels == 5 else 47)

        def table(self, physical):
            if physical in self.tables:
                data = self.tables[physical]
                if data is None:
                    raise AnalysisError('Page-table page was unavailable in this dump')
                return data
            if len(self.tables) >= self.max_tables:
                raise AnalysisError('Page-table metadata cache limit')
            self.tables[physical] = None
            data = TABLE.unpack(self.r.memory.read(physical, PAGE))
            self.tables[physical] = data
            self.stats['page_table_pages'] += 1
            return data

        @staticmethod
        def append_span(result, span):
            if result:
                old = result[-1]
                if (old.mm == span.mm and old.vma == span.vma and old.end == span.pfn and
                        old.va + old.count * PAGE == span.va and old.permissions == span.permissions and
                        old.pkey == span.pkey and old.leaf_shift == span.leaf_shift):
                    old.count += span.count
                    return
            result.append(span)

        def walk(self, mm, meta, filter=None):
            spans = []
            root = self.r.physical(self.value(mm, 'mm_struct', 'pgd'))
            meta['pgd_physical'] = root
            shifts = ([48] if self.r.levels == 5 else []) + [39, 30, 21, 12]

            def visit(table, level, low, high, writable=True, user=True, executable=True):
                if self.page_limit_hit:
                    return
                shift = shifts[level]
                try:
                    entries = self.table(table)
                except AnalysisError as exc:
                    self.error('page_table', exc, meta, physical=hex(table), virtual_start=hex(low), virtual_end=hex(high))
                    return
                if shift == 12:
                    first, last = (low >> 12) & 511, ((high - 1) >> 12) & 511
                    zero = self.zero_ranges
                    for index in range(first, last + 1):
                        entry = entries[index]
                        if not entry & 1:
                            meta['nonpresent_virtual_pages'] += 1
                            continue
                        if self.stats['present_pages_examined'] >= self.max_pages:
                            self.page_limit_hit = True
                            self.error('present_page_limit', 'Present mapping page budget reached', meta)
                            return
                        self.stats['present_pages_examined'] += 1
                        meta['present_pages'] += 1
                        pfn = (entry & PFN_MASK) >> 12
                        if any(lo <= pfn < hi for lo, hi in zero):
                            self.stats['zero_pages_excluded'] += 1
                            meta['zero_pages_excluded'] += 1
                            continue
                        if filter and filter.quick is not None and pfn not in filter.quick:
                            continue
                        if filter and filter.quick is None and not any(filter.intersect(pfn, pfn + 1)):
                            continue
                        permissions = (int(writable and bool(entry & 2)) |
                                       (int(user and bool(entry & 4)) << 1) |
                                       (int(executable and not bool(entry & (1 << 63))) << 2))
                        va = low + (index - first) * PAGE
                        self.append_span(spans, Span(mm, vma_index, va, pfn, 1, permissions, (entry >> 59) & 15, 12))
                    return
                for index in range((low >> shift) & 511, (((high - 1) >> shift) & 511) + 1):
                    entry = entries[index]
                    base = (low & ~((1 << (shift + 9)) - 1)) | (index << shift)
                    lo, hi = max(low, base), min(high, base + (1 << shift))
                    if not entry & 1:
                        meta['nonpresent_virtual_pages'] += (hi - lo) // PAGE
                        continue  # Includes swap/PROT_NONE; never fabricate PFNs.
                    write, accessible, execute = writable and bool(entry & 2), user and bool(entry & 4), executable and not bool(entry & (1 << 63))
                    physical = entry & PFN_MASK
                    if shift == 12 or (shift in (21, 30) and entry & 128):
                        page_count = (hi - lo) // PAGE
                        remaining = self.max_pages - self.stats['present_pages_examined']
                        if page_count > remaining:
                            page_count = max(0, remaining)
                            self.page_limit_hit = True
                            self.error('present_page_limit', 'Present mapping page budget reached', meta)
                        if not page_count:
                            return
                        self.stats['present_pages_examined'] += page_count
                        meta['present_pages'] += page_count
                        pfn = ((physical & ~((1 << shift) - 1)) + (lo - base)) // PAGE
                        intervals = [(pfn, pfn + page_count)]
                        for zero_lo, zero_hi in self.zero_ranges:
                            clipped = []
                            for begin, end in intervals:
                                if begin < zero_hi and zero_lo < end:
                                    excluded = min(end, zero_hi) - max(begin, zero_lo)
                                    self.stats['zero_pages_excluded'] += excluded
                                    meta['zero_pages_excluded'] += excluded
                                    if begin < zero_lo:
                                        clipped.append((begin, zero_lo))
                                    if zero_hi < end:
                                        clipped.append((zero_hi, end))
                                else:
                                    clipped.append((begin, end))
                            intervals = clipped
                        for begin, end in intervals:
                            for first, last in (filter.intersect(begin, end) if filter else [(begin, end)]):
                                self.append_span(spans, Span(mm, vma_index, lo + (first - pfn) * PAGE, first, last - first,
                                    int(write) | (int(accessible) << 1) | (int(execute) << 2), (entry >> 59) & 15, shift))
                    else:
                        if entry & 128 and shift not in (21, 30):
                            self.error('page_table', 'Invalid large-page marker at upper level', meta)
                            continue
                        visit(physical, level + 1, lo, hi, write, accessible, execute)
                    if self.page_limit_hit:
                        return

            for vma_index, vma in enumerate(meta['vmas']):
                if self.page_limit_hit:
                    self.error('present_page_limit', 'Mapping walk incomplete after global page budget', meta)
                    break
                if vma['flags'] & (0x400 | 0x4000 | 0x10000000):
                    meta['special_mapping_pages_excluded'] += (vma['end'] - vma['start']) // PAGE
                    continue  # PFNMAP/IO/MIXEDMAP can describe devices, not normal RAM.
                lo, hi = vma['start'], min(vma['end'], self.user_end)
                if lo < hi:
                    visit(root, 0, lo, hi)
                else:
                    meta['outside_user_half_pages'] += (vma['end'] - vma['start']) // PAGE
            return spans


    # ---- Memory relationships ----


    class MemoryContext:
        def __init__(self, inputs: MemoryInputs, layout, max_pages=4_000_000, max_ranges=20000,
                     max_nodes=65536, max_tables=65536, paths=True):
            self.inputs, self.r, self.l = inputs, inputs.r, layout
            self.max_pages, self.max_ranges = max_pages, max_ranges
            self.max_nodes, self.max_tables, self.paths = max_nodes, max_tables, paths
            self.mm_users = defaultdict(lambda: defaultdict(list))
            self.pid_mms = defaultdict(set)
            self.mms, self.tables = {}, {}
            self.errors, self.error_count = [], 0
            self.seconds = 0.0
            self.zero_ranges = []
            self.stats = {'processes_in_owner_scope': 0, 'address_spaces': 0, 'page_table_pages': 0,
                          'scanned_address_spaces': 0,
                          'present_pages_examined': 0, 'zero_pages_excluded': 0,
                          'target_spans': 0, 'retained_peer_spans': 0, 'output_ranges': 0, 'output_physical_pieces': 0}
            self.page_reader = UserPageTables(self.r, lambda *a: self.value(*a), self.error, max_pages, max_tables, self.stats)

        @property
        def page_limit_hit(self):
            return self.page_reader.page_limit_hit

        def walk(self, mm, meta, filter=None):
            self.page_reader.zero_ranges = self.zero_ranges
            self.page_reader.max_pages = self.max_pages
            return self.page_reader.walk(mm, meta, filter)

        def vmas(self, mm, meta):
            return walk_vmas(self.r, self.l, self.value, self.error, self.max_nodes, mm, meta)

        def value(self, address, typ, name):
            f = self.l.field(typ, name)
            if not 1 <= f['size'] <= 8:
                raise AnalysisError('Not scalar: ' + typ + '.' + name)
            return self.r.uint(address + f['offset'], f['size'])

        def get_mapping(self, mm):
            """Return/reuse one VMA observation; this service alone writes its cache."""
            if mm not in self.mms:
                meta = {'vmas': [], 'errors': [], 'error_count': 0, 'vma_status': 'unavailable'}
                self.mms[mm] = meta
                try:
                    meta['vmas'] = self.vmas(mm, meta)
                    meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
                except AnalysisError as exc:
                    self.error('execution_vma_walk', exc, meta, mm_address=hex(mm))
            return self.mms[mm]

        def snapshot(self) -> MappingSnapshot:
            return MappingSnapshot(MappingProxyType(self.mms), MappingProxyType(self.mm_users), self.paths, tuple(self.errors))

        def run(self, processes, *, physical=False) -> StageResult:
            """Return memory patches and coverage without modifying supplied process records."""
            return collect_stage(processes, 'memory', self._populate_physical if physical else self._populate_mappings)

        def error(self, scope, exc, meta=None, **location):
            row = {'scope': scope, 'error': str(exc), **location}
            self.error_count += 1
            if len(self.errors) < 128:
                self.errors.append(row)
            if meta is not None:
                meta['error_count'] += 1
                if len(meta['errors']) < 64:
                    meta['errors'].append(row)

        def index_users(self, physical=True):
            for pid, task in self.inputs.tasks.items():
                self.stats['processes_in_owner_scope'] += 1
                try:
                    for thread, tid in self.inputs.threads(pid, task):
                        mm = self.value(thread, 'task_struct', 'mm')
                        if mm:
                            self.mm_users[mm][pid].append(tid)
                            self.pid_mms[pid].add(mm)
                except AnalysisError as exc:
                    self.error('thread_mm_index', exc, pid=pid)
            self.stats['address_spaces'] = len(self.mm_users)
            if not physical:
                return
            # Shared kernel zero pages are not evidence of data exchange between apps.
            try:
                if 'sme_me_mask' in self.l.symbols:
                    if self.r.uint(self.l.symbols['sme_me_mask'] + self.r.base.slide):
                        raise AnalysisError('Encrypted physical-address mappings are unsupported')
                if 'empty_zero_page' in self.l.symbols:
                    pfn = self.r.physical(self.l.symbols['empty_zero_page'] + self.r.base.slide) // PAGE
                    self.zero_ranges.append((pfn, pfn + 1))
                if 'huge_zero_pfn' in self.l.symbols:
                    pfn = self.r.uint(self.l.symbols['huge_zero_pfn'] + self.r.base.slide)
                    if 0 < pfn < (1 << 40):
                        self.zero_ranges.append((pfn, pfn + 512))
            except AnalysisError as exc:
                self.error('architecture_or_zero_page', exc)
                if 'Encrypted' in str(exc):
                    raise


        def scan_mm(self, mm, filter=None):
            self.stats['scanned_address_spaces'] += 1
            meta = {'vmas': [], 'errors': [], 'error_count': 0, 'present_pages': 0,
                    'vma_status': 'unavailable',
                    'nonpresent_virtual_pages': 0, 'outside_user_half_pages': 0, 'zero_pages_excluded': 0,
                    'special_mapping_pages_excluded': 0}
            self.mms[mm] = meta
            try:
                meta['vmas'] = self.vmas(mm, meta)
                meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
                return self.walk(mm, meta, filter)
            except AnalysisError as exc:
                self.error('address_space', exc, meta, mm_address=hex(mm))
                return []

        def vma_view(self, mm, index):
            vma = self.mms[mm]['vmas'][index]
            out = {'start': hex(vma['start']), 'end': hex(vma['end']),
                   'vma_address': hex(vma['address']), 'flags': vma['flags'],
                   'file_address': hex(vma['file']) if vma['file'] else None,
                   'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
                   'permissions': mapping_permissions(vma['flags']),
                   'backing': 'file' if vma['file'] else 'anonymous',
                   'file_page_offset': vma['file_page_offset']}
            if vma['file'] and self.paths:
                out.update(self.inputs.path(vma['file']))
            return out

        def _populate_mappings(self, processes):
            """Find target address-space users and file mapping owners, without PTEs.

            Peer VMA metadata is needed to find users who have closed their FD.
            Only the target VMAs and mappings of target resources are exported;
            file_mapping_context performs the resource-bounded peer selection.
            """
            started = time.perf_counter()
            eligible = [int(pid) for pid, p in processes.items() if p.get('status') not in
                        ('manifest_identity_unverified', 'not_found_in_task_walk')]
            if eligible:
                self.index_users(physical=False)
            target_mms = {mm for pid in eligible for mm in self.pid_mms[pid]}
            for mm in sorted(self.mm_users):
                meta = {'vmas': [], 'errors': [], 'error_count': 0, 'vma_status': 'unavailable'}
                self.mms[mm] = meta
                try:
                    meta['vmas'] = self.vmas(mm, meta)
                    meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
                except AnalysisError as exc:
                    self.error('mapping_metadata', exc, meta, mm_address=hex(mm))
                if mm in target_mms:
                    try:
                        meta['pgd_physical'] = self.r.physical(self.value(mm, 'mm_struct', 'pgd'))
                    except AnalysisError as exc:
                        self.error('mapping_root', exc, meta, mm_address=hex(mm))
            self.stats['vma_address_spaces_walked'] = len(self.mms)
            for pid in eligible:
                spaces = []
                for mm in sorted(self.pid_mms[pid]):
                    meta = self.mms[mm]
                    spaces.append({'mm_address': hex(mm), 'thread_ids': self.mm_users[mm][pid],
                        'owners': [{'pid': owner, 'thread_ids': tids}
                                   for owner, tids in sorted(self.mm_users[mm].items())],
                        'pgd_physical': hex(meta['pgd_physical']) if 'pgd_physical' in meta else None,
                        'virtual_regions': [self.vma_view(mm, i) for i in range(len(meta['vmas']))],
                        'errors': meta['errors']})
                processes[str(pid)]['memory'] = {'physical_sharing_enabled': False,
                    'address_spaces': spaces, 'status': 'partial' if self.error_count else 'read_in_vma_scope'}
            self.seconds = time.perf_counter() - started
            return {'enabled': True, 'physical_sharing_enabled': False,
                'status': 'partial' if self.error_count else 'read_in_vma_scope',
                'stats': self.stats, 'errors': self.errors, 'error_count': self.error_count,
                'incomplete_owner_pids': sorted({pid for mm, meta in self.mms.items() if meta['error_count']
                                                for pid in self.mm_users[mm]})}

        def process(self, pid, targets, index):
            mms = self.pid_mms[pid]
            out = {'status': 'read_in_supported_scope', 'shared_regions': [], 'errors': [],
                   'physical_sharing_enabled': True,
                   'permission_profiles': [],
                   'address_spaces': [{'mm_address': hex(mm), 'thread_ids': self.mm_users[mm][pid],
                        'owners': [{'pid': owner, 'thread_ids': tids}
                                   for owner, tids in sorted(self.mm_users[mm].items())],
                        'vma_count': len(self.mms[mm]['vmas']), 'present_pages': self.mms[mm]['present_pages'],
                        'nonpresent_virtual_pages': self.mms[mm]['nonpresent_virtual_pages'],
                        'special_mapping_pages_excluded': self.mms[mm]['special_mapping_pages_excluded'],
                        'zero_pages_excluded': self.mms[mm]['zero_pages_excluded'],
                        'pgd_physical': hex(self.mms[mm]['pgd_physical']) if 'pgd_physical' in self.mms[mm] else None,
                        'error_count': self.mms[mm]['error_count'], 'errors': self.mms[mm]['errors'],
                        'virtual_regions': [self.vma_view(mm, i) for i in range(len(self.mms[mm]['vmas']))]}
                        for mm in sorted(mms)]}
            if not mms:
                out['status'] = 'no_user_address_space_observed'
            regions, shared_physical, peers_found = {}, set(), set()
            local_writable, peer_writable, profiles = set(), set(), {}
            def priority(span):
                flags = self.mms[span.mm]['vmas'][span.vma]['flags']
                return (0 if flags & 8 and flags & 2 else 1 if flags & 2 else 2, span.mm, span.va)
            truncated = False
            for local in sorted((s for mm in mms for s in targets.get(mm, [])), key=priority):
                vma = self.mms[local.mm]['vmas'][local.vma]
                for other, begin, end in index.overlaps(local.pfn, local.end):
                    peer_users = {p: tids for p, tids in self.mm_users[other.mm].items() if p != pid}
                    if not peer_users:
                        continue
                    region_key = local.mm, local.vma
                    if region_key not in regions:
                        regions[region_key] = {**self.vma_view(*region_key),
                            'mm_address': hex(local.mm), 'vma_address': hex(vma['address']),
                            'thread_ids': self.mm_users[local.mm][pid], '_physical': set(), '_peers': {}}
                    region = regions[region_key]
                    add_physical(region['_physical'], begin, end)
                    add_physical(shared_physical, begin, end)
                    peer_vma = self.mms[other.mm]['vmas'][other.vma]
                    local_va = local.va + (begin - local.pfn) * PAGE
                    peer_va = other.va + (begin - other.pfn) * PAGE
                    style = (local.permissions, local.pkey, other.permissions, other.pkey,
                             bool(vma['flags'] & 2), bool(peer_vma['flags'] & 2), local.leaf_shift, other.leaf_shift)
                    if style not in profiles:
                        profiles[style] = len(out['permission_profiles'])
                        out['permission_profiles'].append({
                            'local_page_permissions': current_permissions(local), 'peer_page_permissions': current_permissions(other),
                            'local_write_status': write_status(vma, local), 'peer_write_status': write_status(peer_vma, other),
                            'local_leaf_page_bytes': 1 << local.leaf_shift, 'peer_leaf_page_bytes': 1 << other.leaf_shift})
                    if write_status(vma, local) == 'page_tables_allow_write':
                        add_physical(local_writable, begin, end)
                    if write_status(peer_vma, other) == 'page_tables_allow_write':
                        add_physical(peer_writable, begin, end)
                    for peer_pid, tids in peer_users.items():
                        if self.stats['output_physical_pieces'] >= 2_000_000:
                            truncated = True
                            break
                        peers_found.add(peer_pid)
                        key = peer_pid, other.mm, other.vma
                        peers = region['_peers']
                        if key not in peers:
                            peers[key] = {'pid': peer_pid, **self.vma_view(other.mm, other.vma),
                                          'thread_ids': tids, 'same_address_space': local.mm == other.mm,
                                          'mm_address': hex(other.mm), '_physical': set(), '_ranges': []}
                        peer = peers[key]
                        add_physical(peer['_physical'], begin, end)
                        append_piece(peer['_ranges'], local_va, peer_va, begin, end - begin, profiles[style])
                        self.stats['output_physical_pieces'] += 1
                    if truncated:
                        break
                if truncated:
                    break
            range_count = 0
            for region in regions.values():
                region['shared_physical_pages'] = interval_pages(region.pop('_physical'))
                region['peers'] = []
                for peer in sorted(region.pop('_peers').values(), key=lambda p: (p['pid'], p['start'])):
                    peer['shared_physical_pages'] = interval_pages(peer.pop('_physical'))
                    combined = [{'local_start': hex(local_va), 'peer_start': hex(peer_va),
                                 'page_count': count, 'permission_profile': profile, 'physical_runs': runs}
                                for local_va, peer_va, count, profile, runs in sorted(peer.pop('_ranges'))]
                    remaining = max(0, self.max_ranges - range_count)
                    if len(combined) > remaining:
                        combined = combined[:remaining]
                        truncated = True
                    peer['ranges'] = combined
                    range_count += len(combined)
                    if combined:
                        region['peers'].append(peer)
                if region['peers']:
                    out['shared_regions'].append(region)
            out['summary'] = {'shared_physical_pages': interval_pages(shared_physical),
                              'local_page_table_writable_shared_pages': interval_pages(local_writable),
                              'peer_page_table_writable_shared_pages': interval_pages(peer_writable),
                              'shared_regions': len(out['shared_regions']), 'peer_pids': sorted(peers_found),
                              'range_limit_reached': truncated}
            self.stats['output_ranges'] += range_count
            if truncated:
                out['errors'].append({'scope': 'range_limit', 'error': 'Shared mapping output limit reached'})
            if self.error_count or truncated:
                out['status'] = 'partial'
            return out

        def _populate_physical(self, processes):
            started = time.perf_counter()
            self.index_users()
            eligible = [int(pid) for pid, p in processes.items() if p.get('status') not in
                        ('manifest_identity_unverified', 'not_found_in_task_walk')]
            target_mms = sorted({mm for pid in eligible for mm in self.pid_mms[pid]})
            targets = {mm: self.scan_mm(mm) for mm in target_mms}
            target_spans = [s for spans in targets.values() for s in spans]
            self.stats['target_spans'] = len(target_spans)
            physical_filter = PhysicalFilter(target_spans)
            matched = list(target_spans)
            if physical_filter.ranges:
                for mm in sorted(self.mm_users):
                    if mm in targets:
                        continue
                    if self.page_limit_hit:
                        self.error('peer_search_limit', 'Remaining address spaces were not scanned')
                        break
                    matched.extend(self.scan_mm(mm, physical_filter))
            self.stats['retained_peer_spans'] = len(matched)
            index = SpanIndex(matched, self.mm_users)
            self.stats['shared_pfns_in_index'] = len(index.pages)
            for pid in eligible:
                processes[str(pid)]['memory'] = self.process(pid, targets, index)
            self.seconds = time.perf_counter() - started
            return {'enabled': True, 'physical_sharing_enabled': True, 'status': 'partial' if self.error_count or any(p.get('memory', {}).get('status') == 'partial' for p in processes.values()) else 'complete_in_present_mapping_scope',
                    'stats': self.stats, 'errors': self.errors, 'error_count': self.error_count,
                    'max_present_pages': self.max_pages, 'max_ranges_per_pid': self.max_ranges,
                    'max_output_physical_pieces': 2_000_000,
                    'incomplete_owner_pids': sorted({pid for mm, meta in self.mms.items() if meta['error_count']
                                                      for pid in self.mm_users[mm]}),
                
                    }


    def present_memory(raw, owner):
        """Keep user VAs/permissions; leave kernel roots and physical runs in evidence."""
        result = {'status': raw['status'], 'summary': raw['summary'], 'address_spaces': [],
                  'peers': [], 'shared_regions': []}
        identities = {}
        for mm in raw['address_spaces']:
            result['address_spaces'].append({k: v for k, v in mm.items() if k not in ('mm_address', 'pgd_physical', 'errors', 'virtual_regions')})
        for region in raw['shared_regions']:
            entry = {k: v for k, v in region.items() if k not in ('mm_address', 'vma_address', 'peers', 'path_error')}
            entry['peers'] = []
            for peer in region['peers']:
                if peer['pid'] not in identities:
                    identities[peer['pid']] = owner(peer['pid'])
                value = {k: peer[k] for k in ('pid', 'start', 'end', 'mapping_mode', 'permissions', 'shared_physical_pages')}
                if peer.get('path') != region.get('path'):
                    value['path'] = peer.get('path')
                ranges = []
                profile_ids = {r['permission_profile'] for r in peer['ranges']}
                counts = defaultdict(int)
                for r in peer['ranges']:
                    profile = raw['permission_profiles'][r['permission_profile']]
                    counts[(profile['local_write_status'], profile['peer_write_status'],
                            profile['local_page_permissions']['writable'], profile['peer_page_permissions']['writable'])] += r['page_count']
                value['write_access_summary'] = [{'local_write_status': a, 'peer_write_status': b,
                    'local_page_table_writable': local_rw, 'peer_page_table_writable': peer_rw, 'mapped_pages': n}
                    for (a, b, local_rw, peer_rw), n in sorted(counts.items())]
                # All peers and permission counts remain visible. Large fragmented
                # VA lists are a bounded preview; raw evidence retains every run.
                shown = sorted(peer['ranges'], key=lambda r: (
                    raw['permission_profiles'][r['permission_profile']]['peer_write_status'] != 'page_tables_allow_write',
                    raw['permission_profiles'][r['permission_profile']]['local_write_status'] != 'page_tables_allow_write',
                    int(r['local_start'], 16), int(r['peer_start'], 16)))[:32]
                value['total_ranges'] = len(peer['ranges'])
                value['ranges_truncated_in_view'] = len(peer['ranges']) > len(shown)
                for r in shown:
                    row = {k: v for k, v in r.items() if k not in ('permission_profile', 'physical_runs')}
                    if len(profile_ids) != 1:
                        profile = raw['permission_profiles'][r['permission_profile']]
                        row.update({k: profile[k] for k in ('local_write_status', 'peer_write_status')})
                        row['local_page_table_writable'] = profile['local_page_permissions']['writable']
                        row['peer_page_table_writable'] = profile['peer_page_permissions']['writable']
                    ranges.append(row)
                value['ranges'] = ranges
                entry['peers'].append(value)
            result['shared_regions'].append(entry)
        result['peers'] = [identities[pid] for pid in sorted(identities)]
        if raw['errors']:
            result['issue'] = '메모리 공유 범위 일부를 표시하지 못했습니다. 근거 상세의 오류와 한도를 확인합니다.'
        return result
    return _Component(**locals())

_components['memory_context'] = _load_memory_context()


# ---- process_files ----
def _load_process_files():
    """Files, paths, file-descriptor owners and file mappings."""

    import struct
    import copy
    import time
    from collections import defaultdict
    AnalysisError = _components['kernel_io'].AnalysisError; FieldAccess = _components['kernel_io'].FieldAccess; ContentCapture = _components['kernel_io'].ContentCapture; content_layout = _components['kernel_io'].content_layout; page_physical = _components['kernel_io'].page_physical
    FileInputs = _components['analysis_contracts'].FileInputs
    mapping_permissions = _components['memory_context'].mapping_permissions


    # ---- Referenced files: resident page-cache contents, independent of FD position ----

    CONTENT_FIELDS = {
        'address_space': 'host i_pages nrpages', 'xarray': 'xa_head',
        'xa_node': 'shift slots parent array',
        'folio': 'mapping index _nr_pages _folio_nr_pages flags flags.f', 'page': '',
    }


    class FileContents:
        def __init__(self, reader, layout, budget):
            self.r, self.l, self.budget = reader, layout, budget
            self.a = FieldAccess(reader, layout)

        @staticmethod
        def layout(path, cache):
            return content_layout(path, cache, CONTENT_FIELDS, ('vmemmap_base',), 'file_content_isf')

        def entries(self, mapping):
            """Yield (page index, span pages, page pointer, exact XArray slot).

            Value entries (swap/shadow) and retry/zero markers are not RAM pointers.
            Multi-index folios are represented by a pointer and sibling entries.
            """
            a, l = self.a, self.l
            array = mapping + l.off('address_space', 'i_pages')
            todo = [(a.value(array, 'xarray', 'xa_head'), 0, None, 0,
                     array + l.off('xarray', 'xa_head'))]
            seen, count = set(), 0
            while todo:
                entry, index, parent_shift, parent, source = todo.pop()
                if not entry:
                    continue
                count += 1
                if count > self.budget.nodes:
                    raise AnalysisError('File XArray entry limit')
                if entry & 1:
                    yield index, 1 << (parent_shift or 0), None, source
                    continue
                if entry & 3 == 2:
                    if entry < 4096:
                        raise AnalysisError(f'XArray retry/zero/internal marker: {entry:#x}')
                    node = entry - 2
                    if node in seen:
                        raise AnalysisError('File XArray cycle')
                    seen.add(node)
                    shift = a.value(node, 'xa_node', 'shift')
                    slots = l.field('xa_node', 'slots')['size'] // 8
                    if slots != 64 or shift > 60 or shift % 6 or (parent_shift is not None and shift >= parent_shift):
                        raise AnalysisError('Unsupported/inconsistent XArray node')
                    if a.value(node, 'xa_node', 'array') != array or a.value(node, 'xa_node', 'parent') != parent:
                        raise AnalysisError('File XArray parent/array backlink mismatch')
                    base = node + l.off('xa_node', 'slots')
                    values = struct.unpack('<64Q', self.r.read(base, 512))
                    children = []
                    for slot, value in enumerate(values):
                        if not value:
                            continue
                        if value & 3 == 2 and value < 256:
                            sibling = value >> 2
                            if sibling >= slot or not values[sibling] or values[sibling] & 3:
                                raise AnalysisError('Invalid XArray sibling')
                            value = values[sibling]
                        children.append((value, index + (slot << shift), shift, node, base + slot * 8))
                    todo.extend(reversed(children))
                else:
                    if entry & 3:
                        raise AnalysisError('Tagged file page pointer')
                    yield index, 1 << (parent_shift or 0), entry, source

        def recover(self, mapping, inode, size, file_addresses):
            capture = ContentCapture(self.r, self.budget)
            out = {'mapping_address': hex(mapping), 'inode_address': hex(inode),
                   'file_addresses': sorted(file_addresses), 'file_size': size,
                   'source': 'resident_page_cache', 'tree_complete': False,
                   'pages': [], 'unrecovered_ranges': []}
            try:
                if size is None or not 0 <= size < (1 << 63):
                    raise AnalysisError('Unavailable/invalid inode size')
                if not mapping or self.a.value(mapping, 'address_space', 'host') != inode:
                    raise AnalysisError('File mapping host backlink mismatch')
                entries = []
                try:
                    for item in self.entries(mapping):
                        entries.append(item)
                    out['tree_complete'] = True
                except AnalysisError as exc:
                    capture.errors.append(str(exc))
                # Merge adjacent sibling spans of the same folio before validating index.
                grouped = []
                for index, pages, page, slot in entries:
                    if grouped and page and grouped[-1][2] == page and grouped[-1][0] + grouped[-1][1] == index:
                        grouped[-1][1] += pages
                        grouped[-1][3].append(hex(slot))
                    else:
                        grouped.append([index, pages, page, [hex(slot)]])
                covered = []
                for index, pages, page, slots in grouped:
                    offset = index * 4096
                    if offset >= size:
                        continue
                    length = min(pages * 4096, size - offset)
                    meta = {'offset': offset, 'length': length, 'xa_slot_addresses': slots}
                    if page is None:
                        out['unrecovered_ranges'].append({**meta, 'status': 'xarray_value_not_resident'})
                        continue
                    meta['folio_address'] = hex(page)
                    out['pages'].append(meta)
                    try:
                        if self.a.value(page, 'folio', 'mapping') != mapping or self.a.value(page, 'folio', 'index') != index:
                            raise AnalysisError('Folio mapping/index mismatch')
                        flags = self.a.value(page, 'folio', 'flags.f' if self.l.has('folio', 'flags.f') else 'flags')
                        meta['flags'] = flags
                        flag_bits = self.l.data.get('pageflags', {})
                        for name in ('PG_uptodate', 'PG_dirty', 'PG_writeback', 'PG_locked'):
                            meta[name] = bool(flags & (1 << flag_bits[name])) if name in flag_bits else None
                        # Preserve observed memory bytes; validity as file contents
                        # remains separate when the kernel has not marked it uptodate.
                        if pages > 1:
                            size_field = '_nr_pages' if self.l.has('folio', '_nr_pages') else '_folio_nr_pages'
                            if self.a.value(page, 'folio', size_field) != pages:
                                raise AnalysisError('Folio size differs from XArray span')
                        first = len(capture.extents)
                        capture.read(page_physical(self.r, self.a, page), length, offset,
                                     physical=True, folio_address=hex(page))
                        absent = [e for e in capture.extents[first:] if e['status'] == 'not_collected']
                        if absent:
                            # The page row already stores file offset/length/folio.
                            # Keep missing provenance there instead of duplicating it
                            # as hundreds of failed byte-read records.
                            if len(absent) == 1 and absent[0]['offset'] == offset and absent[0]['length'] == length:
                                meta.update(content_status='not_collected', physical_address=absent[0]['physical_address'])
                            else:
                                meta['not_collected_ranges'] = [{k: e[k] for k in ('offset', 'length', 'physical_address')} for e in absent]
                            capture.extents[first:] = [e for e in capture.extents[first:] if e['status'] != 'not_collected']
                        covered.append((offset, offset + length))
                    except AnalysisError as exc:
                        out['unrecovered_ranges'].append({**meta, 'status': 'unavailable', 'error': str(exc)})
                # Unobserved ranges are unknown, not sparse-file zeroes.
                cursor = 0
                gap_status = 'not_in_resident_cache' if out['tree_complete'] else 'not_examined_tree_incomplete'
                for lo, hi in sorted(covered + [(r['offset'], r['offset'] + r['length']) for r in out['unrecovered_ranges']]):
                    if lo > cursor:
                        out['unrecovered_ranges'].append({'offset': cursor, 'length': lo - cursor,
                                                          'status': gap_status})
                    cursor = max(cursor, hi)
                if cursor < size:
                    out['unrecovered_ranges'].append({'offset': cursor, 'length': size - cursor,
                                                      'status': gap_status})
            except AnalysisError as exc:
                capture.errors.append(str(exc))
            out.update(capture.result())
            out['complete_file_bytes'] = bool(out['tree_complete'] and size is not None and
                capture.recovered == size and not capture.errors and not out['unrecovered_ranges'])
            out['all_pages_uptodate'] = (all(p.get('PG_uptodate') is True for p in out['pages'])
                                       if out['tree_complete'] and out['pages'] else None)
            return out


    # ---- Files and paths ----

    class FileResources:
        def __init__(self, reader):
            self.r, self.l = reader, reader.layout
            self.files, self.path_cache = {}, {}
            self.inode_files = defaultdict(set)

        def register(self, address):
            if address not in self.files:
                self.files[address] = self.decode_file(address)
                if self.files[address].get('inode_address'):
                    self.inode_files[self.files[address]['inode_address']].add(address)
            return self.files[address]

        def decode_file(self, address):
            r = self.r
            result = {'file_address': hex(address), 'errors': []}
            try:
                inode = r.value(address, 'file', 'f_inode')
                if not inode:
                    raise AnalysisError('file has null inode')
                mode = r.value(inode, 'inode', 'i_mode')
                kind = {0o140000: 'socket', 0o100000: 'regular', 0o010000: 'pipe',
                        0o040000: 'directory', 0o020000: 'character', 0o060000: 'block',
                        0o120000: 'symlink'}.get(mode & 0o170000, 'other')
                result.update(inode_address=hex(inode), inode=r.value(inode, 'inode', 'i_ino'),
                              superblock_address=hex(r.value(inode, 'inode', 'i_sb')), kind=kind,
                              mode=oct(mode), access_mode=r.value(address, 'file', 'f_mode'))
                sb = int(result['superblock_address'], 16)
                device = r.value(sb, 'super_block', 's_dev')
                result['device'] = {'major': device >> 20, 'minor': device & ((1 << 20) - 1)}
                result['filesystem_magic'] = hex(r.value(sb, 'super_block', 's_magic'))
                result['inode_relation_semantics'] = ('shared_anonymous_metadata_not_same_resource'
                    if result['filesystem_magic'] == '0x9041934' else 'same_vfs_inode')
                for output, name in [('flags', 'f_flags'), ('position', 'f_pos')]:
                    try:
                        result[output] = r.value(address, 'file', name)
                    except AnalysisError as exc:
                        result['errors'].append(f'{name}: {exc}')
                try:
                    result['link_count'] = r.value(inode, 'inode', 'i_nlink')
                    result['unlinked'] = result['link_count'] == 0
                except AnalysisError as exc:
                    result['errors'].append(f'i_nlink: {exc}')
                # Preserve both references: a special file's mapping can differ
                # from its inode's mapping. Missing metadata never becomes zero.
                for output, at, typ, name in (
                        ('mapping_address', address, 'file', 'f_mapping'),
                        ('inode_mapping_address', inode, 'inode', 'i_mapping'),
                        ('size', inode, 'inode', 'i_size')):
                    result[output] = None
                    try:
                        value = r.value(at, typ, name)
                        result[output] = value if output == 'size' else hex(value)
                    except AnalysisError as exc:
                        result['errors'].append(f'{typ}.{name}: {exc}')
                if kind == 'socket':
                    socket = r.value(address, 'file', 'private_data')
                    if not socket or r.value(socket, 'socket', 'file') != address:
                        raise AnalysisError('socket.file backlink mismatch')
                    result['socket_address'] = hex(socket)
                    sk = r.value(socket, 'socket', 'sk')
                    if sk and r.value(sk, 'sock', 'sk_socket') != socket:
                        raise AnalysisError('sock.sk_socket backlink mismatch')
                    result['sk_address'] = hex(sk)
                if kind == 'pipe':
                    # inode.i_pipe may have changed names; identity still comes from inode.
                    if self.l.has('inode', 'i_pipe'):
                        pipe = r.value(inode, 'inode', 'i_pipe')
                        result['pipe_address'] = hex(pipe)
            except AnalysisError as exc:
                result['errors'].append(str(exc))
            result['status'] = 'partial' if result['errors'] else 'read'
            return result

        def path(self, file):
            """Display-only VFS path, never used to decide resource identity."""
            if file in self.path_cache:
                return self.path_cache[file]
            r, l = self.r, self.l
            components, seen = [], set()
            try:
                path = file + l.off('file', 'f_path')
                mnt = r.value(path, 'path', 'mnt')
                dentry = r.value(path, 'path', 'dentry')
                for _ in range(256):
                    if (mnt, dentry) in seen:
                        raise AnalysisError('VFS path cycle')
                    seen.add((mnt, dentry))
                    root = r.value(mnt, 'vfsmount', 'mnt_root')
                    parent = r.value(dentry, 'dentry', 'd_parent')
                    if dentry == root or parent == dentry:
                        if not components and parent == dentry:
                            length = r.value(dentry, 'dentry', 'd_name.len')
                            if not 0 <= length <= 255:
                                raise AnalysisError('Invalid root dentry length')
                            name = r.read(r.value(dentry, 'dentry', 'd_name.name'), length)
                            if name != b'/':
                                result = {'path': name.decode('utf-8', 'backslashreplace'),
                                          'path_status': 'read_pseudo_name'}
                                self.path_cache[file] = result
                                return result
                        mount = mnt - l.off('mount', 'mnt')
                        parent_mount = r.value(mount, 'mount', 'mnt_parent')
                        if parent_mount == mount:
                            break
                        if not parent_mount:
                            raise AnalysisError('VFS null parent mount')
                        dentry = r.value(mount, 'mount', 'mnt_mountpoint')
                        mnt = parent_mount + l.off('mount', 'mnt')
                        continue
                    length = r.value(dentry, 'dentry', 'd_name.len')
                    if length > 255:
                        raise AnalysisError('Invalid dentry name length')
                    name = r.read(r.value(dentry, 'dentry', 'd_name.name'), length)
                    components.append(name.decode('utf-8', 'backslashreplace'))
                    dentry = parent
                else:
                    raise AnalysisError('VFS path depth limit')
                result = {'path': '/' + '/'.join(reversed(components)), 'path_status': 'read'}
            except AnalysisError as exc:
                result = {'path': None, 'path_status': 'read_error', 'path_error': str(exc)}
            self.path_cache[file] = result
            return result


    # ---- File descriptor owners ----

    class FdOwnership:
        def __init__(self, reader, catalog, resources, max_fds=1_048_576):
            self.r, self.resources = reader, resources
            self.tasks, self.threads, self.identities = catalog.tasks, catalog.threads, catalog.identities
            self.max_fds = max_fds
            self.tables, self.table_users, self.process_tables = {}, defaultdict(list), defaultdict(set)
            self.file_owners, self.process_errors = defaultdict(list), defaultdict(list)
            self.errors, self.thread_count = [], 0
            self.owner_index_complete = catalog.complete

        def error(self, scope, exc, pid=None):
            entry = {'scope': scope, 'error': str(exc)}
            (self.errors if pid is None else self.process_errors[pid]).append(entry)

        def table(self, address):
            r = self.r
            table = r.value(address, 'files_struct', 'fdt')
            maximum = r.value(table, 'fdtable', 'max_fds')
            if not 0 < maximum <= self.max_fds:
                raise AnalysisError(f'FD table size {maximum} outside limit {self.max_fds}')
            pointers = r.value(table, 'fdtable', 'fd')
            bits = r.value(table, 'fdtable', 'open_fds')
            found, errors = [], []
            # Bitmap pages, not max_fds pointer reads. Large mostly-empty FD tables stay cheap.
            for first in range(0, maximum, 32768):
                nbits = min(32768, maximum - first)
                try:
                    bitmap = r.read(bits + first // 8, (nbits + 7) // 8)
                except AnalysisError as exc:
                    errors.append(str(exc))
                    continue
                # Only pointer pages with at least one allocated bit are read.
                for block in range(0, nbits, 512):
                    word = int.from_bytes(bitmap[block // 8:(min(nbits, block + 512) + 7) // 8], 'little')
                    if not word:
                        continue
                    count = min(512, nbits - block)
                    try:
                        data = r.read(pointers + (first + block) * 8, count * 8)
                    except AnalysisError as exc:
                        errors.append(str(exc))
                        continue
                    while word:
                        low = word & -word
                        bit = low.bit_length() - 1
                        word ^= low
                        ptr = struct.unpack_from('<Q', data, bit * 8)[0]
                        fd = first + block + bit
                        if ptr:
                            found.append((fd, ptr))
                        else:
                            errors.append(f'Allocated FD {fd} has a null file (acquisition race)')
            return {'address': address, 'fdtable': table, 'entries': found, 'errors': errors}

        def index_owners(self):
            for pid, task in self.tasks.items():
                try:
                    for thread, tid in self.threads(pid, task):
                        self.thread_count += 1
                        try:
                            table = self.r.value(thread, 'task_struct', 'files')
                            if not table:
                                continue
                            self.process_tables[pid].add(table)
                            self.table_users[table].append((pid, tid))
                            if table not in self.tables:
                                try:
                                    self.tables[table] = self.table(table)
                                except AnalysisError as exc:
                                    self.tables[table] = {'address': table, 'entries': [], 'errors': [str(exc)]}
                                if self.tables[table]['errors']:
                                    self.owner_index_complete = False
                        except AnalysisError as exc:
                            self.owner_index_complete = False
                            self.error('thread_files', exc, pid)
                except AnalysisError as exc:
                    self.owner_index_complete = False
                    self.error('thread_walk', exc, pid)
            for table, users in self.table_users.items():
                by_pid = defaultdict(list)
                for pid, tid in users:
                    by_pid[pid].append(tid)
                for pid in by_pid:
                    for message in self.tables[table]['errors']:
                        self.error('fdtable', message, pid)
                for fd, file in self.tables[table]['entries']:
                    for pid, tids in by_pid.items():
                        self.file_owners[file].append({'pid': pid, 'fd': fd,
                                                       'tids': sorted(set(tids)), 'files_struct': hex(table)})
            for address in self.file_owners:
                self.resources.register(address)


        def owners(self, addresses, source_pid, exclude_file=None):
            result, grouped = [], {}
            for address in sorted(addresses):
                for owner in self.file_owners.get(address, []):
                    key = owner['pid'], owner['files_struct'], address
                    if key in grouped:
                        grouped[key]['fds'].append(owner['fd'])
                        continue
                    pid = owner['pid']
                    process = self.identities[pid]
                    source = self.identities.get(source_pid, {})
                    pod, source_pod = process.get('pod_uid'), source.get('pod_uid')
                    value = {'pid': pid, 'process_ref': str(pid), 'fds': [owner['fd']],
                                   'tids': owner['tids'], 'files_struct': owner['files_struct'],
                                   'file_address': hex(address), 'process_name': process['process_name'],
                                   'pod_relation': 'same_pod' if pod and pod == source_pod else
                                                   'different_pod' if pod and source_pod else 'unknown',
                                   'same_process': pid == source_pid}
                    grouped[key] = value
                    result.append(value)
            return result


    # ---- File mappings ----


    FILE_FIELDS = ('file_address', 'inode_address', 'inode', 'superblock_address', 'kind', 'device',
        'filesystem_magic', 'inode_relation_semantics', 'unlinked', 'link_count', 'mode',
        'access_mode', 'flags', 'position', 'socket_address', 'sk_address', 'pipe_address',
        'mapping_address', 'inode_mapping_address', 'size', 'errors', 'path', 'path_status', 'path_error')


    def build_file_mappings(inputs: FileInputs, mappings, processes, extra_files=(), node_scope=False,
                            max_entries=200000):
        started = time.perf_counter()
        index = {'files': {}, 'mappings': []}
        known, target_files, target_inodes = {}, set(), set()
        for process in processes.values():
            for group in ('files', 'network', 'ipc'):
                for file in process.get(group, []):
                    if file.get('file_address'):
                        known[int(file['file_address'], 16)] = file
        for group in extra_files:
            for address, file in group.items():
                known.setdefault(int(address, 16), file)
        users = defaultdict(lambda: defaultdict(set))
        referenced = set()
        pending = [p.get(name, []) for p in processes.values()
            for name in ('files', 'network', 'ipc', 'pending_resources')]
        pending.extend(extra_files)
        while pending:
            value = pending.pop()
            if isinstance(value, dict):
                if value.get('file_address'):
                    referenced.add(int(value['file_address'], 16))
                pending.extend(v for v in value.values() if isinstance(v, (dict, list)))
            elif isinstance(value, list):
                pending.extend(value)
        if node_scope:
            for mm, owners in mappings.mm_users.items():
                for pid, tids in owners.items():
                    users[mm][pid].update(tids)
        for key, process in processes.items():
            for group in ('memory', 'execution'):
                for space in process.get(group, {}).get('address_spaces', []):
                    mm = int(space['mm_address'], 16)
                    users[mm][int(key)].update(space['thread_ids'])
                    referenced.update(v['file'] for v in mappings.mms.get(mm, {}).get('vmas', []) if v['file'])
            for region in process.get('memory', {}).get('shared_regions', []):
                referenced.update(int(v['file_address'], 16) for v in [region, *region.get('peers', [])]
                    if v.get('file_address'))
        # Keep actual file metadata for every reported VMA, including mappings
        # retained after close(). The machine contract must have resolvable joins.
        for address in referenced - known.keys():
            known[address] = inputs.files.get(address) or inputs.decode_file(address)
            if mappings.paths and known[address].get('kind') not in ('socket', 'pipe'):
                known[address] = {**known[address], **inputs.path(address)}
        inode_targets = defaultdict(set)
        for address, file in known.items():
            target_files.add(address)
            if file.get('inode_relation_semantics') == 'same_vfs_inode' and file.get('inode_address'):
                inode = int(file['inode_address'], 16)
                target_inodes.add(inode)
                inode_targets[inode].add(address)
        errors, error_count, limited, incomplete_mms = [], 0, False, set()
        inodes = {address: int(file['inode_address'], 16) for address, file in known.items() if file.get('inode_address')}
        def error(scope, exc, **location):
            nonlocal error_count
            error_count += 1
            if len(errors) < 128:
                errors.append({'scope': scope, 'error': str(exc), **location})
        for address, file in known.items():
            key = hex(address)
            index['files'][key] = {k: v for k, v in file.items() if k in FILE_FIELDS}
            if file.get('errors'):
                error('mapping_file', '; '.join(map(str, file['errors'])), file_address=key)
        for mm, meta in mappings.mms.items():
            if meta.get('vma_status') != 'read':
                incomplete_mms.add(mm)
            if not users[mm]:
                error('mapping_owners', 'No indexed task references this address space', mm_address=hex(mm))
            if not node_scope:
                index.setdefault('address_spaces', {})[hex(mm)] = {'status': meta.get('vma_status', 'unavailable'),
                    'owners': [{'pid': pid, 'thread_ids': sorted(tids)} for pid, tids in sorted(users[mm].items())],
                    'virtual_regions': [{'start': hex(v['start']), 'end': hex(v['end']),
                        'vma_address': hex(v['address']), 'flags': v['flags'],
                        'file_address': hex(v['file']) if v['file'] else None, 'file_page_offset': v['file_page_offset'],
                        'permissions': mapping_permissions(v['flags']),
                        'mapping_mode': 'shared' if v['flags'] & 8 else 'private',
                        'backing': 'file' if v['file'] else 'anonymous'} for v in meta['vmas']]}
            for vma in meta['vmas']:
                address = vma['file']
                if not address:
                    continue
                try:
                    if address not in inodes:
                        inodes[address] = inputs.r.value(address, 'file', 'f_inode')
                    inode = inodes[address]
                    if address not in target_files and inode not in target_inodes:
                        continue
                    if len(index['mappings']) >= max_entries:
                        limited = True
                        break
                    key = hex(address)
                    if key not in index['files']:
                        entry = copy.deepcopy(known.get(address) or inputs.files.get(address) or inputs.decode_file(address))
                        if mappings.paths:
                            entry.update(inputs.path(address))
                        index['files'][key] = {k: v for k, v in entry.items() if k in FILE_FIELDS}
                        if entry.get('errors'):
                            error('mapping_file', '; '.join(map(str, entry['errors'])), file_address=key)
                    index['mappings'].append({'mm_address': hex(mm), 'vma_address': hex(vma['address']),
                        'target_file_addresses': [hex(a) for a in sorted(inode_targets.get(inode, set()) |
                                                  ({address} if address in target_files else set()))],
                        'flags': vma['flags'],
                        'start': hex(vma['start']), 'end': hex(vma['end']), 'file_address': key,
                        'file_page_offset': vma['file_page_offset'],
                        'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
                        'permissions': mapping_permissions(vma['flags']),
                        'owners': [{'pid': pid, 'thread_ids': sorted(tids)} for pid, tids in sorted(users[mm].items())]})
                except AnalysisError as exc:
                    error('vma_file_identity', exc, mm_address=hex(mm), vma_address=hex(vma['address']))
            if limited:
                break
        # A target can retain a file only through mmap after close(). Find its FD
        # users too, rather than limiting ownership links to target open FDs.
        for key, entry in list(index['files'].items()):
            addresses = {int(key, 16)}
            if entry.get('inode_relation_semantics') == 'same_vfs_inode':
                addresses.update(inputs.inode_files.get(entry.get('inode_address'), ()))
            references = inputs.owners(addresses, 0)
            entry['current_fd_references'] = references
            for reference in references:
                address = int(reference['file_address'], 16)
                if reference['file_address'] not in index['files']:
                    opened = inputs.files.get(address) or inputs.decode_file(address)
                    index['files'][reference['file_address']] = {k: v for k, v in opened.items() if k in FILE_FIELDS}
                    if opened.get('errors'):
                        error('mapped_fd_file', '; '.join(map(str, opened['errors'])), file_address=hex(address))
        missing = set(users) - set(mappings.mms)
        incomplete_mms.update(missing)
        index_errors = [e for e in mappings.errors if e.get('scope') == 'thread_mm_index'] if node_scope else []
        partial = bool(error_count or incomplete_mms or limited or index_errors)
        scope = {'enabled': True, 'status': 'partial' if partial else 'read_in_walked_vma_scope',
            'owner_scope': 'node_observed_address_spaces' if node_scope else 'detailed_process_address_spaces_only',
        
            'address_spaces_walked': len(mappings.mms), 'target_file_references': len(target_files),
            'retained_mappings': len(index['mappings']), 'max_entries': max_entries, 'limit_reached': limited,
            'incomplete_owner_pids': sorted({pid for mm in incomplete_mms for pid in users[mm]}),
            'owner_index_errors': index_errors, 'errors': errors, 'error_count': error_count,
            'seconds': time.perf_counter() - started}
        return index, scope
    return _Component(**locals())

_components['process_files'] = _load_process_files()


# ---- process_activity ----
def _load_process_activity():
    """Current kernel calls, arguments, stacks, waits and buffer links."""

    import gzip
    import lzma
    import json
    identity = _components['kernel_io']
    import bisect
    import struct
    import copy
    import time
    SYSCALLS = _components['analysis_contracts'].SYSCALLS; IO_REQUESTS = _components['analysis_contracts'].IO_REQUESTS; MappingSnapshot = _components['analysis_contracts'].MappingSnapshot; StageResult = _components['analysis_contracts'].StageResult; ActivityInputs = _components['analysis_contracts'].ActivityInputs
    AnalysisError = _components['kernel_io'].AnalysisError; FieldAccess = _components['kernel_io'].FieldAccess; ContentCapture = _components['kernel_io'].ContentCapture; content_layout = _components['kernel_io'].content_layout; user_physical = _components['kernel_io'].user_physical; page_physical = _components['kernel_io'].page_physical


    # ---- Current IO memory: contents at capture time, never a completion result ----

    IO_CONTENT_FIELDS = {
        'mm_struct': 'pgd', 'iovec': 'iov_base iov_len',
        'user_msghdr': 'msg_iov msg_iovlen',
        'pipe_inode_info': 'head tail ring_size bufs', 'pipe_buffer': 'page offset len', 'page': '',
    }


    class IOContents:
        def __init__(self, reader, layout, budget):
            self.r, self.l, self.budget = reader, layout, budget
            self.a = FieldAccess(reader, layout)

        @staticmethod
        def layout(path, cache):
            return content_layout(path, cache, IO_CONTENT_FIELDS, ('vmemmap_base',), 'io_content_isf')

        def recover(self, thread):
            capture = ContentCapture(self.r, self.budget)
            args, number = thread['syscall_arguments'], thread['syscall']['number']
            direction, kind = IO_REQUESTS[number]
            out = {'tid': thread['tid'], 'syscall': number, 'fd': args.get('fd'),
                   'mm_address': thread.get('syscall_mm_address'), 'direction': direction,
                   'source': 'current_user_buffer', 'completed_bytes': None,
                   'current_fd': copy.deepcopy(thread.get('wait_target')), 'vectors': []}
            try:
                # Native x86-64 user ABI only. Compat layouts must never inherit these sizes.
                if thread.get('saved_registers', {}).get('cs') != 0x33 or number & 0x40000000:
                    raise AnalysisError('IO buffer recovery requires native x86-64 user ABI')
                mm = int(out['mm_address'], 16)
                translate = lambda address: user_physical(self.r, self.a, mm, address)

                def descriptor(address, typ, field):
                    desc = self.l.field(typ, field)
                    begin = len(capture.extents)
                    capture.read(address + desc['offset'], desc['size'], translate=translate,
                                 storage='io_descriptor', field=typ + '.' + field)
                    extents = capture.extents[begin:]
                    if sum(e['length'] for e in extents if e['status'] == 'recovered') != desc['size']:
                        raise AnalysisError('IO descriptor not completely collected')
                    return int.from_bytes(b''.join(bytes.fromhex(e['data_hex']) for e in extents), 'little')

                if kind == 'direct':
                    vectors = [(int(args['buffer_address'], 16), args['count'])]
                else:
                    if kind == 'msghdr':
                        header = int(args['message_header_address'], 16)
                        base = descriptor(header, 'user_msghdr', 'msg_iov')
                        count = descriptor(header, 'user_msghdr', 'msg_iovlen')
                    else:
                        base, count = int(args['iov_address'], 16), args['iov_count']
                    if not 0 <= count <= min(1024, self.budget.nodes):
                        raise AnalysisError('IO vector count exceeds native UIO_MAXIOV/node limit')
                    vectors = []
                    for index in range(count):
                        address = base + index * self.l.sizes['iovec']
                        vectors.append((descriptor(address, 'iovec', 'iov_base'), descriptor(address, 'iovec', 'iov_len')))
                offset = 0
                for index, (address, length) in enumerate(vectors):
                    if length < 0 or offset + length >= 1 << 63 or address + length > 1 << (56 if self.r.levels == 5 else 47):
                        raise AnalysisError('Invalid IO buffer range')
                    out['vectors'].append({'index': index, 'address': hex(address), 'length': length, 'offset': offset})
                    capture.read(address, length, offset, translate=translate, storage='user_buffer', vector_index=index)
                    offset += length
                out['requested_bytes'] = offset
            except (AnalysisError, TypeError, ValueError) as exc:
                capture.errors.append(str(exc))
            out.update(capture.result())
            out['buffer_recovered_bytes'] = sum(e['length'] for e in capture.extents if e['status'] == 'recovered' and e.get('storage') == 'user_buffer')
            out['descriptor_recovered_bytes'] = capture.recovered - out['buffer_recovered_bytes']
            out['status'] = 'partial' if capture.errors or capture.limit_reached or any(e['status'] != 'recovered' for e in capture.extents) else 'read_current_memory'
            return out

        def pipe(self, address, files):
            capture = ContentCapture(self.r, self.budget)
            out = {'pipe_address': hex(address), 'file_addresses': sorted(files), 'source': 'pipe_unread_buffers', 'buffers': []}
            try:
                head, tail, ring, bufs = (self.a.value(address, 'pipe_inode_info', f) for f in ('head', 'tail', 'ring_size', 'bufs'))
                width = self.l.field('pipe_inode_info', 'head')['size'] * 8
                count = (head - tail) & ((1 << width) - 1)
                if not ring or ring & (ring - 1) or count > min(ring, self.budget.nodes):
                    raise AnalysisError('Pipe ring size/count limit or corruption')
                offset = 0
                for index in range(count):
                    buf = bufs + ((tail + index) & (ring - 1)) * self.l.sizes['pipe_buffer']
                    page, start, length = (self.a.value(buf, 'pipe_buffer', f) for f in ('page', 'offset', 'len'))
                    if start + length > 4096:
                        raise AnalysisError('Pipe buffer exceeds a page')
                    out['buffers'].append({'buffer_address': hex(buf), 'page_address': hex(page), 'offset': offset, 'length': length})
                    capture.read(page_physical(self.r, self.a, page) + start, length, offset,
                                 physical=True, buffer_address=hex(buf), page_address=hex(page))
                    offset += length
                out['queued_bytes'] = offset
            except AnalysisError as exc:
                capture.errors.append(str(exc))
            out.update(capture.result())
            out['status'] = 'partial' if capture.errors or capture.limit_reached or any(e['status'] != 'recovered' for e in capture.extents) else 'read_in_pipe_scope'
            return out


    # ---- System call arguments ----

    SYSCALL_ARGUMENTS = {
        0: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64')),
        1: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64')),
        17: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
             ('file_offset', 'r10', 's64')),
        18: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
             ('file_offset', 'r10', 's64')),
        19: (('fd', 'di', 'u64'), ('iov_address', 'si', 'pointer'), ('iov_count', 'dx', 'u64')),
        20: (('fd', 'di', 'u64'), ('iov_address', 'si', 'pointer'), ('iov_count', 'dx', 'u64')),
        42: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'), ('sockaddr_length', 'dx', 's32')),
        43: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'), ('sockaddr_length_address', 'dx', 'pointer')),
        288: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'),
              ('sockaddr_length_address', 'dx', 'pointer'), ('flags', 'r10', 's32')),
        44: (('fd', 'di', 's32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
             ('flags', 'r10', 'u32'), ('sockaddr_address', 'r8', 'pointer'), ('sockaddr_length', 'r9', 's32')),
        45: (('fd', 'di', 's32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
             ('flags', 'r10', 'u32'), ('sockaddr_address', 'r8', 'pointer'), ('sockaddr_length_address', 'r9', 'pointer')),
        46: (('fd', 'di', 's32'), ('message_header_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
        47: (('fd', 'di', 's32'), ('message_header_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
        232: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
              ('timeout_ms', 'r10', 's32')),
        281: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
              ('timeout_ms', 'r10', 's32'), ('signal_mask_address', 'r8', 'pointer'), ('signal_set_size', 'r9', 'u64')),
        441: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
              ('timeout_address', 'r10', 'pointer'), ('signal_mask_address', 'r8', 'pointer'), ('signal_set_size', 'r9', 'u64')),
        2: (('path_address', 'di', 'pointer'), ('flags', 'si', 'u32'), ('mode', 'dx', 'u32')),
        85: (('path_address', 'di', 'pointer'), ('mode', 'si', 'u32')),
        257: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'),
              ('flags', 'dx', 'u32'), ('mode', 'r10', 'u32')),
        437: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'),
              ('open_how_address', 'dx', 'pointer'), ('open_how_size', 'r10', 'u64')),
        87: (('path_address', 'di', 'pointer'),),
        263: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
        10: (('address', 'di', 'pointer'), ('length', 'si', 'u64'), ('protection', 'dx', 'u64')),
        329: (('address', 'di', 'pointer'), ('length', 'si', 'u64'),
              ('protection', 'dx', 'u64'), ('protection_key', 'r10', 's32')),
        11: (('address', 'di', 'pointer'), ('length', 'si', 'u64')),
        101: (('request', 'di', 'u64'), ('target_tid', 'si', 's32'),
              ('address', 'dx', 'pointer'), ('data', 'r10', 'pointer')),
        310: (('target_pid', 'di', 's32'), ('local_iov_address', 'si', 'pointer'),
              ('local_iov_count', 'dx', 'u64'), ('remote_iov_address', 'r10', 'pointer'),
              ('remote_iov_count', 'r8', 'u64'), ('flags', 'r9', 'u64')),
    }

    SYSCALL_ARGUMENTS[311] = SYSCALL_ARGUMENTS[310]

    def syscall_path_matches(number, frames):
        """Allow four IO wrappers omitted by tail calls, with an exact dispatch suffix.

        Merely finding vfs_read/pipe_read anywhere is insufficient: these helpers
        also service other syscalls and kernel work. Keep the full user-register
        boundary requirement in thread(), and reject a conflicting visible wrapper.
        """
        names = [f['function'] for f in frames]
        wrapper = '__x64_sys_' + SYSCALLS[number][0]
        if wrapper in names:
            return True
        if any(name.startswith('__x64_sys_') for name in names):
            return False
        paths = {0: ('vfs_read', 'ksys_read'), 1: ('vfs_write', 'ksys_write'),
                 19: ('vfs_readv', 'do_readv'), 20: ('vfs_writev', 'do_writev')}
        expected = paths.get(number)
        return expected is not None and tuple(names[-4:]) == expected + (
            'do_syscall_64', 'entry_SYSCALL_64_after_hwframe')

    def syscall_arguments(number, registers):
        result = {}
        for name, register, kind in SYSCALL_ARGUMENTS[number]:
            value = registers[register]
            if kind == 'pointer':
                value = hex(value)
            elif kind in ('u32', 's32'):
                value &= 0xffffffff
                if kind == 's32' and value & 0x80000000:
                    value -= 1 << 32
            elif kind == 's64' and value & (1 << 63):
                value -= 1 << 64
            result[name] = value
        return result


    # ---- Call symbol layout ----

    LAYOUT_VERSION = 3

    FIELDS = {
        'task_struct': 'stack thread.sp on_cpu __state state exit_state flags mm fs nameidata thread_pid start_boottime',
        'fs_struct': 'pwd root',
        'path': 'mnt dentry',
        'nameidata': 'name path',
        'filename': 'name uptr',
        'pid': 'level numbers',
        'upid': 'nr ns',
        'pid_namespace': 'ns',
        'ns_common': 'inum',
        'inactive_task_frame': 'ret_addr bp',
        'pt_regs': 'orig_ax ip sp cs di si dx r10 r8 r9',
        'orc_entry': 'sp_offset bp_offset sp_reg bp_reg type signal',
        'eventpoll': 'rbr.rb_root.rb_node rdllist ovflist file',
        'epitem': 'rbn rdllink ep ffd.fd ffd.file event.events event.data',
        'rb_node': 'rb_left rb_right',
        'eventfd_ctx': 'count',
        'pipe_inode_info': 'head tail ring_size bufs readers writers',
        'pipe_buffer': 'page offset len',
        'page': '',
        'sock': 'sk_receive_queue',
        'sk_buff_head': 'next prev qlen',
        'tcp_sock': 'copied_seq rcv_nxt write_seq snd_nxt snd_una snd_wnd packets_out',
        'tcp_skb_cb': 'seq end_seq tcp_flags',
        'sk_buff': 'next prev len data_len data head end cb',
        'skb_shared_info': 'nr_frags frags frag_list',
        'skb_frag_t': 'netmem bv_page offset len',
    }

    SYMBOLS = ('init_stack', '__top_init_kernel_stack', '__start_orc_unwind_ip',
               '__stop_orc_unwind_ip', '__start_orc_unwind', '__stop_orc_unwind',
               '_stext', '_etext', 'eventpoll_fops', 'eventfd_fops', 'vmemmap_base')

    class ActivityLayout:
        @staticmethod
        def load(path, cache, compiler):
            key = {'source': identity.file_identity(path), 'activity_layout': LAYOUT_VERSION}
            # Core text labels are metadata, but larger than the identity-only cache.
            data = cache.get('activity_isf', key, max_bytes=8 * 1024 * 1024)
            if data:
                return compiler(data), True
            opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                raw = json.load(stream)
            layout = compiler.compile(raw, FIELDS, SYMBOLS)
            symbols = raw['symbols']
            init = symbols.get('init_stack', {})
            desc = init.get('type', {})
            stack_size = None
            if desc.get('kind') == 'array':
                element = desc['subtype']
                if element['kind'] == 'base':
                    stack_size = desc['count'] * raw['base_types'][element['name']]['size']
            regs_offset = (symbols['__top_init_kernel_stack']['address'] - init['address']
                           if init and '__top_init_kernel_stack' in symbols else None)
            # Only core text names; module/unregistered dynamic code is not unwound.
            lo, hi = symbols.get('_stext', {}).get('address', 0), symbols.get('_etext', {}).get('address', 0)
            names = {}
            for name, entry in symbols.items():
                address = entry['address']
                if lo <= address < hi and not name.startswith(('__pfx_', '__cfi_')):
                    old = names.get(address)
                    if old is None or name.startswith('__x64_sys_') or (old.startswith('__') and not name.startswith('__')):
                        names[address] = name
            layout.data.update(stack_size=stack_size, regs_offset=regs_offset,
                               text_names=sorted(names.items()))
            cache.put('activity_isf', key, layout.data)
            return layout, False


    # ---- Kernel call stack ----

    class KernelUnwinder:
        def __init__(self, reader, layout, fields, max_nodes=4096):
            self.r, self.l = reader, layout
            self.max_nodes = max_nodes
            self.val, self.symbol = fields.value, fields.symbol
            self.orc, self.orc_error = None, None
            self.names = layout.data.get('text_names', [])
            self.name_addresses = [entry[0] + reader.base.slide for entry in self.names]

        def name(self, ip):
            index = bisect.bisect_right(self.name_addresses, ip) - 1
            if index < 0 or not self.symbol('_stext') <= ip < self.symbol('_etext'):
                return None
            return self.names[index][1]

        def blob(self, address, size):
            return b''.join(self.r.read(address + offset, min(4096, size - offset))
                            for offset in range(0, size, 4096))

        def load_orc(self):
            if self.orc_error:
                raise AnalysisError(self.orc_error)
            if self.orc is not None:
                return
            try:
                begin, end = self.symbol('__start_orc_unwind_ip'), self.symbol('__stop_orc_unwind_ip')
                count, remainder = divmod(end - begin, 4)
                if remainder or not 0 < count <= 2_000_000 or self.l.sizes.get('orc_entry') != 6:
                    raise AnalysisError('Unsupported/invalid ORC table shape')
                # Supported x86 packed format is checked against the supplied ISF.
                for name, offset, position, length in [('sp_reg', 4, 0, 4), ('bp_reg', 4, 4, 4), ('type', 5, 0, 3)]:
                    f = self.l.field('orc_entry', name)
                    if (f['offset'], f.get('bit_position'), f.get('bit_length')) != (offset, position, length):
                        raise AnalysisError('Unsupported ORC bit layout')
                data = self.blob(begin, count * 4)
                ips = [begin + i * 4 + x[0] for i, x in enumerate(struct.iter_unpack('<i', data))]
                if any(a > b for a, b in zip(ips, ips[1:])):
                    raise AnalysisError('Unsorted ORC IP table')
                unwind = self.symbol('__start_orc_unwind')
                if self.symbol('__stop_orc_unwind') - unwind != count * 6:
                    raise AnalysisError('ORC table length mismatch')
                self.orc = ips, self.blob(unwind, count * 6)
            except AnalysisError as exc:
                self.orc_error = str(exc)
                raise

        def unwind(self, task, frames):
            self.load_orc()
            stack_size, regs_offset = self.l.data.get('stack_size'), self.l.data.get('regs_offset')
            if not stack_size or stack_size > 1024 * 1024 or regs_offset is None:
                raise AnalysisError('ISF does not describe task stack/register boundary')
            stack = self.val(task, 'task_struct', 'stack')
            if not stack or not 0 <= regs_offset <= stack_size - self.l.sizes['pt_regs']:
                raise AnalysisError('Invalid stack/register boundary')
            def word(at):
                if not stack <= at <= stack + stack_size - 8:
                    raise AnalysisError('ORC read leaves task stack')
                return self.r.uint(at)
            saved = self.val(task, 'task_struct', 'thread.sp')
            size = self.l.sizes['inactive_task_frame']
            if not stack <= saved <= stack + stack_size - size:
                raise AnalysisError('Saved SP outside task stack')
            ip = word(saved + self.l.off('inactive_task_frame', 'ret_addr'))
            bp = word(saved + self.l.off('inactive_task_frame', 'bp'))
            sp, seen, signal = saved + size, set(), False
            for _ in range(min(64, self.max_nodes)):
                if (ip, sp) in seen or not stack <= sp < stack + stack_size:
                    raise AnalysisError('ORC cycle or SP outside task stack')
                seen.add((ip, sp))
                label = self.name(ip)
                frames.append({'ip': hex(ip), 'sp': hex(sp), 'function': label})
                if not ip:
                    raise AnalysisError('Saved return address is null; current kernel context cannot be validated')
                if label is None:
                    raise AnalysisError('Outside supported core text (module/dynamic/IRQ unwind unsupported)')
                ips, entries = self.orc
                index = bisect.bisect_right(ips, ip if signal else ip - 1) - 1
                if index < 0:
                    raise AnalysisError('No ORC entry')
                spoff, bpoff, regs, flags = struct.unpack_from('<hhBB', entries, index * 6)
                spreg, bpreg, kind = regs & 15, regs >> 4, flags & 7
                if kind in (0, 1):
                    return None, 'end_of_kernel_stack'
                if spreg == 5:
                    cfa = sp + spoff
                elif spreg == 4:
                    cfa = bp + spoff
                elif spreg == 8:
                    cfa = word(bp + spoff)
                elif spreg == 9:
                    cfa = word(sp) + spoff
                else:
                    raise AnalysisError(f'Unsupported ORC SP register {spreg}')
                if kind == 3:
                    if cfa != stack + regs_offset:
                        raise AnalysisError('Full registers do not match task user-register boundary')
                    values = {n: self.val(cfa, 'pt_regs', n) for n in
                              ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9')}
                    if values['cs'] != 0x33:
                        raise AnalysisError('Not a supported x86-64 user register frame')
                    return values, 'full_user_register_frame'
                if kind != 2:
                    raise AnalysisError(f'Unsupported ORC frame type {kind}')
                next_ip = word(cfa - 8)
                if bpreg == 1:
                    bp = word(cfa + bpoff)
                elif bpreg == 4:
                    bp = word(bp + bpoff)
                elif bpreg != 0:
                    raise AnalysisError(f'Unsupported ORC BP register {bpreg}')
                if cfa <= sp:
                    raise AnalysisError('Non-increasing ORC stack')
                ip, sp, signal = next_ip, cfa, bool(flags & 8)
            raise AnalysisError('ORC frame limit')


    # ---- Resource progress and waits ----

    EVENT_BITS = {1: 'IN', 2: 'PRI', 4: 'OUT', 8: 'ERR', 16: 'HUP', 8192: 'RDHUP',
                  1 << 28: 'EXCLUSIVE', 1 << 29: 'WAKEUP',
                  1 << 30: 'ONESHOT', 1 << 31: 'EDGE_TRIGGERED'}

    def sequence_distance(end, start):
        """Unambiguous forward TCP sequence distance, modulo 2**32."""
        value = (end - start) & 0xffffffff
        if value >= 1 << 31:
            raise AnalysisError('Inconsistent TCP sequence order (or acquisition race)')
        return value

    def event_names(mask):
        return [name for bit, name in EVENT_BITS.items() if mask & bit]

    class Prefix:
        """Only a contiguous prefix; never concatenate bytes across a missing gap."""
        def __init__(self, limit):
            self.limit, self.parts, self.error = limit, [], None
            self.length = 0

        def add(self, read, address, size):
            if self.error or self.length >= self.limit or not size:
                return
            count = min(size, self.limit - self.length)
            try:
                self.parts.append(read(address, count))
                self.length += count
            except (AnalysisError, ValueError) as exc:
                self.error = str(exc)

        def result(self, total):
            expected = min(total, self.limit)
            status = ('empty' if not total else 'disabled' if not self.limit else
                      'captured_prefix' if self.length == expected and not self.error else
                      'partial_prefix' if self.length else 'not_captured_or_unsupported')
            out = {'status': status, 'total_bytes': total, 'captured_bytes': self.length,
                   'limit_bytes': self.limit, 'complete_payload': self.length == total and not self.error,
                   'prefix_hex': b''.join(self.parts).hex()}
            if self.error:
                out['error'] = self.error
            return out

    def present_data(raw):
        """Small per-resource view; raw addresses/sequence internals remain evidence."""
        out = {key: value for key, value in raw.items() if key in (
            'kind', 'status', 'reason', 'receive_unread_bytes', 'send_not_sent_bytes',
            'send_unacknowledged_bytes', 'peer_receive_window_bytes', 'queued_bytes',
            'buffer_count', 'counter')}
        if raw.get('payload') is not None:
            out['payload'] = {k: v for k, v in raw['payload'].items() if k != 'error'}
            data = bytes.fromhex(raw['payload'].get('prefix_hex', ''))
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError:
                text = None
            if text and all(c.isprintable() or c in '\r\n\t' for c in text):
                out['payload']['preview_text'] = text
            if raw['payload'].get('error'):
                out['payload']['issue'] = '데이터 일부가 수집되지 않았거나 지원하지 않는 저장 형태입니다.'
        if raw.get('error'):
            out['issue'] = '커널 자료 일부를 읽거나 검증하지 못했습니다. 상세 원인은 원시 근거에 있습니다.'
        return out

    class ResourceActivity:
        def __init__(self, reader, layout, file_records, fields, max_nodes, payload_bytes, stats):
            self.r, self.l, self.file_records = reader, layout, file_records
            self.val, self.symbol = fields.value, fields.symbol
            self.max_nodes, self.payload_bytes, self.stats = max_nodes, payload_bytes, stats
            self.files, self.pipes, self.sockets = {}, {}, {}

        def page_physical(self, page):
            base = self.r.uint(self.symbol('vmemmap_base'))
            size = self.l.sizes.get('page', 0)
            if not size or page < base or (page - base) % size:
                raise AnalysisError('Invalid vmemmap page reference')
            return (page - base) // size * 4096

        def pipe(self, address):
            if address in self.pipes:
                return self.pipes[address]
            self.stats['unique_pipes'] += 1
            out, prefix = {'kind': 'pipe', 'buffers': []}, Prefix(self.payload_bytes)
            self.pipes[address] = out
            try:
                head, tail, ring, bufs = (self.val(address, 'pipe_inode_info', n) for n in ('head', 'tail', 'ring_size', 'bufs'))
                width = self.l.field('pipe_inode_info', 'head')['size'] * 8
                count = (head - tail) & ((1 << width) - 1)
                if not ring or ring & (ring - 1) or count > ring or count > self.max_nodes:
                    raise AnalysisError('Pipe ring inconsistent or exceeds node limit')
                total = 0
                for index in range(count):
                    buf = bufs + ((tail + index) & (ring - 1)) * self.l.sizes['pipe_buffer']
                    page, offset, length = (self.val(buf, 'pipe_buffer', n) for n in ('page', 'offset', 'len'))
                    if length > 16 * 1024 * 1024:
                        raise AnalysisError('Pipe buffer length outside bound')
                    out['buffers'].append({'page': hex(page), 'offset': offset, 'length': length})
                    if length and prefix.length < prefix.limit and not prefix.error:
                        try:
                            prefix.add(self.r.memory.read, self.page_physical(page) + offset, length)
                        except AnalysisError as exc:
                            prefix.error = str(exc)
                    total += length
                out.update(status='read', queued_bytes=total, buffer_count=count,
                           payload=prefix.result(total), head=head, tail=tail)
            except AnalysisError as exc:
                out.update(status='partial', error=str(exc))
            return out

        def eventpoll(self, file, address):
            self.stats['unique_epolls'] += 1
            out = {'kind': 'epoll', 'interests': [], 'ready_list_count': None}
            try:
                if self.l.has('eventpoll', 'file') and self.val(address, 'eventpoll', 'file') != file:
                    raise AnalysisError('Epoll file backlink mismatch')
                head = address + self.l.off('eventpoll', 'rdllist')
                link, previous, ready = self.r.uint(head), head, set()
                while link != head:
                    if not link or link in ready or len(ready) >= self.max_nodes:
                        raise AnalysisError('Epoll ready list cycle/null/limit')
                    following, backward = struct.unpack('<QQ', self.r.read(link, 16))
                    if backward != previous:
                        raise AnalysisError('Epoll ready list backlink mismatch')
                    ready.add(link)
                    previous, link = link, following
                out['ready_list_count'] = len(ready)
                if self.r.uint(head + 8) != previous:
                    raise AnalysisError('Epoll ready list tail mismatch')
                overflow = self.val(address, 'eventpoll', 'ovflist')
                out['overflow_transfer_active'] = overflow != (1 << 64) - 1
                todo, seen = [self.val(address, 'eventpoll', 'rbr.rb_root.rb_node')], set()
                interests = set()
                while todo:
                    node = todo.pop()
                    if not node:
                        continue
                    if node in seen or len(seen) >= self.max_nodes:
                        raise AnalysisError('Epoll interest tree cycle/limit')
                    seen.add(node)
                    epi = node - self.l.off('epitem', 'rbn')
                    if self.val(epi, 'epitem', 'ep') != address:
                        raise AnalysisError('Epoll item backlink mismatch')
                    interests.add(epi + self.l.off('epitem', 'rdllink'))
                    mask = self.val(epi, 'epitem', 'event.events')
                    out['interests'].append({'registered_fd': self.val(epi, 'epitem', 'ffd.fd'),
                        'file_address': hex(self.val(epi, 'epitem', 'ffd.file')),
                        'event_mask': mask, 'events': event_names(mask),
                        'on_ready_list': epi + self.l.off('epitem', 'rdllink') in ready})
                    todo.extend((self.val(node, 'rb_node', 'rb_left'), self.val(node, 'rb_node', 'rb_right')))
                if ready - interests:
                    raise AnalysisError('Ready epoll item absent from interest tree')
                out['interests'].sort(key=lambda x: (x['registered_fd'], x['file_address']))
                out['status'] = 'partial' if out['overflow_transfer_active'] else 'read'
                if out['overflow_transfer_active']:
                    out['error'] = 'Events transferring through overflow list; ready list is incomplete'
            except AnalysisError as exc:
                out.update(status='partial', error=str(exc))
            return out

        def file(self, address):
            if address in self.files:
                return self.files[address]
            out = {}
            self.files[address] = out
            try:
                data = self.file_records.get(address, {})
                if data.get('kind') == 'pipe' and data.get('pipe_address'):
                    out = self.pipe(int(data['pipe_address'], 16))
                else:
                    fop = self.r.value(address, 'file', 'f_op')
                    if 'eventpoll_fops' in self.l.symbols and fop == self.symbol('eventpoll_fops'):
                        out = self.eventpoll(address, self.r.value(address, 'file', 'private_data'))
                    elif 'eventfd_fops' in self.l.symbols and fop == self.symbol('eventfd_fops'):
                        ctx = self.r.value(address, 'file', 'private_data')
                        out = {'kind': 'eventfd', 'status': 'read', 'counter': self.val(ctx, 'eventfd_ctx', 'count')}
            except AnalysisError as exc:
                out = {'status': 'unavailable', 'error': str(exc)}
            self.files[address] = out
            return out

        def skb_prefix(self, skb, consumed, prefix):
            """Append unread bytes, accounting for already-consumed linear/frag data."""
            length, non_linear = self.val(skb, 'sk_buff', 'len'), self.val(skb, 'sk_buff', 'data_len')
            if non_linear > length or length > 16 * 1024 * 1024:
                raise AnalysisError('Invalid skb lengths')
            linear = length - non_linear
            skip = consumed
            if skip < linear:
                prefix.add(self.r.read, self.val(skb, 'sk_buff', 'data') + skip, linear - skip)
            skip = max(0, skip - linear)
            if prefix.length >= prefix.limit or prefix.error or not non_linear:
                return
            info = self.val(skb, 'sk_buff', 'head') + self.val(skb, 'sk_buff', 'end')
            count = self.val(info, 'skb_shared_info', 'nr_frags')
            size = self.l.sizes.get('skb_frag_t', 0)
            if not size or count > self.l.field('skb_shared_info', 'frags')['size'] // size:
                raise AnalysisError('Invalid skb fragment array')
            remaining = non_linear
            for i in range(count):
                frag = info + self.l.off('skb_shared_info', 'frags') + i * size
                page_field = 'netmem' if self.l.has('skb_frag_t', 'netmem') else 'bv_page'
                page, offset, n = (self.val(frag, 'skb_frag_t', k) for k in (page_field, 'offset', 'len'))
                if n > remaining:
                    raise AnalysisError('Fragment lengths exceed skb data_len')
                remaining -= n
                if skip >= n:
                    skip -= n
                    continue
                if page_field == 'netmem' and page & 1:
                    raise AnalysisError('net_iov-backed fragment unsupported')
                prefix.add(self.r.memory.read, self.page_physical(page) + offset + skip, n - skip)
                skip = 0
                if prefix.length >= prefix.limit or prefix.error:
                    return
            if remaining and prefix.length < prefix.limit:
                raise AnalysisError('skb frag_list or unrepresented fragment payload unsupported')

        def tcp(self, sk, socket):
            if sk in self.sockets:
                return self.sockets[sk]
            self.stats['unique_tcp_sockets'] += 1
            out = {'kind': 'tcp', 'status': 'not_applicable'}
            self.sockets[sk] = out
            if socket.get('state') != 'ESTABLISHED':
                out['reason'] = 'Sequence-byte accounting currently supports ESTABLISHED TCP only'
                return out
            prefix = Prefix(self.payload_bytes)
            try:
                values = {n: self.val(sk, 'tcp_sock', n) for n in
                          ('copied_seq', 'rcv_nxt', 'write_seq', 'snd_nxt', 'snd_una', 'snd_wnd', 'packets_out')}
                receive = sequence_distance(values['rcv_nxt'], values['copied_seq'])
                prefix.limit = min(prefix.limit, receive)
                not_sent = sequence_distance(values['write_seq'], values['snd_nxt'])
                unacked = sequence_distance(values['snd_nxt'], values['snd_una'])
                out.update(status='read', receive_unread_bytes=receive, send_not_sent_bytes=not_sent,
                           send_unacknowledged_bytes=unacked, peer_receive_window_bytes=values['snd_wnd'],
                           sequences=values, receive_queue_walked=0)
                if not self.payload_bytes:
                    return out
                head = sk + self.l.off('sock', 'sk_receive_queue')
                current, previous, seen = self.val(head, 'sk_buff_head', 'next'), head, set()
                while current != head:
                    if not current or current in seen or len(seen) >= self.max_nodes:
                        raise AnalysisError('TCP receive queue cycle/null/limit')
                    seen.add(current)
                    if self.val(current, 'sk_buff', 'prev') != previous:
                        raise AnalysisError('TCP receive queue backlink mismatch')
                    if receive and prefix.length < min(receive, prefix.limit) and not prefix.error:
                        try:
                            cb = current + self.l.off('sk_buff', 'cb')
                            seq = self.val(cb, 'tcp_skb_cb', 'seq')
                            # We expose a contiguous stream prefix, not stale consumed bytes.
                            expected = (values['copied_seq'] + prefix.length) & 0xffffffff
                            skip = (expected - seq) & 0xffffffff
                            if skip >= 1 << 31:
                                raise AnalysisError('TCP receive sequence gap before payload prefix')
                            if skip < self.val(current, 'sk_buff', 'len'):
                                self.skb_prefix(current, skip, prefix)
                        except AnalysisError as exc:
                            prefix.error = str(exc)
                    previous, current = current, self.val(current, 'sk_buff', 'next')
                out['receive_queue_walked'] = len(seen)
                if self.val(head, 'sk_buff_head', 'prev') != previous or self.val(head, 'sk_buff_head', 'qlen') != len(seen):
                    raise AnalysisError('TCP receive queue length/tail mismatch')
                if receive and self.payload_bytes and prefix.length < min(receive, prefix.limit) and not prefix.error:
                    prefix.error = 'Unread sequence bytes not fully represented in walked receive queue'
                out['payload'] = prefix.result(receive)
            except AnalysisError as exc:
                out.update(status='partial', error=str(exc))
                if 'receive_unread_bytes' in out:
                    out['payload'] = prefix.result(out['receive_unread_bytes'])
            return out


    # ---- Call buffer and memory links ----

    def attach_memory_regions(processes, mappings):
        """Join the requested interval to already enumerated, current VMAs."""
        for process in processes.values():
            for thread in process.get('activity', {}).get('threads', []):
                mm = thread.get('syscall_mm_address')
                if mm is None:
                    continue
                arguments = thread.get('syscall_arguments', {})
                if 'buffer_address' in arguments:
                    attach_buffer_regions(thread, mappings.mms.get(int(mm, 16)))
                # Other pointer arguments identify structures for the runtime
                # reader. They are not direct payload ranges or mprotect requests.
                if not ('address' in arguments and 'length' in arguments):
                    continue
                meta = mappings.mms.get(int(mm, 16))
                thread['current_memory_regions'] = None
                if meta is None:
                    continue
                arguments = thread['syscall_arguments']
                lo = int(arguments['address'], 16)
                length = arguments['length']
                if length > (1 << 64) - lo:
                    thread.setdefault('errors', []).append('Requested address interval overflows 64 bits')
                    continue
                hi = lo + length
                thread['current_memory_regions'] = [{
                    'vma_address': hex(v['address']), 'mm_address': mm,
                    'start': hex(v['start']), 'end': hex(v['end']), 'flags': v['flags'],
                    'file_address': hex(v['file']) if v['file'] else None,
                    'file_page_offset': v['file_page_offset']}
                    for v in meta['vmas'] if v['start'] < hi and lo < v['end'] and length]
                if meta.get('vma_status') != 'read':
                    thread.setdefault('errors', []).append('Current VMA enumeration is incomplete')
            if any(t.get('errors') for t in process.get('activity', {}).get('threads', [])):
                process['activity']['status'] = 'partial'

    def attach_buffer_regions(thread, meta):
        """Intersect a requested direct user buffer with existing VMA metadata.

        mapped_file_offset refers to the buffer's backing file, never the FD
        being read/written. No user bytes, page-cache bytes or vector contents
        are read. A request count is not a completed transfer count.
        """
        thread['buffer_memory_regions'] = None
        args = thread['syscall_arguments']
        start, count = int(args['buffer_address'], 16), args['count']
        if not 0 <= start < 1 << 64 or not 0 <= count <= (1 << 64) - start:
            thread.setdefault('errors', []).append('Requested buffer interval overflows 64 bits')
            return
        if meta is None:
            return
        regions = []
        for v in meta['vmas']:
            lo, hi = max(start, v['start']), min(start + count, v['end'])
            if lo >= hi:
                continue
            entry = {'mm_address': thread['syscall_mm_address'], 'vma_address': hex(v['address']),
                     'start': hex(lo), 'end': hex(hi), 'buffer_offset': lo - start,
                     'flags': v['flags'], 'file_address': hex(v['file']) if v['file'] else None}
            if v['file']:
                # The reader supports Linux x86-64 with 4 KiB base pages.
                entry['mapped_file_offset'] = v['file_page_offset'] * 4096 + lo - v['start']
            regions.append(entry)
        thread['buffer_memory_regions'] = regions
        if meta.get('vma_status') != 'read':
            thread.setdefault('errors', []).append('Current buffer VMA enumeration is incomplete')

    def link_call_memory(processes, mappings: MappingSnapshot) -> StageResult:
        workspace = {pid: {'activity': copy.deepcopy(record['activity'])}
                     for pid, record in processes.items() if 'activity' in record}
        attach_memory_regions(workspace, mappings)
        return {'processes': workspace, 'scope': {}}


    # ---- Current thread calls ----


    _attach_memory_regions = attach_memory_regions; _attach_buffer_regions = attach_buffer_regions


    # Linux x86-64 syscall ABI. A saved number alone is NOT accepted: the bounded
    # ORC walk must reach the task's full user register frame and matching entry path.
    # x86-64 ABI arguments, retaining pointer values even when user pages are absent.
    # "pointer" is a location, not bytes read from that location.


    class Activity:
        def __init__(self, inputs: ActivityInputs, layout, max_nodes=4096, payload_bytes=160):
            self.inputs, self.l, self.r = inputs, layout, inputs.r
            self.max_nodes, self.payload_bytes = max_nodes, payload_bytes
            self.pid_targets, self.pid_target_errors, self.seconds = None, [], 0.0
            self.stats = {'processes': 0, 'threads': 0, 'syscalls_verified': 0,
                          'unique_epolls': 0, 'unique_pipes': 0, 'unique_tcp_sockets': 0}
            fields = FieldAccess(self.r, layout)
            self.val, self.symbol = fields.value, fields.symbol
            self.unwinder = KernelUnwinder(self.r, layout, fields, max_nodes)
            self.unwind = self.unwinder.unwind
            self.resources = ResourceActivity(self.r, layout, inputs.files, fields, max_nodes, payload_bytes, self.stats)

        attach_memory_regions = staticmethod(_attach_memory_regions)
        attach_buffer_regions = staticmethod(_attach_buffer_regions)


        def fd_target(self, task, fd):
            table = self.r.value(task, 'task_struct', 'files')
            info = self.inputs.tables.get(table)
            if info is None:
                return {'fd': fd, 'files_struct': hex(table) if table else None,
                        'status': 'fd_table_not_indexed', 'errors': ['Current FD table was not indexed']}
            found = [file for number, file in info['entries'] if number == fd]
            if len(found) != 1:
                return {'fd': fd, 'files_struct': hex(table), 'status': 'not_in_current_fd_table',
                        'errors': ['FD has no unique binding in the observed current table']}
            return {'fd': fd, 'file_address': hex(found[0]), 'files_struct': hex(table),
                    'status': 'current_fd_binding_candidate'}

        def pid_numbers(self, task, host_tid):
            pointer = self.val(task, 'task_struct', 'thread_pid')
            if not pointer:
                raise AnalysisError('Null task thread_pid')
            level = self.val(pointer, 'pid', 'level')
            if not 0 <= level <= 32:
                raise AnalysisError('Invalid PID namespace level')
            base = pointer + self.l.off('pid', 'numbers')
            values = []
            for index in range(level + 1):
                entry = base + index * self.l.sizes['upid']
                number = self.val(entry, 'upid', 'nr')
                namespace = self.val(entry, 'upid', 'ns')
                if not namespace or number <= 0 or (index == 0 and number != host_tid):
                    raise AnalysisError('PID namespace number does not match task')
                inum = self.val(namespace + self.l.off('pid_namespace', 'ns'), 'ns_common', 'inum')
                values.append((namespace, inum, number))
            return values

        def thread_identity(self, task, tid):
            """Kernel-only join keys, including threads whose saved context is stale.

            Identity read failure must not suppress an otherwise verifiable call.
            Neither namespace IDs nor start times are guessed from the process leader.
            """
            out = {'namespace_tid': None, 'pid_namespace_inum': None,
                   'start_boottime_ns': None, 'mm_address': None}
            errors = []
            try:
                _, namespace, number = self.pid_numbers(task, tid)[-1]
                out.update(namespace_tid=number, pid_namespace_inum=namespace)
            except AnalysisError as exc:
                errors.append('thread PID namespace: ' + str(exc))
            for field, key in (('start_boottime', 'start_boottime_ns'), ('mm', 'mm_address')):
                try:
                    if not self.l.has('task_struct', field):
                        raise AnalysisError('Missing task_struct.' + field)
                    value = self.val(task, 'task_struct', field)
                    out[key] = (hex(value) if value else None) if field == 'mm' else value
                except AnalysisError as exc:
                    errors.append('thread ' + field + ': ' + str(exc))
            if errors:
                out['identity_errors'] = errors
            return out

        def process_targets(self, task, tid, number):
            if number <= 0:
                return []
            namespace, inum, _ = self.pid_numbers(task, tid)[-1]
            if self.pid_targets is None:
                self.pid_targets = {}
                for pid, leader in self.inputs.tasks.items():
                    try:
                        for other, other_tid in self.inputs.threads(pid, leader):
                            for ns, ns_inum, ns_tid in self.pid_numbers(other, other_tid):
                                self.pid_targets.setdefault((ns, ns_tid), []).append({
                                    'pid': pid, 'tid': other_tid, 'task_address': hex(other),
                                    'namespace_tid': ns_tid, 'pid_namespace_inum': ns_inum})
                    except AnalysisError as exc:
                        self.pid_target_errors.append({'pid': pid, 'error': str(exc)})
            found = self.pid_targets.get((namespace, number), [])
            if len(found) != 1:
                raise AnalysisError(f'Target TID {number} in PID namespace {inum}: {len(found)} indexed matches')
            return found

        def kernel_string(self, address, limit=4096):
            pieces, total = [], 0
            while total < limit:
                take = min(64, 4096 - ((address + total) & 4095), limit - total)
                block = self.r.read(address + total, take)
                end = block.find(b'\0')
                pieces.append(block if end < 0 else block[:end])
                if end >= 0:
                    return b''.join(pieces)
                total += take
            raise AnalysisError('Kernel pathname has no terminator within PATH_MAX')

        def path_reference(self, address):
            mnt = self.val(address, 'path', 'mnt')
            dentry = self.val(address, 'path', 'dentry')
            if not mnt or not dentry:
                raise AnalysisError('Null VFS path reference')
            return {'mount_address': hex(mnt), 'dentry_address': hex(dentry),
                    'inode_address': hex(self.r.value(dentry, 'dentry', 'd_inode'))}

        def pathname_context(self, task, arguments):
            result = {'path_lookup': None}
            directory_fd = arguments.get('directory_fd', -100)
            if directory_fd >= 0:
                result['directory_fd'] = self.fd_target(task, directory_fd)
            elif directory_fd == -100:
                fs = self.val(task, 'task_struct', 'fs')
                if not fs:
                    raise AnalysisError('Null task fs')
                result['current_directory'] = self.path_reference(fs + self.l.off('fs_struct', 'pwd'))
            nd = self.val(task, 'task_struct', 'nameidata')
            if not nd:
                return result
            filename = self.val(nd, 'nameidata', 'name')
            if not filename:
                return result
            uptr = self.val(filename, 'filename', 'uptr')
            if uptr != int(arguments['path_address'], 16):
                raise AnalysisError('Active nameidata filename does not match syscall user pointer')
            name = self.kernel_string(self.val(filename, 'filename', 'name'))
            item = {'nameidata_address': hex(nd), 'filename_address': hex(filename),
                    'user_address': hex(uptr), 'name_bytes_hex': name.hex()}
            try:
                item['name'] = name.decode('utf-8')
            except UnicodeDecodeError:
                pass  # Original bytes remain lossless in name_bytes_hex.
            item['path'] = self.path_reference(nd + self.l.off('nameidata', 'path'))
            result['path_lookup'] = item
            return result


        def thread(self, task, tid):
            out = {'tid': tid, 'task_address': hex(task), 'kernel_frames': [],
                   **self.thread_identity(task, tid)}
            self.stats['threads'] += 1
            try:
                state_name = '__state' if self.l.has('task_struct', '__state') else 'state'
                state = self.val(task, 'task_struct', state_name)
                on_cpu = self.val(task, 'task_struct', 'on_cpu')
                out.update(state_bits=state, on_cpu=on_cpu)
                exiting = self.val(task, 'task_struct', 'exit_state') if self.l.has('task_struct', 'exit_state') else 0
                out['state'] = ('exiting' if exiting else 'running_or_runnable' if not state or on_cpu else
                                'stopped' if state & 4 else 'traced' if state & 8 else
                                'uninterruptible' if state & 2 else 'interruptible' if state & 1 else 'other')
                if out['state'] in ('running_or_runnable', 'stopped', 'traced', 'exiting'):
                    out['status'] = 'saved_context_not_used'
                    return out
                values, stop = self.unwind(task, out['kernel_frames'])
                out.update(status='read', unwind_stop=stop)
                if values is None:
                    out['syscall_status'] = 'no_full_user_register_frame'
                    return out
                out['saved_registers'] = values
                number = values['orig_ax']
                if number not in SYSCALLS:
                    out['syscall_status'] = 'unsupported_or_not_a_syscall'
                    out['saved_syscall_number'] = number
                    return out
                name, kind = SYSCALLS[number]
                if not syscall_path_matches(number, out['kernel_frames']):
                    out['syscall_status'] = 'saved_number_and_stack_disagree'
                    return out
                out['syscall'] = {'name': name, 'number': number}
                out['syscall_status'], out['wait_kind'] = 'verified_saved_context', kind
                self.stats['syscalls_verified'] += 1
                if kind in ('fd', 'epoll'):
                    out['wait_target'] = self.fd_target(task, values['di'] & 0xffffffff)
                elif kind == 'futex':
                    out['wait_target'] = {'kind': 'futex', 'user_address': hex(values['di']),
                                          'operation': values['si'] & 0xffffffff,
                                          'owner_status': 'not_determined_from_kernel_alone'}
                    mm = self.val(task, 'task_struct', 'mm')
                    out['syscall_mm_address'] = hex(mm) if mm else None
                    if not any('futex' in f['function'] and 'wait' in f['function'] for f in out['kernel_frames']):
                        out['wait_target']['status'] = 'syscall_argument_only_wait_not_verified'
                elif kind == 'timer':
                    out['wait_target'] = {'kind': 'timer'}
                elif kind == 'signal':
                    out['wait_target'] = {'kind': 'signal'}
                elif kind == 'child':
                    out['wait_target'] = {'kind': 'child_process'}
                if number in SYSCALL_ARGUMENTS:
                    arguments = syscall_arguments(number, values)
                    out['syscall_arguments'] = arguments
                    if 'buffer_address' in arguments:
                        out['buffer_memory_regions'] = None
                    mm = self.val(task, 'task_struct', 'mm')
                    out['syscall_mm_address'] = hex(mm) if mm else None
                    if kind == 'pathname':
                        out.update(self.pathname_context(task, arguments))
                    elif kind == 'process' and not (number == 101 and arguments['request'] == 0):
                        target = arguments.get('target_tid', arguments.get('target_pid'))
                        out['target_processes'] = None
                        out['target_processes'] = self.process_targets(task, tid, target)
            except AnalysisError as exc:
                out.update(status='partial' if out['kernel_frames'] else 'unavailable', error=str(exc))
            return out


        def run(self, pid, process):
            """Return this process's activity/resource patches; do not mutate the input."""
            workspace = {key: copy.deepcopy(process.get(key, [])) for key in ('files', 'ipc', 'network')}
            self._populate_process(pid, workspace)
            return workspace

        def _populate_process(self, pid, process):
            started = time.perf_counter()
            self.stats['processes'] += 1
            activity = {'status': 'read_in_supported_scope', 'threads': [], 'errors': []}
            process['activity'] = activity
            try:
                for task, tid in self.inputs.threads(pid, self.inputs.tasks[pid]):
                    if len(activity['threads']) >= self.max_nodes:
                        raise AnalysisError('Activity thread limit')
                    activity['threads'].append(self.thread(task, tid))
            except AnalysisError as exc:
                activity['errors'].append(str(exc))
            for group in ('files', 'ipc', 'network'):
                for entry in process[group]:
                    if group != 'network':
                        result = self.resources.file(int(entry['file_address'], 16))
                        if result:
                            entry['kernel_data'] = result
                    else:
                        sockets = [entry] + entry.get('mptcp_subflows', [])
                        for sock in sockets:
                            if sock.get('protocol') == 'tcp' and sock.get('socket_protocol') != 'mptcp':
                                sock['kernel_data'] = self.resources.tcp(int(sock['sk_address'], 16), sock)
                            else:
                                sock['kernel_data'] = {'status': 'unsupported',
                                    'reason': 'Payload/progress decoding supports TCP, pipe and eventfd in this version'}
            if (activity['errors'] or any(t['status'] in ('partial', 'unavailable') or t.get('identity_errors') for t in activity['threads']) or
                    any(e.get('kernel_data', {}).get('status') in ('partial', 'unavailable')
                        for group in ('files', 'network', 'ipc') for e in process[group])):
                activity['status'] = 'partial'
            activity['threads'].sort(key=lambda t: t['tid'])
            self.seconds += time.perf_counter() - started
    return _Component(**locals())

_components['process_activity'] = _load_process_activity()


# ---- process_pending ----
def _load_process_pending():
    """References held outside ordinary file descriptor tables.

    Linux 6.18-style UNIX SCM_RIGHTS queues and io_uring registered file nodes.
    Root discovery is bounded to indexed UNIX sockets and io_uring FDs; this is not
    a whole-heap reconstruction or a complete in-flight io_uring request decoder."""

    import gzip
    import json
    import lzma
    import struct
    import time
    identity = _components['kernel_io']
    PendingInputs = _components['analysis_contracts'].PendingInputs; StageResult = _components['analysis_contracts'].StageResult; collect_stage = _components['analysis_contracts'].collect_stage
    from collections import defaultdict
    AnalysisError = _components['kernel_io'].AnalysisError


    # ---- process_pending ----


    FIELDS = {
        'task_struct': 'thread_pid', 'pid': 'level numbers', 'upid': 'nr',
        'sock': 'sk_receive_queue', 'sk_buff_head': 'next prev qlen',
        'sk_buff': 'next prev cb len data_len data',
        'unix_sock': 'scm_stat.nr_fds.counter',
        'unix_skb_parms': 'fp pid uid.val gid.val consumed',
        'scm_fp_list': 'count max fp',
        'io_ring_ctx': 'file_table.data.nr file_table.data.nodes file_table.bitmap',
        'io_rsrc_node': 'type refs file_ptr',
    }


    class PendingLayout:
        @staticmethod
        def load(path, cache, compiler):
            key = {'source': identity.file_identity(path), 'pending_layout': 1}
            data = cache.get('pending_isf', key)
            if data:
                return compiler(data), True
            opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                raw = json.load(stream)
            result = compiler.compile(raw, FIELDS, ('io_uring_fops',))
            cache.put('pending_isf', key, result.data)
            return result, False


    def untag_registered_file(value):
        # Linux v6.18 io_uring/filetable.h: FFS_NOWAIT=1, FFS_ISREG=2.
        address = value & ~3
        if not address or address & 7:
            raise AnalysisError('Invalid tagged io_uring file reference')
        return address


    class PendingResources:
        def __init__(self, inputs: PendingInputs, layout, max_nodes=4096, payload_bytes=160, paths=True):
            self.inputs, self.r, self.l = inputs, inputs.r, layout
            self.max_nodes, self.payload_bytes, self.paths = max_nodes, payload_bytes, paths
            self.files, self.messages, self.rings = {}, [], []
            self.errors, self.pid_objects = [], None
            self.seconds = 0.0
            self.reference_count = 0
            self.stats = {'unix_sockets_checked': 0, 'unix_queues_walked': 0,
                          'queued_file_references': 0, 'io_uring_rings': 0,
                          'registered_file_references': 0, 'unique_held_files': 0}

        def value(self, address, typ, name):
            field = self.l.field(typ, name)
            if not 1 <= field['size'] <= 8:
                raise AnalysisError('Not a pending-resource scalar: ' + typ + '.' + name)
            return self.r.uint(address + field['offset'], field['size'])

        def error(self, kind, address, exc):
            self.errors.append({'scope': kind, 'address': hex(address), 'error': str(exc)})

        def credential(self, pointer):
            result = {'pid_object': hex(pointer), 'source': 'queued_scm_credentials',
                      'status': 'no_current_task_pointer_match', 'processes': []}
            if not pointer:
                result['status'] = 'not_present'
                return result
            level = self.value(pointer, 'pid', 'level')
            if level > 32:
                raise AnalysisError('Invalid queued credential PID level')
            result['host_tid'] = self.value(pointer + self.l.off('pid', 'numbers'), 'upid', 'nr')
            if self.pid_objects is None:
                self.pid_objects = defaultdict(list)
                for pid, task in self.inputs.tasks.items():
                    try:
                        for thread, tid in self.inputs.threads(pid, task):
                            ref = self.value(thread, 'task_struct', 'thread_pid')
                            self.pid_objects[ref].append({'pid': pid, 'tid': tid})
                    except AnalysisError as exc:
                        self.error('credential_task_index', task, exc)
            result['processes'] = self.pid_objects.get(pointer, [])
            if result['processes']:
                result['status'] = 'current_task_pointer_match'
            return result

        def held_file(self, address, holder):
            if self.reference_count >= 200000:
                raise AnalysisError('Global pending-file reference budget reached')
            self.reference_count += 1
            key = hex(address)
            if key not in self.files:
                value = self.inputs.decode_file(address)
                if self.paths:
                    value.update(self.inputs.path(address))
                value['current_fd_owners'] = self.inputs.owners([address], 0)
                value['fd_owner_search_status'] = 'complete_in_acquired_task_fd_scope' if self.inputs.owner_index_complete else 'partial'
                value['kernel_holders'] = []
                self.files[key] = value
                if value.get('errors'):
                    self.error('held_file', address, '; '.join(value['errors']))
            self.files[key]['kernel_holders'].append(holder)
            return key

        def unix_queue(self, sk):
            self.stats['unix_sockets_checked'] += 1
            expected = self.value(sk, 'unix_sock', 'scm_stat.nr_fds.counter')
            if expected > self.max_nodes:
                raise AnalysisError('UNIX queued-file count exceeds bound or is negative')
            if not expected:
                return
            self.stats['unix_queues_walked'] += 1
            owners = self.inputs.socket_owners(sk, 0)
            peer = int(self.inputs.sockets[sk].get('peer_sk_address', '0'), 16)
            peer_owners = self.inputs.socket_owners(peer, 0) if peer else []
            head = sk + self.l.off('sock', 'sk_receive_queue')
            current, previous, seen = self.value(head, 'sk_buff_head', 'next'), head, set()
            references = 0
            while current != head:
                if not current or current in seen or len(seen) >= self.max_nodes:
                    raise AnalysisError('UNIX receive queue cycle/null/limit')
                seen.add(current)
                if self.value(current, 'sk_buff', 'prev') != previous:
                    raise AnalysisError('UNIX receive queue backlink mismatch')
                cb = current + self.l.off('sk_buff', 'cb')
                fp = self.value(cb, 'unix_skb_parms', 'fp')
                if fp:
                    count = self.value(fp, 'scm_fp_list', 'count')
                    maximum = self.value(fp, 'scm_fp_list', 'max')
                    capacity = self.l.field('scm_fp_list', 'fp')['size'] // 8
                    if not 0 < count <= maximum <= capacity or references + count > self.max_nodes:
                        raise AnalysisError('Invalid scm_fp_list count/capacity')
                    credential = self.credential(self.value(cb, 'unix_skb_parms', 'pid'))
                    message = {'message_address': hex(current), 'receiver_sk_address': hex(sk),
                        'receiver_owners': owners, 'connected_peer_owners': peer_owners,
                        'credential': credential, 'credential_uid': self.value(cb, 'unix_skb_parms', 'uid.val'),
                        'credential_gid': self.value(cb, 'unix_skb_parms', 'gid.val'), 'file_addresses': [],
                        'state': 'queued_for_receive', 'receiver_fd_installation': 'not_observed_from_this_queued_message'}
                    self.messages.append(message)
                    data = self.r.read(fp + self.l.off('scm_fp_list', 'fp'), count * 8)
                    for position, (file,) in enumerate(struct.iter_unpack('<Q', data)):
                        if not file:
                            raise AnalysisError('Queued SCM file reference is null')
                        holder = {'kind': 'scm_rights', 'message_address': hex(current), 'receiver_sk_address': hex(sk),
                                  'position': position, 'owners': owners}
                        message['file_addresses'].append(self.held_file(file, holder))
                        references += 1
                    self.stats['queued_file_references'] += count
                    length, fragmented = self.value(current, 'sk_buff', 'len'), self.value(current, 'sk_buff', 'data_len')
                    consumed = self.value(cb, 'unix_skb_parms', 'consumed')
                    if fragmented > length or consumed > length:
                        raise AnalysisError('UNIX skb length/consumed state inconsistent')
                    message.update(length=length, data_len=fragmented, consumed=consumed)
                    take = min(self.payload_bytes, max(0, length - fragmented - consumed))
                    message['payload'] = {'total_bytes': length - consumed, 'captured_bytes': 0,
                        'status': 'disabled' if not self.payload_bytes else 'not_captured_or_unsupported',
                        'prefix_hex': '', 'complete_payload': False}
                    if take:
                        try:
                            payload = self.r.read(self.value(current, 'sk_buff', 'data') + consumed, take)
                            message['payload'].update(captured_bytes=len(payload), prefix_hex=payload.hex(), status='captured_prefix',
                                                      complete_payload=len(payload) == length - consumed)
                        except AnalysisError as exc:
                            message['payload'].update(status='read_error', error=str(exc))
                            self.error('unix_payload_prefix', current, exc)
                previous, current = current, self.value(current, 'sk_buff', 'next')
            if self.value(head, 'sk_buff_head', 'prev') != previous or self.value(head, 'sk_buff_head', 'qlen') != len(seen):
                raise AnalysisError('UNIX receive queue length/tail mismatch')
            if references != expected:
                raise AnalysisError('Walked SCM file references disagree with socket scm_fds counter')

        def ring(self, file):
            self.stats['io_uring_rings'] += 1
            ctx = self.r.value(file, 'file', 'private_data')
            count = self.value(ctx, 'io_ring_ctx', 'file_table.data.nr')
            nodes = self.value(ctx, 'io_ring_ctx', 'file_table.data.nodes')
            if count > self.max_nodes or count and not nodes:
                raise AnalysisError('io_uring registered table exceeds bound/null')
            owners = self.inputs.owners([file], 0)
            ring = {'ring_file_address': hex(file), 'context_address': hex(ctx), 'owners': owners,
                    'capacity': count, 'slots': [], 'inflight_requests_status': 'not_decoded'}
            self.rings.append(ring)
            bitmap = self.value(ctx, 'io_ring_ctx', 'file_table.bitmap')
            bits = self.r.read(bitmap, (count + 7) // 8) if count and bitmap else None
            for first in range(0, count, 256):
                size = min(256, count - first)
                data = self.r.read(nodes + first * 8, size * 8)
                for offset, (node,) in enumerate(struct.iter_unpack('<Q', data)):
                    index = first + offset
                    if bits is not None and bool(bits[index // 8] & (1 << (index & 7))) != bool(node):
                        raise AnalysisError('io_uring registered bitmap/node mismatch')
                    if not node:
                        continue  # Registered table can intentionally contain holes.
                    if self.value(node, 'io_rsrc_node', 'type') != 0:
                        raise AnalysisError('io_uring node is not a file resource')
                    refs = self.value(node, 'io_rsrc_node', 'refs')
                    if not 0 < refs < 1 << 31:
                        raise AnalysisError('Invalid io_uring resource node references')
                    tagged = self.value(node, 'io_rsrc_node', 'file_ptr')
                    address = untag_registered_file(tagged)
                    holder = {'kind': 'io_uring_registered_file', 'ring_file_address': hex(file),
                              'slot': index, 'owners': owners}
                    key = self.held_file(address, holder)
                    ring['slots'].append({'slot': index, 'file_address': key, 'node_address': hex(node), 'tag_bits': tagged & 3})
                    self.stats['registered_file_references'] += 1

        def run(self, processes) -> StageResult:
            """Return pending-resource patches, file artifacts and coverage; input is read-only."""
            result = collect_stage(processes, 'pending_resources', self._populate)
            result['files'] = self.files
            return result

        def _populate(self, processes):
            started = time.perf_counter()
            for sk, data in self.inputs.sockets.items():
                if data.get('protocol') != 'unix':
                    continue
                try:
                    self.unix_queue(sk)
                except AnalysisError as exc:
                    self.error('unix_scm_queue', sk, exc)
            if 'io_uring_fops' in self.l.symbols:
                symbol = self.l.symbols['io_uring_fops'] + self.r.base.slide
                for file in self.inputs.files:
                    try:
                        if self.r.value(file, 'file', 'f_op') == symbol:
                            self.ring(file)
                    except AnalysisError as exc:
                        self.error('io_uring_file', file, exc)
            else:
                self.error('io_uring_capability', 0, 'io_uring_fops symbol unavailable')
            self.stats['unique_held_files'] = len(self.files)
            for pid, process in processes.items():
                if process.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                    continue
                number = int(pid)
                process['pending_resources'] = {
                    'status': 'partial' if self.errors else 'read_in_indexed_sources',
                    'queued_transfers': [m for m in self.messages if any(o['pid'] == number for o in m['receiver_owners'])],
                    'credential_linked_transfers': [m for m in self.messages if any(p['pid'] == number for p in m['credential']['processes'])],
                    'registered_rings': [r for r in self.rings if any(o['pid'] == number for o in r['owners'])]}
            self.seconds = time.perf_counter() - started
            return {'enabled': True, 'status': 'partial' if self.errors else 'complete_in_indexed_source_scope',
                    'max_file_references': 200000,
                    'stats': self.stats, 'errors': self.errors}


    def present_pending(raw, files, owners):
        def file_view(address):
            item = files[address]
            mode = item.get('access_mode', 0) & 3
            value = {'path': item.get('path'), 'type': item.get('kind'), 'deleted': item.get('unlinked'),
                     'access': {0: 'unknown', 1: 'read', 2: 'write', 3: 'read_write'}[mode],
                     'position': item.get('position'), 'current_fd_owners': owners(item['current_fd_owners']),
                     'fd_owner_search_status': item.get('fd_owner_search_status', 'unknown'),
                     'held_by': []}
            for holder in item['kernel_holders']:
                value['held_by'].append({'kind': holder['kind'], 'owners': owners(holder['owners']),
                                        **({'slot': holder['slot']} if 'slot' in holder else {})})
            if item.get('errors'):
                value['issue'] = '보관된 파일 정보 일부를 읽지 못했습니다.'
            return value
        def message_view(message):
            credential = message['credential']
            value = {'state': message['state'], 'receiver_fd_installation': message['receiver_fd_installation'],
                     'receiver_sockets': owners(message['receiver_owners']),
                     'connected_peers': owners(message['connected_peer_owners']),
                     'credential_reference': {'host_tid': credential.get('host_tid'), 'status': credential['status'],
                        'processes': [{'pid': p['pid'], 'tid': p['tid']} for p in credential['processes']]},
                     'files': [file_view(f) for f in message['file_addresses']]}
            if 'payload' in message:
                value['payload'] = {k: v for k, v in message['payload'].items() if k != 'error'}
                if message['payload'].get('error'):
                    value['payload']['issue'] = '전달 메시지의 내용 일부를 읽지 못했습니다.'
                try:
                    text = bytes.fromhex(value['payload']['prefix_hex']).decode('utf-8')
                    if all(c.isprintable() or c in '\r\n\t' for c in text):
                        value['payload']['preview_text'] = text
                except UnicodeDecodeError:
                    pass
            return value
        return {'status': raw['status'],
                'queued_transfers': [message_view(m) for m in raw['queued_transfers']],
                'credential_linked_transfers': [message_view(m) for m in raw['credential_linked_transfers']],
                'registered_rings': [{'ring_fds': owners(r['owners']), 'capacity': r['capacity'],
                    'inflight_requests_status': r['inflight_requests_status'],
                    'slots': [{'slot': s['slot'], 'file': file_view(s['file_address'])} for s in r['slots']]}
                    for r in raw['registered_rings']]}
    return _Component(**locals())

_components['process_pending'] = _load_process_pending()


# ---- process_execution ----
def _load_process_execution():
    """Executable backing, retained mappings and established ptrace links.

    Kernel object metadata only. No filesystem reads, content scan or malware score.
    Reuses the physical-sharing module's VMA walk; --no-memory needs no user PTEs."""

    import copy
    import gzip
    import json
    import lzma
    import time
    ExecutionInputs = _components['analysis_contracts'].ExecutionInputs; StageResult = _components['analysis_contracts'].StageResult; collect_stage = _components['analysis_contracts'].collect_stage
    from collections import defaultdict
    AnalysisError = _components['kernel_io'].AnalysisError; file_identity = _components['kernel_io'].file_identity


    # ---- process_execution ----


    FIELDS = {'task_struct': 'mm ptrace parent', 'mm_struct': 'exe_file context.vdso'}


    class ExecutionLayout:
        @staticmethod
        def load(path, cache, compiler):
            key = {'source': file_identity(path), 'execution_layout': 1}
            data = cache.get('execution_isf', key)
            if data:
                return compiler(data), True
            opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                result = compiler.compile(json.load(stream), FIELDS, ())
            cache.put('execution_isf', key, result.data)
            return result, False


    def review_reasons(region, backing):
        """Review cues are observed properties, never execution/attack verdicts."""
        result = []
        executable = region['permissions']['execute']
        if executable and region['permissions']['write']:
            result.append('writable_executable_mapping')
        if executable and region['backing'] == 'anonymous' and region.get('role') != 'kernel_vdso':
            result.append('anonymous_executable_mapping')
        if backing.get('unlinked'):
            result.append('unlinked_file_mapping')
        if backing.get('filesystem_magic') == '0x1021994' and (backing.get('path') or '').lstrip('/').startswith('memfd:'):
            result.append('shmem_file_with_memfd_name')
        return result


    class Execution:
        def __init__(self, inputs: ExecutionInputs, layout, mappings, paths=True):
            self.inputs, self.r, self.l, self.mapping = inputs, inputs.r, layout, mappings
            self.paths, self.files = paths, {}
            self.errors, self.traces = [], []
            self.seconds = 0

        def value(self, addr, typ, field):
            f = self.l.field(typ, field)
            if not 1 <= f['size'] <= 8:
                raise AnalysisError('Not scalar: ' + typ + '.' + field)
            return self.r.uint(addr + f['offset'], f['size'])

        def file(self, address):
            key = hex(address)
            if key not in self.files:
                entry = copy.deepcopy(self.inputs.files.get(address) or self.inputs.decode_file(address))
                if self.paths:
                    entry.update(self.inputs.path(address))
                addresses = ({address} | set(self.inputs.inode_files.get(entry.get('inode_address'), ()))
                             if entry.get('inode_relation_semantics') == 'same_vfs_inode' else {address})
                references = self.inputs.owners(addresses, 0)
                for reference in references:
                    opened = self.inputs.files.get(int(reference['file_address'], 16), {})
                    mode = opened.get('access_mode')
                    reference['access'] = {0: 'none', 1: 'read', 2: 'write', 3: 'read_write'}.get(
                        mode & 3 if mode is not None else None, 'unknown')
                    reference['basis'] = 'same_open_file' if reference['file_address'] == key else 'same_vfs_inode'
                entry['current_fd_references'] = references
                entry['fd_owner_search_status'] = 'complete_in_acquired_fd_scope' if self.inputs.owner_index_complete else 'partial'
                entry['status'] = 'partial' if entry['errors'] or entry.get('path_status') == 'read_error' else 'read'
                self.files[key] = entry
            return self.files[key]

        def index_threads(self):
            users, by_task, candidates = defaultdict(lambda: defaultdict(list)), {}, []
            for pid, task in self.inputs.tasks.items():
                try:
                    for thread, tid in self.inputs.threads(pid, task):
                        by_task[thread] = (pid, tid)
                        mm = self.value(thread, 'task_struct', 'mm')
                        if mm:
                            users[pid][mm].append(tid)
                        if self.value(thread, 'task_struct', 'ptrace'):
                            candidates.append((pid, tid, thread, self.value(thread, 'task_struct', 'parent')))
                except AnalysisError as exc:
                    self.errors.append({'scope': 'thread_execution_index', 'pid': pid, 'error': str(exc)})
            for pid, tid, task, parent in candidates:
                tracer = by_task.get(parent)
                self.traces.append({'tracee_pid': pid, 'tracee_tid': tid,
                    'tracer_pid': tracer[0] if tracer else None, 'tracer_tid': tracer[1] if tracer else None,
                    'task_address': hex(task), 'tracer_task_address': hex(parent),
                    'basis': 'task.ptrace_nonzero_and_parent_pointer',
                    'status': 'observed' if tracer else 'tracer_not_in_acquired_task_index'})
            return users

        def space(self, mm, tids):
            out = {'mm_address': hex(mm), 'thread_ids': sorted(tids), 'executable_file': None,
                   'mappings': [], 'errors': []}
            try:
                exe = self.value(mm, 'mm_struct', 'exe_file')
                if exe:
                    self.file(exe)
                    out['executable_file'] = hex(exe)
                    out['executable_status'] = 'observed'
                else:
                    out['executable_status'] = 'no_exe_file_reference'
            except AnalysisError as exc:
                out['errors'].append({'field': 'mm.exe_file', 'error': str(exc)})
                out['executable_status'] = 'unavailable'
            try:
                vdso = self.value(mm, 'mm_struct', 'context.vdso')
                out['vdso_address'] = hex(vdso) if vdso else None
                out['vdso_status'] = 'read'
            except AnalysisError as exc:
                vdso = None
                out['vdso_status'] = 'unavailable'
                out['errors'].append({'field': 'mm.context.vdso', 'error': str(exc)})
            meta = self.mapping(mm)
            out['vma_count'] = len(meta['vmas'])
            out['errors'].extend(meta['errors'])
            for vma in meta['vmas']:
                backing = self.file(vma['file']) if vma['file'] else {}
                if backing.get('status') == 'partial':
                    out['errors'].append({'field': 'vma.vm_file', 'file_address': hex(vma['file']),
                                          'error': 'Backing file metadata or display path is incomplete'})
                # Keep all executable mappings and otherwise hidden unlinked-file
                # mappings, even when no page is present or no ordinary FD remains.
                if not vma['flags'] & 4 and not backing.get('unlinked'):
                    continue
                mapping_permissions = _components['memory_context'].mapping_permissions
                region = {'start': hex(vma['start']), 'end': hex(vma['end']),
                    'flags': vma['flags'],
                    'vma_address': hex(vma['address']), 'permissions': mapping_permissions(vma['flags']),
                    'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
                    'backing': 'file' if vma['file'] else 'anonymous'}
                if vma['file']:
                    region['file_address'] = hex(vma['file'])
                    region['file_page_offset'] = vma['file_page_offset']
                elif vdso and vma['start'] == vdso:
                    region['role'] = 'kernel_vdso'
                region['review_reasons'] = review_reasons(region, backing)
                out['mappings'].append(region)
            referenced = [out['executable_file']] + [m.get('file_address') for m in out['mappings']]
            out['status'] = 'partial' if out['errors'] or any(
                self.files[f]['status'] == 'partial' for f in referenced if f) else 'read_in_supported_scope'
            return out

        def run(self, processes) -> StageResult:
            """Return execution patches, file artifacts and coverage; input is read-only."""
            result = collect_stage(processes, 'execution', self._populate)
            result['files'] = self.files
            return result

        def _populate(self, processes):
            started = time.perf_counter()
            users, spaces = self.index_threads(), {}
            for key, process in processes.items():
                if process.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                    continue
                pid = int(key)
                current = []
                for mm, tids in sorted(users[pid].items()):
                    if mm not in spaces:
                        spaces[mm] = self.space(mm, [])
                    current.append({**spaces[mm], 'thread_ids': sorted(tids)})
                process['execution'] = {'status': 'partial' if any(s['status'] == 'partial' for s in current)
                    or any(e['pid'] == pid for e in self.errors) else 'read_in_supported_scope',
                    'address_spaces': current, 'ptrace_links': [t for t in self.traces
                        if pid in (t['tracer_pid'], t['tracee_pid'])]}
            self.seconds = time.perf_counter() - started
            return {'enabled': True, 'status': 'partial' if self.errors or any(
                p.get('execution', {}).get('status') == 'partial' for p in processes.values()) else 'read_in_supported_scope',
                'errors': self.errors, 'address_spaces': len(spaces), 'unique_backing_files': len(self.files)}


    def present_execution(raw, files, owner):
        def backing(address):
            if not address:
                return None
            entry = files.get(address, {})
            value = {k: copy.deepcopy(entry[k]) for k in ('path', 'path_status',
                'inode', 'device', 'unlinked', 'status', 'fd_owner_search_status') if k in entry}
            value['current_fd_references'] = [{**owner(r['pid']), 'fds': r['fds'],
                'thread_ids': r.get('tids', []), 'access': r['access'], 'basis': r['basis']}
                for r in entry.get('current_fd_references', [])]
            return value
        out = {'status': raw['status'], 'address_spaces': [], 'ptrace_links': []}
        for space in raw['address_spaces']:
            view = {k: copy.deepcopy(space[k]) for k in ('thread_ids', 'executable_status', 'vma_count', 'vdso_status', 'status')}
            view['executable_file'] = backing(space['executable_file'])
            view['mappings'] = []
            for region in space['mappings']:
                item = {k: copy.deepcopy(v) for k, v in region.items() if k not in ('vma_address', 'file_address')}
                if region.get('file_address'):
                    item['file'] = backing(region['file_address'])
                view['mappings'].append(item)
            if space['errors']:
                view['issue'] = '실행 파일 또는 매핑 정보 일부를 읽지 못했습니다.'
            out['address_spaces'].append(view)
        for link in raw['ptrace_links']:
            out['ptrace_links'].append({'tracee': owner(link['tracee_pid']), 'tracee_tid': link['tracee_tid'],
                'tracer': owner(link['tracer_pid']) if link['tracer_pid'] is not None else None,
                'tracer_tid': link['tracer_tid'], 'status': link['status'], 'basis': link['basis']})
        return out
    return _Component(**locals())

_components['process_execution'] = _load_process_execution()


# ---- process_output ----
def _load_process_output():
    """Public JSON construction, lookup and terminal display. No dump reads."""

    import unicodedata
    SYSCALLS = _components['analysis_contracts'].SYSCALLS; IO_REQUESTS = _components['analysis_contracts'].IO_REQUESTS


    # ---- Result lookup ----
    def pointer_part(value):
        return str(value).replace('~', '~0').replace('/', '~1')


    def resolve_pointer(data, pointer):
        """Resolve an RFC 6901 JSON Pointer without evaluating expressions."""
        if pointer == '':
            return data
        if not pointer.startswith('/'):
            raise ValueError('JSON Pointer must start with /')
        for part in pointer.split('/')[1:]:
            part = part.replace('~1', '/').replace('~0', '~')
            if isinstance(data, list):
                if not part.isascii() or not part.isdecimal() or (len(part) > 1 and part.startswith('0')):
                    raise ValueError('Invalid JSON Pointer array index')
                data = data[int(part)]
            else:
                data = data[part]
        return data


    def resolve_file(data, binding, *, pid=None):
        """Read one file and its process-specific observation, expanding FD refs.

        Accept an address or a processes[pid] files/network/ipc entry. A binding's
        fields take precedence when repeated reads disagree. No input is modified.
        Schema 5/6 inline entries are also accepted.
        """
        import copy
        if data.get('schema_version') not in (5, 6, 7):
            raise ValueError('Expected schema_version 5, 6 or 7')
        if isinstance(binding, str):
            record = data['files'][binding]
        elif data.get('schema_version') == 7:
            record = {**data['files'][binding['file_address']], **binding}
        else:
            record = binding
        fields = {'fd_refs': 'descriptors', 'owner_refs': 'owners',
            'same_open_file_owner_refs': 'same_open_file_owners',
            'same_inode_owner_refs': 'same_inode_owners', 'fd_reference_refs': 'fd_references',
            'receiver_owner_refs': 'receiver_owners', 'connected_peer_owner_refs': 'connected_peer_owners'}

        def expand(value):
            if isinstance(value, list):
                return [expand(item) for item in value]
            if isinstance(value, dict):
                return {fields.get(key, key): ([copy.deepcopy(resolve_pointer(data, ref)) for ref in item]
                        if key in fields else expand(item)) for key, item in value.items()}
            return value

        result = expand(record)
        if pid is not None and 'owners' in result and 'same_open_file_owners' not in result:
            result['same_open_file_owners'] = [r for r in result['owners'] if r.get('pid') != int(pid)]
        return result


    def _selected_process(data, host_pid):
        if data.get('schema_version') != 7:
            raise ValueError('Expected schema_version 7')
        if isinstance(host_pid, bool) or not isinstance(host_pid, int) or host_pid <= 0:
            raise ValueError('Use a positive integer host PID')
        return data['processes'][str(host_pid)]


    def _coverage_refs(data, fields):
        return {key: '/coverage/' + key for key in fields if key in data.get('coverage', {})}


    def resolve_fields(data, record_ref, base_ref=None):
        """Return a field->source pointer map, using whole-field observation overrides."""
        record = resolve_pointer(data, record_ref)
        base = resolve_pointer(data, base_ref) if base_ref is not None else {}
        if not isinstance(record, dict) or not isinstance(base, dict):
            raise ValueError('Field lookup requires object records')
        return {key: (record_ref if key in record else base_ref) + '/' + pointer_part(key)
                for key in dict.fromkeys((*base, *record))}


    def _resource_observation(data, file_address, use_ref=None):
        """Point to effective fields, preserving even empty per-process overrides."""
        common = data['files'][file_address]
        file_ref = '/files/' + pointer_part(file_address)
        use = resolve_pointer(data, use_ref) if use_ref else {}
        relations = ('owner_refs', 'same_open_file_owner_refs', 'same_inode_owner_refs',
                     'peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack',
                     'endpoints', 'subflows', 'data')
        fields = resolve_fields(data, use_ref, file_ref) if use_ref else resolve_fields(data, file_ref)
        result = {'file_ref': file_ref, 'use_ref': use_ref, 'field_refs': fields,
                  'relation_refs': {name: fields[name] for name in relations if name in fields}}
        result['error_refs'] = [ref + '/errors' for ref, row in ((file_ref, common), (use_ref, use))
                                if ref and row.get('errors')]
        if 'contents' in data:
            result['contents'] = resolve_contents(data, file_address=file_address)
        return result


    def _resource_edges(data):
        """Project only recorded references. Never match network tuples or FD numbers."""
        files = data.get('files', {})
        observations = {}
        for pid, process in data.get('processes', {}).items():
            for group in ('files', 'network', 'ipc'):
                for i, use in enumerate(process.get(group) or []):
                    address = use['file_address']
                    if address not in files:
                        raise KeyError(address)
                    observations.setdefault(address, []).append(
                        '/processes/' + pointer_part(pid) + '/' + group + '/' + str(i))

        # Socket pointers already present in resource observations; no endpoint inference.
        sockets = {}
        for address in files:
            common_ref = '/files/' + pointer_part(address)
            for use_ref in observations.get(address, [None]):
                field_refs = resolve_fields(data, use_ref, common_ref) if use_ref else resolve_fields(data, common_ref)
                if 'sk_address' in field_refs:
                    sk = resolve_pointer(data, field_refs['sk_address'])
                    if sk:
                        sockets.setdefault(sk, set()).add((address, field_refs['sk_address']))
                if 'subflows' in field_refs:
                    for i, flow in enumerate(resolve_pointer(data, field_refs['subflows']) or []):
                        if flow.get('sk_address'):
                            sockets.setdefault(flow['sk_address'], set()).add(
                                (address, field_refs['subflows'] + '/' + str(i) + '/sk_address'))

        edges = {}
        def add(source, target, relation, evidence_ref, address_ref, use_ref=None, via_refs=()):
            if not source or not target or source == '0x0' or target == '0x0':
                return
            key = (source, target, relation, evidence_ref, address_ref, tuple(via_refs))
            if key not in edges:
                edges[key] = {'relation': relation, 'source_file_address': source, 'target_file_address': target,
                    'source_file_ref': '/files/' + pointer_part(source) if source in files else None,
                    'target_file_ref': '/files/' + pointer_part(target) if target in files else None,
                    'source_ref': evidence_ref, 'target_address_ref': address_ref,
                    'via_refs': list(via_refs), 'source_observation_refs': []}
            if use_ref and use_ref not in edges[key]['source_observation_refs']:
                edges[key]['source_observation_refs'].append(use_ref)

        def targets(row, ref):
            if row.get('file_address'):
                yield row['file_address'], ref + '/file_address', ()
                return
            owners = row.get('owner_refs') or []
            if owners:
                for owner_ref in owners:
                    owner = resolve_pointer(data, owner_ref)
                    if owner.get('file_address'):
                        yield owner['file_address'], owner_ref + '/file_address', (owner_ref,)
                return
            sk = row.get('sk_address')
            for address, sk_ref in sorted(sockets.get(sk, ())):
                yield address, sk_ref, (ref + '/sk_address',)

        def network(source, row, ref, use_ref, prefix=''):
            for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates'):
                for i, peer in enumerate(row.get(field) or []):
                    peer_ref = ref + '/' + field + '/' + str(i)
                    for target, address_ref, via in targets(peer, peer_ref):
                        add(source, target, prefix + field, peer_ref, address_ref, use_ref, via)
            for i, ct in enumerate(row.get('conntrack') or []):
                ct_ref = ref + '/conntrack/' + str(i)
                for j, peer in enumerate(ct.get('peer_candidates') or []):
                    peer_ref = ct_ref + '/peer_candidates/' + str(j)
                    for target, address_ref, via in targets(peer, peer_ref):
                        add(source, target, prefix + 'conntrack.peer_candidates', peer_ref, address_ref,
                            use_ref, (ct_ref, *via))

        for address, common in files.items():
            common_ref = '/files/' + pointer_part(address)
            for use_ref in observations.get(address, [None]):
                field_refs = resolve_fields(data, use_ref, common_ref) if use_ref else resolve_fields(data, common_ref)
                # Use each effective field independently. A per-process []/null must
                # suppress the common row's relationship for that observation.
                for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack'):
                    if field in field_refs:
                        ref = field_refs[field]
                        network(address, {field: resolve_pointer(data, ref)}, ref.rsplit('/', 1)[0], use_ref)
                if 'data' in field_refs:
                    ref = field_refs['data']
                    payload = resolve_pointer(data, ref)
                    if isinstance(payload, dict):
                        for i, item in enumerate(payload.get('interests') or []):
                            item_ref = ref + '/interests/' + str(i)
                            add(address, item.get('file_address'), 'data.interests', item_ref,
                                item_ref + '/file_address', use_ref)
                if 'subflows' in field_refs:
                    ref = field_refs['subflows']
                    for i, flow in enumerate(resolve_pointer(data, ref) or []):
                        network(address, flow, ref + '/' + str(i), use_ref, 'subflows.')

        for pid, process in data.get('processes', {}).items():
            base = '/processes/' + pointer_part(pid) + '/pending_resources'
            pending = process.get('pending_resources') or {}
            for i, ring in enumerate(pending.get('registered_files') or []):
                ref = base + '/registered_files/' + str(i)
                for j, slot in enumerate(ring.get('slots') or []):
                    slot_ref = ref + '/slots/' + str(j)
                    add(ring.get('ring_file_address'), slot.get('file_address'), 'registered_files.slots',
                        slot_ref, slot_ref + '/file_address', ref, (ref + '/ring_file_address',))
            for i, message in enumerate(pending.get('scm_messages') or []):
                ref = base + '/scm_messages/' + str(i)
                receiver = {'sk_address': message.get('receiver_sk_address'),
                            'owner_refs': message.get('receiver_owner_refs')}
                # Resolve recorded receiver holders. Do not claim a sending process.
                receivers = []
                for owner_ref in receiver['owner_refs'] or []:
                    owner = resolve_pointer(data, owner_ref)
                    if owner.get('file_address'):
                        receivers.append((owner['file_address'], owner_ref + '/file_address'))
                if not receivers:
                    receivers = sorted(sockets.get(receiver['sk_address'], ()))
                for source, source_ref in receivers:
                    for j, target in enumerate(message.get('file_addresses') or []):
                        add(source, target, 'scm_messages.file_addresses', ref,
                            ref + '/file_addresses/' + str(j), ref, (source_ref,))
        return list(edges.values())


    def resolve_resource_links(data, file_address):
        """Return both directions of recorded resource references with the same evidence."""
        if data.get('schema_version') != 7:
            raise ValueError('Expected schema_version 7')
        if not isinstance(file_address, str):
            raise ValueError('Use an observed file address string')
        edges = _resource_edges(data)
        outgoing = [edge for edge in edges if edge['source_file_address'] == file_address]
        incoming = [edge for edge in edges if edge['target_file_address'] == file_address]
        if file_address not in data.get('files', {}) and not outgoing and not incoming:
            raise KeyError(file_address)
        return {'capture_ref': '/capture',
            'file_ref': '/files/' + pointer_part(file_address) if file_address in data.get('files', {}) else None,
            'outgoing': outgoing, 'incoming': incoming,
            'coverage_refs': _coverage_refs(data, ('activity', 'resource_errors', 'fd_owners_complete',
                'fd_owner_errors', 'conntrack', 'pending_resources'))}


    def resolve_resource(data, file_address):
        """Follow an observed file address to uses, owners and mappings in this dump."""
        if data.get('schema_version') != 7:
            raise ValueError('Expected schema_version 7')
        result = _resource_observation(data, file_address)
        result['capture_ref'] = '/capture'
        result['source_refs'] = {key: '/' + key for key in ('file_mappings',) if key in data}
        result['uses'] = []
        # Inspect selected process observations directly: indexes are optional and
        # an individual observation can override a field in the common resource row.
        for pid, process in data.get('processes', {}).items():
            for group in ('files', 'network', 'ipc'):
                for i, use in enumerate(process.get(group) or []):
                    if use.get('file_address') == file_address:
                        ref = '/processes/' + pointer_part(pid) + '/' + group + '/' + str(i)
                        item = _resource_observation(data, file_address, ref)
                        item['process_ref'] = '/processes/' + pointer_part(pid)
                        item['binding_refs'] = list(use.get('fd_refs', []))
                        result['uses'].append(item)
        inode = data['files'][file_address].get('inode_address')
        result['mapping_refs'] = []
        result['same_inode_mapping_refs'] = []
        for i, mapping in enumerate(data.get('file_mappings', [])):
            address = mapping.get('file_address')
            ref = '/file_mappings/' + str(i)
            if address == file_address:
                result['mapping_refs'].append(ref)
            elif inode and data.get('files', {}).get(address, {}).get('inode_address') == inode:
                result['same_inode_mapping_refs'].append(ref)
        result['coverage_refs'] = _coverage_refs(data, ('fd_owners_complete', 'fd_owner_errors',
            'resource_errors', 'file_mappings', 'pending_resources', 'conntrack'))
        result['links'] = resolve_resource_links(data, file_address)
        return result


    def resolve_fd(data, host_pid, fd, host_tid=None):
        """Find observed FD bindings, without requiring or attributing a syscall."""
        process = _selected_process(data, host_pid)
        if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
            raise ValueError('Use a nonnegative integer FD')
        if host_tid is not None and (isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0):
            raise ValueError('Use a positive integer host TID')
        base = '/processes/' + str(host_pid)
        tables = process.get('fd_tables') or []
        tids = {u.get('tid') for table in tables for u in table.get('users', []) if u.get('pid') == host_pid}
        if host_tid is not None and host_tid not in tids:
            raise ValueError('TID is not in the observed process FD tables')
        result = {'capture_ref': '/capture', 'process_ref': base, 'fd': fd, 'matches': [],
            'source_refs': {key: base + '/' + key for key in ('fd_tables', 'files', 'network', 'ipc') if key in process},
            'coverage_refs': _coverage_refs(data, ('fd_owners_complete', 'fd_owner_errors', 'resource_errors')),
            'error_refs': [base + '/errors'] if process.get('errors') else []}
        if host_tid is not None:
            result['host_tid'] = host_tid
        for group in ('files', 'network', 'ipc'):
            for i, use in enumerate(process.get(group) or []):
                for binding_ref in use.get('fd_refs', []):
                    binding = resolve_pointer(data, binding_ref)
                    if binding.get('pid') != host_pid or fd not in binding.get('fds', []):
                        continue
                    if host_tid is not None and host_tid not in binding.get('tids', []):
                        continue
                    if binding.get('file_address') != use.get('file_address'):
                        raise ValueError('FD binding and process resource observation disagree')
                    match = _resource_observation(data, use['file_address'], base + '/' + group + '/' + str(i))
                    match['binding_ref'] = binding_ref
                    result['matches'].append(match)
        return result


    def resolve_thread(data, host_pid, host_tid):
        """Expose kernel-observed thread fields and address-space links as references."""
        process = _selected_process(data, host_pid)
        if isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0:
            raise ValueError('Use a positive integer host TID')
        matches = [(i, t) for i, t in enumerate(process.get('threads') or []) if t.get('tid') == host_tid]
        if len(matches) != 1:
            raise ValueError('Expected one observed thread in the selected process')
        i, thread = matches[0]
        base = '/processes/' + str(host_pid)
        ref = base + '/threads/' + str(i)
        fields = ('task_address', 'tid', 'namespace_tid', 'pid_namespace_inum', 'start_boottime_ns',
                  'state_bits', 'on_cpu', 'mm_address', 'saved_registers', 'saved_syscall_number', 'kernel_frames')
        return {'capture_ref': '/capture', 'process_ref': base, 'thread_ref': ref,
            'source_refs': {key: base + '/' + key for key in ('threads', 'address_spaces') if key in process},
            'field_refs': {key: ref + '/' + key for key in fields if key in thread},
            'address_space_refs': [base + '/address_spaces/' + str(j)
                for j, space in enumerate(process.get('address_spaces') or [])
                if thread.get('mm_address') and space.get('mm_address') == thread['mm_address']],
            'diagnostic_refs': {key: ref + '/' + key for key in ('context_status', 'syscall_status',
                'unwind_stop', 'errors', 'identity_errors') if key in thread},
            'coverage_refs': _coverage_refs(data, ('activity', 'memory'))}


    def build_indexes(data):
        """Store references, not copied evidence; an absent key is not proof of absence."""
        indexes = {name: {} for name in ('threads_by_tid', 'threads_by_current_file',
            'address_spaces_by_mm', 'files_by_sk', 'files_by_inode', 'files_by_mapping',
            'files_by_inode_mapping', 'fd_bindings', 'sockets_by_sk',
            'file_mappings_by_file', 'file_mappings_by_inode', 'file_uses_by_file',
            'threads_by_namespace_tid', 'threads_by_mm')}
        indexes['version'] = 1

        def add(group, key, value):
            if key is None or key == '0x0':
                return
            items = group.setdefault(str(key), [])
            if value not in items:
                items.append(value)

        for address, file in data.get('files', {}).items():
            ref = '/files/' + pointer_part(address)
            for field, name in (('sk_address', 'files_by_sk'), ('inode_address', 'files_by_inode'),
                    ('mapping_address', 'files_by_mapping'), ('inode_mapping_address', 'files_by_inode_mapping')):
                add(indexes[name], file.get(field), ref)
            if data.get('schema_version') == 7:
                add(indexes['sockets_by_sk'], file.get('sk_address'), ref)
                for j, flow in enumerate(file.get('subflows') or []):
                    add(indexes['sockets_by_sk'], flow.get('sk_address'), ref + '/subflows/' + str(j))
        for pid, process in data.get('processes', {}).items():
            base = '/processes/' + pointer_part(pid)
            for i, thread in enumerate(process.get('threads') or []):
                ref = base + '/threads/' + str(i)
                add(indexes['threads_by_tid'], thread.get('tid'), ref)
                add(indexes['threads_by_current_file'], thread.get('current_fd', {}).get('file_address'), ref)
                add(indexes['threads_by_mm'], thread.get('mm_address'), ref)
                if thread.get('pid_namespace_inum') is not None and thread.get('namespace_tid') is not None:
                    add(indexes['threads_by_namespace_tid'].setdefault(str(thread['pid_namespace_inum']), {}),
                        thread['namespace_tid'], ref)
            for i, space in enumerate(process.get('address_spaces') or []):
                add(indexes['address_spaces_by_mm'], space.get('mm_address'), base + '/address_spaces/' + str(i))
            for section in ('files', 'network', 'ipc'):
                for i, file in enumerate(process.get(section) or []):
                    ref = base + '/' + section + '/' + str(i)
                    address = file.get('file_address')
                    add(indexes['file_uses_by_file'], address, ref)
                    if section == 'network':
                        # In schema 7 most socket values live in /files. Preserve
                        # lookup paths for any differing per-process observation.
                        add(indexes['sockets_by_sk'], file.get('sk_address'), ref)
                        for j, flow in enumerate(file.get('subflows') or []):
                            add(indexes['sockets_by_sk'], flow.get('sk_address'), ref + '/subflows/' + str(j))
                    if not address or address not in data.get('files', {}):
                        continue
                    descriptors = ([resolve_pointer(data, pointer) for pointer in file.get('fd_refs', [])]
                                   if data.get('schema_version') == 7 else file.get('descriptors', []))
                    for descriptor in descriptors:
                        table = descriptor.get('files_struct')
                        if not table or table == '0x0':
                            continue
                        for fd in descriptor.get('fds', []):
                            add(indexes['fd_bindings'].setdefault(table, {}), fd, '/files/' + pointer_part(address))
        for i, mapping in enumerate(data.get('file_mappings', [])):
            ref = '/file_mappings/' + str(i)
            address = mapping.get('file_address')
            add(indexes['file_mappings_by_file'], address, ref)
            inode = data.get('files', {}).get(address, {}).get('inode_address')
            add(indexes['file_mappings_by_inode'], inode, ref)
        return indexes


    def find_memory_regions(data, mm_address, address, length=1):
        """Find overlapping observed VMAs. Return None when that mm is unavailable.

        Matches remain full evidence rows with source pointers. Check each address
        space's errors and global coverage before treating a gap as unmapped.
        """
        if data.get('schema_version') not in (5, 6, 7):
            raise ValueError('Expected schema_version 5, 6 or 7')
        lo = int(address, 16) if isinstance(address, str) else address
        if not isinstance(lo, int) or not isinstance(length, int) or not 0 <= lo < 1 << 64 or not 0 <= length <= (1 << 64) - lo:
            raise ValueError('Invalid address interval')
        mm = hex(int(mm_address, 16)) if isinstance(mm_address, str) else hex(mm_address)
        indexes = data.get('indexes')
        if indexes is None:
            indexes = build_indexes(data)
        if indexes.get('version') != 1:
            raise ValueError('Unsupported indexes version')
        refs = indexes['address_spaces_by_mm'].get(mm)
        if not refs:
            return None
        result = []
        for ref in refs:
            space = resolve_pointer(data, ref)
            for i, vma in enumerate(space.get('mappings') or []):
                if length and int(vma['start'], 16) < lo + length and lo < int(vma['end'], 16):
                    result.append({'json_pointer': ref + '/mappings/' + str(i), 'region': vma})
        return result


    def io_request(thread):
        """Describe verified syscall ABI roles without following user pointers.

        This is a lazily derived view, not another copy in the persisted graph.
        Legacy JSON without the verification status cannot prove a verified call.
        """
        if thread.get('syscall_status') != 'verified_saved_context':
            return None
        kind = IO_REQUESTS.get(thread.get('syscall'))
        if kind is None:
            return None
        direction, form = kind
        args = thread.get('syscall_arguments') or {}
        request = {'direction': direction, 'buffer_form': form,
                   'buffer_role': 'destination' if direction == 'resource_to_user' else 'source',
                   'requested_bytes': None, 'result_status': 'not_observed',
                   'completed_bytes': None, 'contents_status': 'not_read'}
        if form == 'direct':
            request.update(address=args.get('buffer_address'), requested_bytes=args.get('count'))
        elif form == 'iovec':
            request.update(descriptor_address=args.get('iov_address'), descriptor_count=args.get('iov_count'),
                           descriptor_status='user_memory_not_read')
        else:
            request.update(descriptor_address=args.get('message_header_address'),
                           descriptor_status='user_memory_not_read')
        if 'file_offset' in args:
            request['resource_file_offset'] = args['file_offset']
        return request


    def resolve_call(data, host_pid, host_tid):
        """Return an evidence-reference view for one thread in one selected process.

        No Core, symbol-file variables, language assumptions, new dump reads or
        target expansion. FD binding is the observed table entry, not a recovered
        file reference pinned by the blocked syscall. Source errors remain visible.
        """
        if data.get('schema_version') not in (5, 6, 7):
            raise ValueError('Expected schema_version 5, 6 or 7')
        for value in (host_pid, host_tid):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError('Use positive integer host PID and host TID')
        pid = str(host_pid)
        process = data.get('processes', {}).get(pid)
        if process is None:
            raise KeyError('Process is not in the detailed analysis: ' + pid)
        if process.get('threads') is None:
            raise ValueError('Thread analysis is unavailable for process ' + pid)
        matches = [(i, t) for i, t in enumerate(process.get('threads') or []) if t.get('tid') == host_tid]
        if len(matches) != 1:
            raise ValueError(f'Expected one observed thread in process {pid}; found {len(matches)}')
        index, thread = matches[0]
        process_ref = '/processes/' + pointer_part(pid)
        base = process_ref + '/threads/' + str(index)
        verified = thread.get('syscall_status') == 'verified_saved_context'
        result = {'host_pid': host_pid, 'host_tid': host_tid,
            'capture_ref': '/capture', 'process_ref': process_ref, 'thread_ref': base,
            'coverage_ref': '/coverage', 'context_status': thread.get('context_status', 'not_recorded'),
            'syscall_status': thread.get('syscall_status', 'not_recorded'),
            'result_status': 'not_observed', 'request': io_request(thread),
            'links': {}, 'errors': [], 'error_refs': []}
        for location, record, names in ((base, thread, ('errors', 'identity_errors')),
                                         (process_ref, process, ('errors', 'identity_errors'))):
            for name in names:
                if record.get(name):
                    result['error_refs'].append(location + '/' + name)
        links = result['links']
        buffer_content = data.get('contents', {}).get('user_buffers', {}).get(pid, {}).get(str(host_tid))
        if buffer_content is not None:
            links['buffer_contents_ref'] = '/contents/user_buffers/' + pid + '/' + str(host_tid)
            if result['request'] is not None:
                result['request']['contents_status'] = ('current_memory_read' if buffer_content.get('buffer_recovered_bytes')
                                                         else 'unavailable_in_collected_memory')
        for key in ('saved_registers', 'kernel_frames', 'saved_syscall_number'):
            if key in thread:
                links[key + '_ref'] = base + '/' + key
        mm_field = 'syscall_mm_address' if verified and 'syscall_mm_address' in thread else 'mm_address'
        mm = thread.get(mm_field)
        if mm_field in thread:
            links['mm_ref'] = base + '/' + mm_field
            links['address_space_refs'] = [process_ref + '/address_spaces/' + str(i)
                for i, space in enumerate(process.get('address_spaces') or [])
                if mm is not None and space.get('mm_address') == mm]
        if not verified:
            return result
        if thread.get('syscall_arguments') is not None:
            links['arguments_ref'] = base + '/syscall_arguments'
        for key in ('current_directory', 'path_lookup', 'target_processes'):
            if key in thread:
                links[key + '_ref'] = base + '/' + key
        for key in ('current_fd', 'directory_fd'):
            if key not in thread:
                continue
            observed = thread[key]
            entry = {'binding_ref': base + '/' + key, 'status': observed.get('status', 'not_recorded'),
                     'pinned_syscall_file_verified': False, 'file_ref': None, 'use_refs': [], 'relation_refs': {}}
            if observed.get('errors'):
                result['error_refs'].append(base + '/' + key + '/errors')
            address = observed.get('file_address')
            if address in data.get('files', {}):
                entry['file_ref'] = '/files/' + pointer_part(address)
                observations = []
                for group in ('files', 'network', 'ipc'):
                    for i, binding in enumerate(process.get(group) or []):
                        if binding.get('file_address') == address:
                            use_ref = process_ref + '/' + group + '/' + str(i)
                            entry['use_refs'].append(use_ref)
                            observations.append((use_ref, binding))
                # Per-process observations override common rows, just as resolve_file
                # does. Keep peer references and tuple candidates in separate fields.
                common = data['files'][address]
                for use_ref, binding in observations or [(entry['file_ref'], common)]:
                    for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack',
                                  'endpoints', 'owner_refs', 'same_open_file_owner_refs', 'same_inode_owner_refs',
                                  'owners', 'same_open_file_owners', 'same_inode_owners', 'data'):
                        source_ref, source_row = (use_ref, binding) if field in binding else (entry['file_ref'], common)
                        if source_row.get(field):
                            ref = source_ref + '/' + field
                            values = entry['relation_refs'].setdefault(field, [])
                            if ref not in values:
                                values.append(ref)
            elif address:
                result['errors'].append('Referenced file is absent from the resource table: ' + address)
            links[key] = entry
        for key in ('buffer_memory_regions', 'current_memory_regions'):
            if key not in thread:
                continue
            regions = thread[key]
            view = {'status': 'unavailable' if regions is None else 'observed_intersections',
                    'regions_ref': base + '/' + key, 'backing_file_refs': [],
                    'coverage_ref': '/coverage/memory'}
            for region in regions or []:
                address = region.get('file_address')
                if address in data.get('files', {}):
                    ref = '/files/' + pointer_part(address)
                    if ref not in view['backing_file_refs']:
                        view['backing_file_refs'].append(ref)
            links[key] = view
        return result


    # ---- JSON construction ----
    IDENTITY = ('process_name', 'host_pid', 'host_ppid', 'namespace_pid',
        'pid_namespace_inum', 'container_id', 'pod_uid', 'cgroup',
        'start_boottime_ns', 'task_address')
    FILE = ('file_address', 'inode_address', 'inode', 'superblock_address',
        'access_mode', 'flags', 'position', 'unlinked', 'link_count', 'path', 'device',
        'filesystem_magic', 'socket_address', 'sk_address', 'pipe_address',
        'mapping_address', 'inode_mapping_address', 'size')
    REF = ('pid', 'fds', 'tids', 'files_struct', 'file_address', 'parent_sk_addresses')
    VMA = ('start', 'end', 'vma_address', 'file_address', 'file_page_offset', 'flags', 'permissions')


    def pick(row, fields):
        return {k: row[k] for k in fields if k in row}


    def read_errors(row):
        errors = list(row.get('errors', []))
        for name in ('error', 'path_error', 'subflow_error'):
            if row.get(name):
                errors.append({'field': name, 'error': row[name]})
        return errors


    def with_errors(out, row):
        errors = read_errors(row)
        if errors:
            out['errors'] = errors
        return out


    def referenced_pids(data):
        """Only host process references in emitted evidence, never namespace arguments.

        Do not traverse coverage/errors or the unfiltered node identity catalogue.
        Internal owner scans remain node-wide to discover relationships to targets.
        """
        result = {int(pid) for pid in data.get('processes', {})}
        result.update(data.get('target_pids', []))
        pending = [data.get(key, {}) for key in ('processes', 'files', 'file_mappings', 'fd_bindings')]
        fields = {'pid', 'host_pid', 'host_ppid', 'tracer_pid', 'tracee_pid'}
        while pending:
            value = pending.pop()
            if isinstance(value, dict):
                for key, item in value.items():
                    if key in fields and isinstance(item, int) and not isinstance(item, bool):
                        result.add(item)
                    elif key == 'children' and isinstance(item, list):
                        result.update(pid for pid in item if isinstance(pid, int) and not isinstance(pid, bool))
                    elif isinstance(item, (dict, list)):
                        pending.append(item)
            elif isinstance(value, list):
                pending.extend(value)
        return result


    def share_resource_records(data):
        """Store each file's common state once; preserve differing observations.

        A process keeps its FD bindings and any fields that differ from the shared
        record. Equal FD-owner rows are referenced, never inferred from an inode.
        """
        groups = {}
        for process in data['processes'].values():
            for section in ('files', 'network', 'ipc'):
                for record in process.get(section) or []:
                    groups.setdefault(record['file_address'], []).append(record)
        for address, records in groups.items():
            common = data['files'].setdefault(address, {'file_address': address})
            owners = []
            for record in records:
                for owner in record.get('descriptors', []) + record.get('same_open_file_owners', []):
                    if owner not in owners:
                        owners.append(owner)
            common['owners'] = owners
            for record in records:
                binding = {'file_address': address, 'descriptors': record.get('descriptors', [])}
                for key, value in record.items():
                    if key in ('file_address', 'descriptors', 'same_open_file_owners'):
                        continue
                    if key not in common:
                        common[key] = value
                    elif common[key] != value:
                        binding[key] = value
                # Owner indexes normally have one common observation. If a partial
                # or different observation is supplied, do not widen its scope.
                own_pids = {r.get('pid') for r in record.get('descriptors', [])}
                expected = [r for r in owners if r.get('pid') not in own_pids]
                if record.get('same_open_file_owners', []) != expected:
                    binding['same_open_file_owners'] = record.get('same_open_file_owners', [])
                record.clear()
                record.update(binding)

        import json
        bindings, seen = [], {}
        fields = {'descriptors': 'fd_refs', 'same_open_file_owners': 'same_open_file_owner_refs',
            'same_inode_owners': 'same_inode_owner_refs', 'fd_references': 'fd_reference_refs',
            'receiver_owners': 'receiver_owner_refs', 'connected_peer_owners': 'connected_peer_owner_refs'}

        def intern(rows):
            refs = []
            for row in rows:
                key = json.dumps(row, sort_keys=True, separators=(',', ':'))
                if key not in seen:
                    seen[key] = len(bindings)
                    bindings.append(row)
                refs.append('/fd_bindings/' + str(seen[key]))
            return refs

        def visit(value):
            if isinstance(value, list):
                for item in value:
                    visit(item)
            elif isinstance(value, dict):
                for key, item in list(value.items()):
                    replacement = fields.get(key)
                    # VMA/address-space ownership is not an FD binding.
                    if key == 'owners' and 'mm_address' not in value:
                        replacement = 'owner_refs'
                    if replacement:
                        value.pop(key)
                        value[replacement] = intern(item)
                    else:
                        visit(item)

        visit(data['processes'])
        visit(data['files'])
        data['fd_bindings'] = bindings


    class KernelData:
        def __init__(self, raw):
            self.raw = raw
            self.catalog = raw.get('process_index', {})

        @staticmethod
        def refs(rows):
            result, seen = [], set()
            for row in rows:
                item = pick(row, REF)
                key = (item.get('pid'), item.get('files_struct'), item.get('file_address'),
                    tuple(item.get('fds', [])), tuple(item.get('tids', [])), tuple(item.get('parent_sk_addresses', [])))
                if key not in seen:
                    seen.add(key)
                    result.append(item)
            return result

        @staticmethod
        def vma(row):
            out = pick(row, VMA)
            if 'permissions' in row:
                out['permissions'] = pick(row['permissions'], ('read', 'write', 'execute'))
            if 'mapping_mode' in row:
                out['shared'] = row['mapping_mode'] == 'shared'
            return with_errors(out, row)

        def kernel_data(self, row):
            if not row or row.get('status') in ('unsupported', 'not_applicable'):
                return None
            if row.get('status') == 'unavailable':
                errors = read_errors(row)
                return {'errors': errors} if errors else None
            out = pick(row, ('receive_unread_bytes', 'send_not_sent_bytes', 'send_unacknowledged_bytes',
                'peer_receive_window_bytes', 'queued_bytes', 'head', 'tail', 'counter',
                'buffers', 'sequence', 'sequences', 'ready_list_count', 'overflow_transfer_active'))
            if 'interests' in row:
                out['interests'] = [pick(r, ('registered_fd', 'file_address', 'event_mask', 'on_ready_list', 'user_data'))
                    for r in row['interests']]
            if 'buffers' in row:
                out['buffers'] = [pick(b, ('page', 'offset', 'length')) for b in row['buffers']]
            for key in ('sequence', 'sequences'):
                if key in row:
                    out[key] = pick(row[key], ('copied_seq', 'rcv_nxt', 'write_seq', 'snd_nxt', 'snd_una', 'snd_wnd', 'packets_out'))
            return with_errors(out, row)

        def file(self, row, bindings=False):
            out = pick(row, FILE)
            if 'mode' in row:
                out['mode'] = int(row['mode'], 8) if isinstance(row['mode'], str) else row['mode']
            if 'filesystem_magic' in row:
                value = row['filesystem_magic']
                out['filesystem_magic'] = int(value, 16) if isinstance(value, str) else value
            if 'device' in row:
                out['device'] = pick(row['device'], ('major', 'minor'))
            if bindings:
                for name in ('descriptors', 'same_open_file_owners', 'same_inode_owners'):
                    out[name] = self.refs(row.get(name, []))
            if 'current_fd_references' in row or 'current_fd_owners' in row:
                out['fd_references'] = self.refs(row.get('current_fd_references', row.get('current_fd_owners', [])))
            if 'kernel_data' in row:
                out['data'] = self.kernel_data(row['kernel_data'])
            return with_errors(out, row)

        def peer(self, row):
            return {'sk_address': row.get('sk_address'), 'owners': self.refs(row.get('owners', []))}

        @staticmethod
        def endpoint_tuple(values):
            protocol, source_ip, source_port, destination_ip, destination_port = values
            return {'protocol': {'tcp': 6, 'udp': 17}.get(protocol, protocol),
                'source': {'address': source_ip, 'port': source_port},
                'destination': {'address': destination_ip, 'port': destination_port}}

        def socket(self, row, binding=True):
            out = self.file(row, binding) if binding else pick(row, ('sk_address',))
            out.update(pick(row, ('family', 'socket_type', 'netns_address', 'net_namespace_inum',
                'local', 'remote', 'name_bytes_hex', 'bound_device_index', 'selected_source_address',
                'raw_ipv6_addresses', 'ipv6_only', 'receive_queue_packets', 'write_queue_packets', 'peer_sk_address')))
            if 'state_number' in row:
                out['state'] = row['state_number']
            if 'socket_protocol_number' in row:
                out['protocol'] = row['socket_protocol_number']
            for key in ('local', 'remote'):
                if key in row:
                    out[key] = pick(row[key], ('address', 'port'))
            if 'raw_ipv6_addresses' in row:
                out['raw_ipv6_addresses'] = pick(row['raw_ipv6_addresses'], ('local', 'remote'))
            direct, candidates = [], []
            for peer in row.get('peers', []):
                (direct if peer.get('method') == 'unix_peer_pointer' else candidates).append(self.peer(peer))
            out['peers'], out['peer_candidates'] = direct, candidates
            out['conntrack'] = []
            for ct in row.get('conntrack', []):
                item = pick(ct, ('address', 'netns_address', 'zone', 'status_bits'))
                item.update(original=self.endpoint_tuple(ct['original']), reply=self.endpoint_tuple(ct['reply']),
                    peer_candidates=[self.peer(p) for p in ct.get('peer_candidates', [])])
                out['conntrack'].append(item)
            out['bound_endpoint_candidates'] = [
                {**pick(c, ('sk_address', 'local', 'remote', 'destination', 'netns_address', 'net_namespace_inum')),
                 'owners': self.refs(c.get('owners', []))} for c in row.get('bound_endpoint_candidates', [])]
            if row.get('socket_protocol_number') == 262:
                out['subflows'] = ([self.socket(p, False) for p in row.get('mptcp_subflows', [])]
                    if row.get('subflow_status') in ('read', 'partial') else None)
            if 'kernel_data' in row:
                out['data'] = self.kernel_data(row['kernel_data'])
            return with_errors(out, row)

        def pipe(self, row):
            out = self.file(row, True)
            out['endpoints'] = [{**pick(e, ('file_address', 'read_end', 'write_end')),
                'owners': self.refs(e.get('owners', []))} for e in row.get('endpoints', [])]
            return out

        @staticmethod
        def thread(row):
            out = pick(row, ('tid', 'task_address', 'state_bits', 'on_cpu', 'saved_registers', 'kernel_frames',
                'namespace_tid', 'pid_namespace_inum', 'start_boottime_ns', 'mm_address', 'identity_errors',
                'unwind_stop', 'saved_syscall_number'))
            out['context_status'] = row.get('status', 'not_recorded')
            out['syscall_status'] = row.get('syscall_status', 'not_available')
            if 'saved_registers' in row:
                out['saved_registers'] = pick(row['saved_registers'], ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9'))
            if 'kernel_frames' in row:
                out['kernel_frames'] = [pick(f, ('ip', 'sp', 'function')) for f in row['kernel_frames']]
            verified = row.get('syscall_status') == 'verified_saved_context'
            out['syscall'] = row.get('syscall', {}).get('number') if verified else None
            if verified and 'syscall_mm_address' in row:
                out['syscall_mm_address'] = row['syscall_mm_address']
            target = row.get('wait_target', {}) if verified else {}
            if target.get('fd') is not None:
                out['current_fd'] = with_errors(pick(target, ('fd', 'file_address', 'files_struct', 'status')), target)
            if 'user_address' in target and target.get('status'):
                out['wait_status'] = target['status']
            if target.get('owner_status'):
                out['wait_owner_status'] = target['owner_status']
            if 'user_address' in target:
                out['syscall_arguments'] = pick(target, ('user_address', 'operation'))
            if verified and 'syscall_arguments' in row:
                out['syscall_arguments'] = pick(row['syscall_arguments'], (
                    'path_address', 'directory_fd', 'flags', 'mode', 'open_how_address', 'open_how_size',
                    'address', 'length', 'protection', 'protection_key', 'request', 'target_tid', 'data',
                    'target_pid', 'local_iov_address', 'local_iov_count', 'remote_iov_address', 'remote_iov_count',
                    'fd', 'buffer_address', 'count', 'file_offset', 'iov_address', 'iov_count',
                    'sockaddr_address', 'sockaddr_length', 'sockaddr_length_address', 'message_header_address',
                    'events_address', 'max_events', 'timeout_ms', 'timeout_address', 'signal_mask_address', 'signal_set_size'))
                for name in ('syscall_mm_address', 'current_directory'):
                    if name in row:
                        out[name] = row[name]
                if 'directory_fd' in row:
                    out['directory_fd'] = with_errors(pick(row['directory_fd'], ('fd', 'file_address', 'files_struct', 'status')), row['directory_fd'])
                if 'path_lookup' in row:
                    out['path_lookup'] = row['path_lookup']
                if 'target_processes' in row:
                    out['target_processes'] = [pick(p, ('pid', 'tid', 'task_address', 'namespace_tid', 'pid_namespace_inum'))
                        for p in row['target_processes']] if row['target_processes'] is not None else None
                if 'current_memory_regions' in row:
                    out['current_memory_regions'] = row['current_memory_regions']
                if 'buffer_memory_regions' in row:
                    out['buffer_memory_regions'] = ([pick(r, ('mm_address', 'vma_address', 'start', 'end',
                        'buffer_offset', 'flags', 'file_address', 'mapped_file_offset'))
                        for r in row['buffer_memory_regions']] if row['buffer_memory_regions'] is not None else None)
            return with_errors(out, row)

        def spaces(self, process, pid):
            spaces = {}
            for row in process.get('memory', {}).get('address_spaces', []):
                spaces[row['mm_address']] = with_errors({**pick(row, ('mm_address', 'thread_ids', 'pgd_physical', 'owners')),
                    'mappings': [self.vma(v) for v in row.get('virtual_regions', [])]}, row)
            for address, row in self.raw.get('file_mapping_index', {}).get('address_spaces', {}).items():
                owner = next((o for o in row['owners'] if o['pid'] == pid), None)
                if owner is not None and address not in spaces:
                    spaces[address] = {'mm_address': address, 'thread_ids': owner['thread_ids'],
                        'mappings': [self.vma(v) for v in row.get('virtual_regions', [])]}
            for row in process.get('execution', {}).get('address_spaces', []):
                target = spaces.setdefault(row['mm_address'], {**pick(row, ('mm_address', 'thread_ids')),
                    'mappings': [self.vma(v) for v in row.get('mappings', [])]})
                target.update(pick(row, ('executable_file', 'vdso_address')))
                if row.get('errors'):
                    target.setdefault('errors', []).extend(row['errors'])
            return list(spaces.values())

        def memory(self, row):
            if row is None or row.get('physical_sharing_enabled') is False:
                return None
            profiles = []
            for p in row.get('permission_profiles', []):
                profile = pick(p, ('local_leaf_page_bytes', 'peer_leaf_page_bytes'))
                for key in ('local_page_permissions', 'peer_page_permissions'):
                    if key in p:
                        profile[key] = pick(p[key], ('writable', 'user_accessible', 'executable', 'protection_key'))
                profiles.append(profile)
            out = {'permission_profiles': profiles, 'shared_regions': []}
            for region in row.get('shared_regions', []):
                item = {**self.vma(region), **pick(region, ('mm_address', 'thread_ids')), 'peers': []}
                for peer in region.get('peers', []):
                    item['peers'].append({**self.vma(peer), **pick(peer, ('pid', 'mm_address', 'thread_ids')),
                        'ranges': [[r['local_start'], r['peer_start'], r['page_count'],
                            r['permission_profile'], r['physical_runs']] for r in peer.get('ranges', [])]})
                out['shared_regions'].append(item)
            return with_errors(out, row)

        def pending(self, row):
            if row is None:
                return None
            messages = {}
            for m in row.get('queued_transfers', []) + row.get('credential_linked_transfers', []):
                item = pick(m, ('message_address', 'receiver_sk_address', 'credential_uid', 'credential_gid',
                    'file_addresses', 'length', 'data_len', 'consumed'))
                item.update(receiver_owners=self.refs(m.get('receiver_owners', [])),
                    connected_peer_owners=self.refs(m.get('connected_peer_owners', [])),
                    credential=pick(m.get('credential', {}), ('pid_object', 'processes', 'host_tid')))
                if 'processes' in item['credential']:
                    item['credential']['processes'] = [pick(p, ('pid', 'tid')) for p in item['credential']['processes']]
                messages[m['message_address']] = item
            rings = [{**pick(r, ('ring_file_address', 'context_address', 'capacity', 'slots')),
                'owners': self.refs(r.get('owners', []))} for r in row.get('registered_rings', [])]
            for ring in rings:
                ring['slots'] = [pick(s, ('slot', 'file_address', 'node_address', 'tag_bits')) for s in ring['slots']]
            return {'scm_messages': list(messages.values()), 'registered_files': rings}

        def process(self, row, pid):
            out = pick(self.catalog.get(str(pid), row), IDENTITY)
            out['host_pid'] = pid
            eligible = row.get('status') not in ('manifest_identity_unverified', 'not_found_in_task_walk')
            scope = self.raw.get('scope', {})
            spaces_enabled = scope.get('memory', {}).get('enabled') or scope.get('execution', {}).get('enabled')
            out.update(fd_tables=[{'files_struct': t['files_struct'], 'users': [pick(u, ('pid', 'tid'))
                for u in t.get('users', [])]} for t in row.get('shared_fd_tables', [])] if eligible else None,
                files=[self.file(f, True) for f in row.get('files', [])] if eligible else None,
                network=[self.socket(s) for s in row.get('network', [])] if eligible else None,
                ipc=[self.pipe(p) for p in row.get('ipc', [])] if eligible else None,
                threads=[self.thread(t) for t in row['activity']['threads']] if row.get('activity') else None,
                address_spaces=self.spaces(row, pid) if eligible and spaces_enabled else None,
                shared_memory=self.memory(row.get('memory')),
                pending_resources=self.pending(row.get('pending_resources')))
            out['ptrace'] = [pick(r, ('tracee_pid', 'tracee_tid', 'tracer_pid', 'tracer_tid',
                'task_address', 'tracer_task_address')) for r in row['execution'].get('ptrace_links', [])] if row.get('execution') else None
            out['children'] = [c['host_pid'] for c in row['family'].get('children', [])] if 'family' in row else None
            if row.get('identity_evidence', {}).get('errors'):
                out['identity_errors'] = row['identity_evidence']['errors']
            return with_errors(out, row)

        def build(self):
            scope, source = self.raw.get('scope', {}), self.raw.get('input', {})
            files = {}
            for process in self.raw.get('processes', {}).values():
                for name in ('files', 'network', 'ipc'):
                    for file in process.get(name, []):
                        if file.get('file_address'):
                            files[file['file_address']] = self.file(file)
            for group in (self.raw.get('file_mapping_index', {}).get('files', {}),
                    self.raw.get('execution_file_index', {}), self.raw.get('pending_file_index', {})):
                for address, file in group.items():
                    files[address] = {**files.get(address, {}), **self.file(file)}
            mappings = [{**self.vma(v), **pick(v, ('mm_address', 'owners', 'target_file_addresses'))}
                for v in self.raw.get('file_mapping_index', {}).get('mappings', [])]
            for mapping in mappings:
                mapping['owners'] = [pick(o, ('pid', 'thread_ids')) for o in mapping.get('owners', [])]
            coverage = {'fd_owners_complete': scope.get('owner_index_complete'),
                **pick(scope, ('missing_pids', 'identity_rejected_pids', 'expansion_truncated')),
                'fd_owner_errors': self.raw.get('owner_index_errors', {}),
                'identity_errors': self.raw.get('identity_errors', []),
                'resource_errors': [pick(e, ('file_address', 'sk_address', 'errors')) for name in
                    ('resource_decode_errors', 'socket_decode_errors') for e in scope.get(name, [])]}
            for name in ('memory', 'activity', 'pending_resources', 'execution', 'file_mappings'):
                section = scope.get(name, {})
                coverage[name] = pick(section, ('enabled', 'incomplete_owner_pids', 'limit_reached', 'errors', 'owner_index_errors'))
                if section.get('pid_target_index_errors'):
                    coverage[name]['pid_target_index_errors'] = section['pid_target_index_errors']
                if section.get('status') == 'partial':
                    coverage[name]['complete'] = False
            coverage['file_mappings']['node_scope'] = scope.get('file_mappings', {}).get('owner_scope') == 'node_observed_address_spaces'
            ct = scope.get('conntrack', {})
            coverage['conntrack'] = {'enabled': ct.get('status') != 'disabled' if ct else None,
                'complete': ct.get('status') == 'complete_in_hash' if ct else None, 'errors': ct.get('errors', [])}
            coverage['memory']['physical_sharing_enabled'] = scope.get('memory', {}).get('physical_sharing_enabled')
            if 'contents' in scope:
                coverage['contents'] = {k: v for k, v in scope['contents'].items() if k != 'status'}
                coverage['contents']['complete'] = scope['contents']['status'] != 'partial'
            out = {'schema_version': 7, 'page_size': 4096,
                'capture': {**pick(source.get('capture', {}), ('node', 'boot_id', 'sha256', 'sha256_verified', 'start_ns', 'end_ns', 'atomic', 'timebase')),
                    'kernel_dump': source.get('kernel', {}).get('path'), 'isf': source.get('isf'),
                    **pick(source, ('clock_ticks_per_second',)),
                    'poddump_manifests': [pick(m, ('path', 'sha256', 'node', 'boot_id', 'pod_uid', 'begin_ns', 'end_ns', 'version'))
                        for m in source.get('poddump_manifests', [])]},
                'target_pids': scope.get('target_pids', []),
                'processes': {key: self.process(value, int(key)) for key, value in self.raw.get('processes', {}).items()},
                'files': files, 'file_mappings': mappings, 'coverage': coverage,
                'errors': self.raw.get('errors', [])}
            if 'contents' in self.raw:
                out['contents'] = self.raw['contents']
            feature = self.raw.get('analysis_feature')
            if feature:
                out['analysis_feature'] = feature
                sections = {
                    'identity': {'children'},
                    'network': {'fd_tables', 'network'},
                    'files': {'fd_tables', 'files', 'ipc', 'address_spaces'},
                    'memory': {'address_spaces', 'shared_memory'},
                    'activity': {'fd_tables', 'files', 'network', 'ipc', 'threads', 'address_spaces'},
                    'pending': {'pending_resources'},
                    'execution': {'address_spaces', 'ptrace'},
                }
                optional = {'fd_tables', 'files', 'network', 'ipc', 'threads', 'address_spaces',
                            'shared_memory', 'pending_resources', 'ptrace', 'children'}
                for process in out['processes'].values():
                    for name in optional - sections[feature]:
                        process.pop(name, None)
            share_resource_records(out)
            referenced = referenced_pids(out)
            out['process_index'] = {k: pick(v, IDENTITY) for k, v in self.catalog.items() if int(k) in referenced}
            out['related_pids'] = sorted(referenced - set(out['target_pids']))
            out['expanded_pids'] = sorted({int(pid) for pid in out['processes']} - set(out['target_pids']))
            out['coverage']['expansion_depth'] = scope.get('expansion_depth', 0)
            out['indexes'] = build_indexes(out)
            return out


    def build_data(raw, evidence_file=None):
        return KernelData(raw).build()


    def resolve_contents(data, file_address=None, host_pid=None, host_tid=None, fd=None):
        """Return original content locations without re-reading or mutating a dump.

        File address refers to struct file, not inode/sk. IO buffers keep the saved
        syscall's current FD reference, rather than silently trusting a later table.
        """
        if file_address is None and host_pid is None:
            raise ValueError('Provide file_address or host_pid')
        if fd is not None:
            if host_pid is None:
                raise ValueError('fd requires host_pid')
            if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
                raise ValueError('Use a nonnegative integer FD')
        if host_tid is not None and host_pid is None:
            raise ValueError('host_tid requires host_pid')
        if host_tid is not None and (isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0):
            raise ValueError('Use a positive integer host TID')
        content = data.get('contents')
        if content is None:
            return {'enabled': False, 'resource_refs': [], 'buffer_refs': []}
        selected = set()
        if file_address is not None:
            selected.add(hex(int(file_address, 16)) if isinstance(file_address, str) else hex(file_address))
        binding_refs = None
        if host_pid is not None:
            process = _selected_process(data, host_pid)
            if fd is not None:
                bindings = resolve_fd(data, host_pid, fd, host_tid)['matches']
                bound = {resolve_pointer(data, m['field_refs']['file_address']) for m in bindings}
                if file_address is not None and not selected.issubset(bound):
                    raise ValueError('File address is not in the selected FD bindings')
                selected = selected or bound
                binding_refs = [m['binding_ref'] for m in bindings]
            else:
                owned = set()
                for group in ('files', 'network', 'ipc'):
                    owned.update(f['file_address'] for f in process.get(group) or [])
                for space in process.get('address_spaces') or []:
                    owned.update(v['file_address'] for v in space.get('mappings') or [] if v.get('file_address'))
                pending = process.get('pending_resources') or {}
                for message in pending.get('scm_messages') or []:
                    owned.update(message.get('file_addresses') or [])
                for ring in pending.get('registered_files') or []:
                    owned.update(slot['file_address'] for slot in ring.get('slots') or [] if slot.get('file_address'))
                if file_address is not None and not selected.issubset(owned):
                    raise ValueError('File address is not referenced by the selected process')
                selected = selected or owned
        resource_refs = []
        for group in ('file_cache', 'sockets', 'pipes'):
            for address, record in content.get(group, {}).items():
                if selected.intersection(record.get('file_addresses', [])):
                    resource_refs.append('/contents/' + group + '/' + pointer_part(address))
        buffers = []
        for pid, records in content.get('user_buffers', {}).items():
            if host_pid is not None and int(pid) != host_pid:
                continue
            for tid, record in records.items():
                if host_tid is not None and int(tid) != host_tid:
                    continue
                if fd is not None and record.get('fd') != fd:
                    continue
                current_file = (record.get('current_fd') or {}).get('file_address')
                if (file_address is None and fd is None) or current_file in selected or (
                        fd is not None and file_address is None and current_file is None):
                    buffers.append('/contents/user_buffers/' + pid + '/' + tid)
        return {'enabled': True, 'resource_refs': resource_refs, 'buffer_refs': buffers,
                **({'binding_refs': binding_refs} if binding_refs is not None else {}),
                'limits_ref': '/contents/limits', 'capture_ref': '/capture'}


    def content_spans(record):
        """Decode only adjacent recovered extents; gaps/packets/storage never merge.

        Bytes stay exact (data_hex); UTF-8 text is supplied only when lossless.
        This does not decrypt TLS or infer HTTP requests from arbitrary strings.
        """
        spans = []
        for extent in record.get('extents', []):
            if extent.get('status') != 'recovered':
                continue
            storage = 'socket_payload' if extent.get('packet_address') else extent.get('storage')
            key = (extent.get('packet_address'), extent.get('queue'), storage)
            raw = bytes.fromhex(extent['data_hex'])
            if spans and spans[-1]['_key'] == key and spans[-1]['offset'] + spans[-1]['length'] == extent['offset']:
                spans[-1]['data_hex'] += raw.hex()
                spans[-1]['length'] += len(raw)
            else:
                spans.append({'offset': extent['offset'], 'length': len(raw), 'data_hex': raw.hex(), '_key': key,
                              **pick(extent, ('packet_address', 'queue')),
                              **({'storage': storage} if storage is not None else {})})
        for span in spans:
            span.pop('_key')
            try:
                span['text_utf8'] = bytes.fromhex(span['data_hex']).decode('utf-8')
            except UnicodeDecodeError:
                pass
        return spans


    def socket_streams(record):
        """TCP sequence assembly with unknown gaps and conflicting overlap excluded.

        Queue snapshots are not a complete connection history. This projection is
        calculated on request; raw packet/source records remain the saved evidence.
        """
        seq = record.get('sequences')
        if not seq:
            raise ValueError('TCP sequence metadata required')
        result = {}
        for name, base_name, end_name, roles in (
            ('receive', 'copied_seq', 'rcv_nxt', {'receive_unread', 'receive_out_of_order'}),
            ('transmit', 'snd_una', 'write_seq', {'send_queue', 'retransmit_queue'})):
            base = seq[base_name]
            expected = (seq[end_name] - base) & 0xffffffff
            if expected >= 1 << 31:
                raise ValueError('Invalid TCP sequence interval')
            pieces, errors = [], []
            for packet in record.get('packets', []):
                if packet.get('queue') not in roles or 'payload_seq' not in packet:
                    continue
                relative = (packet['payload_seq'] - base) & 0xffffffff
                if relative >= 1 << 31:
                    errors.append({'packet_address': packet['skb_address'], 'error': 'Payload precedes sequence base'})
                    continue
                expected = max(expected, relative + packet.get('payload_length', 0))
                for index in packet.get('extent_indices', []):
                    extent = record['extents'][index]
                    if extent.get('status') == 'recovered':
                        raw = bytes.fromhex(extent['data_hex'])
                        lo = relative + extent['offset']
                        pieces.append((lo, lo + len(raw), raw, index))
            events = {}
            for i, (lo, hi, raw, source) in enumerate(pieces):
                events.setdefault(lo, [[], []])[0].append(i)
                events.setdefault(hi, [[], []])[1].append(i)
            events.setdefault(0, [[], []])
            events.setdefault(expected, [[], []])
            points, active, spans, gaps, conflicts = sorted(events), set(), [], [], []
            for n, lo in enumerate(points[:-1]):
                starts, ends = events[lo]
                active.difference_update(ends)
                active.update(starts)
                hi = points[n + 1]
                if not active:
                    gaps.append({'offset': lo, 'length': hi - lo})
                    continue
                candidates = [(pieces[i][2][lo - pieces[i][0]:hi - pieces[i][0]], pieces[i][3]) for i in sorted(active)]
                raw = candidates[0][0]
                if any(other != raw for other, _ in candidates):
                    conflicts.append({'offset': lo, 'length': hi - lo, 'extent_indices': [s for _, s in candidates]})
                    continue
                if spans and spans[-1]['offset'] + spans[-1]['length'] == lo:
                    spans[-1]['length'] += len(raw)
                    spans[-1]['data_hex'] += raw.hex()
                    spans[-1]['extent_indices'].extend(s for _, s in candidates)
                else:
                    spans.append({'offset': lo, 'length': len(raw), 'data_hex': raw.hex(), 'extent_indices': [s for _, s in candidates]})
            for span in spans:
                span['extent_indices'] = sorted(set(span['extent_indices']))
                span['seq'] = (base + span['offset']) & 0xffffffff
                try:
                    span['text_utf8'] = bytes.fromhex(span['data_hex']).decode('utf-8')
                except UnicodeDecodeError:
                    pass
            result[name] = {'sequence_base': base, 'sequence_interval_length': expected,
                            'spans': spans, 'gaps': gaps, 'conflicts': conflicts, 'errors': errors}
        return result


    # ---- Terminal tree ----


    def safe(value):
        """Keep evidence strings on one terminal line, including hostile paths."""
        if value is None:
            return '미확인 / 미제공'
        text = str(value)
        return ''.join(('\\u%04x' % ord(c)) if unicodedata.category(c) in ('Cc', 'Cf') else c for c in text)


    def node(label, children=None):
        return (safe(label), children or [])


    def render_tree(data, pids=None):
        """Render selected detailed processes, without new reads or data mutation.

        All resource uses are shown; memory regions are counted rather than dumped.
        File-mapping owners and current call buffer region counts remain visible.
        """
        if data.get('schema_version') not in (5, 6, 7):
            raise ValueError('Tree requires schema_version 5, 6 or 7')
        selected = list(data.get('processes', {})) if pids is None else [str(pid) for pid in pids]
        if any(pid not in data.get('processes', {}) for pid in selected):
            raise ValueError('Tree PID is not a detailed process in this JSON')
        catalog = data.get('process_index', {})

        def person(pid):
            record = catalog.get(str(pid), {})
            return f'PID {safe(pid)} ({safe(record.get("process_name"))})'

        def owners(label, rows):
            labels = list(dict.fromkeys(f'{person(row.get("pid"))} FD={row.get("fds", [])}' for row in rows))
            return node(f'{label}: ' + ('; '.join(labels) if labels else '보유자 미확인'))

        def endpoint(value):
            if not isinstance(value, dict):
                return safe(value)
            return f'{safe(value.get("address"))}:{safe(value.get("port"))}'

        def resource(binding, pid, section):
            f = resolve_file(data, binding, pid=int(pid))
            descriptors = f.get('descriptors', [])
            fds = sorted({fd for row in descriptors for fd in row.get('fds', [])})
            address = f.get('file_address')
            children = []
            title = f.get('path') or f'file {address}'
            if len({r.get('files_struct') for r in descriptors}) > 1:
                children.append(node('FD 목록별 연결: ' + '; '.join(
                    f'TID={r.get("tids", [])} FD={r.get("fds", [])}' for r in descriptors)))
            if section == 'network':
                family = {1: 'UNIX', 2: 'IPv4', 10: 'IPv6'}.get(f.get('family'), f.get('family'))
                protocol = {6: 'TCP', 17: 'UDP'}.get(f.get('protocol'), '')
                title = f'{family} {protocol}'.strip()
                if f.get('protocol') == 6 and f.get('state') in (1, 10):
                    title += ' ' + {1: 'ESTABLISHED', 10: 'LISTEN'}[f['state']]
                if 'local' in f or 'remote' in f:
                    children.append(node(f'{endpoint(f.get("local"))} -> {endpoint(f.get("remote"))}'))
                for peer in f.get('peers', []):
                    children.append(owners('Peer (실제 소켓 참조)', peer.get('owners', [])))
                def candidates(rows, label):
                    if rows:
                        children.append(owners(label, [o for candidate in rows for o in candidate.get('owners', [])]))
                candidates(f.get('peer_candidates', []), 'Peer candidate (주소 대조)')
                candidates(f.get('bound_endpoint_candidates', []), 'Bound candidate (접속 상대 미확정)')
                for ct in f.get('conntrack', []):
                    candidates(ct.get('peer_candidates', []), 'Peer candidate (NAT 대조)')
                if f.get('subflows'):
                    children.append(node(f'MPTCP subflows: {len(f["subflows"])} (연결별 상세는 JSON)'))
            elif section == 'ipc':
                title = 'Pipe'
            elif f.get('unlinked') is True:
                title += ' (unlinked)'
            for key, label in (('same_open_file_owners', 'Shared open file'), ('same_inode_owners', 'Same inode / separate open')):
                if f.get(key) and section != 'ipc':
                    children.append(owners(label, f[key]))
            for end in f.get('endpoints', []):
                direction = '/'.join(label for key, label in (('read_end', 'Read end'), ('write_end', 'Write end')) if end.get(key))
                children.append(owners(direction or 'Pipe end', end.get('owners', [])))
            state = f.get('data')
            if isinstance(state, dict):
                for interest in state.get('interests', []):
                    children.append(node(f'Watches registered FD {interest.get("registered_fd")} '
                                         f'| ready={safe(interest.get("on_ready_list"))}'))
                for key, label in (('receive_unread_bytes', '읽지 않은 수신 바이트'),
                                   ('send_not_sent_bytes', '전송 대기 바이트'), ('send_unacknowledged_bytes', 'ACK 미확인 바이트'),
                                   ('queued_bytes', '큐에 남은 바이트'), ('counter', 'eventfd counter')):
                    if key in state:
                        children.append(node(f'{label}: {safe(state[key])}'))
            mappings = [m for m in data.get('file_mappings', [])
                        if address in m.get('target_file_addresses', []) or address == m.get('file_address')]
            mapping_groups = {}
            for m in mappings:
                mapping_groups.setdefault(m.get('shared'), set()).update(o['pid'] for o in m.get('owners', []))
            for shared, mapped_pids in mapping_groups.items():
                mode = {True: 'shared', False: 'private'}.get(shared, '미확인')
                children.append(node(f'Mapped ({mode}): ' + ', '.join(person(p) for p in sorted(mapped_pids))))
            if f.get('errors'):
                children.append(node('일부 읽기 실패 (상세는 JSON)'))
            if 'contents' in data and address:
                for ref in resolve_contents(data, file_address=address)['resource_refs']:
                    content = resolve_pointer(data, ref)
                    if content['recovered_bytes']:
                        label = f'내용 복원: {content["recovered_bytes"]} bytes (JSON contents)'
                    elif content.get('not_collected_bytes'):
                        label = f'내용: {content["not_collected_bytes"]} bytes 미수집 (JSON contents)'
                    elif content.get('status') == 'listening_socket_not_data_queue':
                        continue
                    elif content.get('status') in ('read_in_queue_scope', 'read_in_pipe_scope'):
                        continue  # Successful empty queues add no content branch.
                    else:
                        label = '내용: 원문 범위·상태는 JSON contents'
                    children.append(node(label))
            prefix = f'FD {",".join(map(str, fds))}' if fds else 'Mapping'
            return node(f'{prefix} | {safe(title)}', children)

        roots = []
        for pid in selected:
            p = data['processes'][pid]
            identity = [node(f'PID: host={pid}, container={safe(p.get("namespace_pid"))}'),
                        node(f'Pod: {safe(p.get("pod_uid"))}'), node(f'Container: {safe(p.get("container_id"))}')]
            branches = [node('ID', identity)]
            for section, label in (('network', 'Networks'), ('ipc', 'Pipes'), ('files', 'Files')):
                rows = p.get(section)
                branches.append(node(label, [resource(b, pid, section) for b in rows] if rows else
                                     [node('미확인 / 미제공' if rows is None else '(관측 항목 없음)')]))
            family = [node(f'Parent: {person(p.get("host_ppid"))}')]
            if p.get('children'):
                family.append(node('Children: ' + ', '.join(person(child) for child in p['children'])))
            if p.get('ptrace'):
                family.append(node('Ptrace', [node(f'{person(r.get("tracer_pid"))} TID={r.get("tracer_tid")} '
                    f'→ {person(r.get("tracee_pid"))} TID={r.get("tracee_tid")}') for r in p['ptrace']]))
            branches.append(node('Process relations', family))
            memory = []
            open_addresses = {b['file_address'] for section in ('files', 'network', 'ipc') for b in p.get(section) or []}
            mapped_addresses = set()
            for space in p.get('address_spaces') or []:
                mapped_addresses.update(m['file_address'] for m in space.get('mappings') or [] if m.get('file_address'))
                same_mm = [o for o in space.get('owners', []) if o.get('pid') != int(pid)]
                memory.append(node(f'Address space: TID={space.get("thread_ids", [])}, '
                                   f'관측 메모리 구간 {len(space.get("mappings") or [])}개',
                                   [node('Same address space: ' + ', '.join(person(o.get('pid')) for o in same_mm))] if same_mm else []))
                if space.get('errors'):
                    memory.append(node('메모리 구간 일부 읽기 실패 (상세는 JSON)'))
            retained = sorted(mapped_addresses - open_addresses)
            if retained:
                memory.append(node('Mapped files without an observed FD', [
                    resource({'file_address': address}, pid, 'mapping') for address in retained]))
            if p.get('address_spaces') is None:
                memory.append(node('Address spaces: 미확인 / 미제공'))
            memory.append(node('Physical sharing: ' + ('미검사 / 미제공' if p.get('shared_memory') is None else
                                                      '분석 결과 있음 (전체 구간은 JSON)')))
            branches.append(node('Memory', memory))
            threads = []
            for t in p.get('threads') or []:
                number = t.get('syscall')
                saved_number = t.get('saved_syscall_number')
                name = (SYSCALLS.get(number, (str(number),))[0] if number is not None else
                        f'saved orig_ax={saved_number}' if saved_number is not None else
                        f'state={t.get("state_bits")}, on_cpu={t.get("on_cpu")}')
                details = []
                request = io_request(t)
                if request:
                    role = '수신·읽기 목적지' if request['buffer_role'] == 'destination' else '송신·쓰기 원본'
                    if request['buffer_form'] == 'direct':
                        detail = f'요청 {request["requested_bytes"]}바이트'
                    elif request['buffer_form'] == 'iovec':
                        detail = f'버퍼 설명 배열 {request["descriptor_count"]}개, 총 바이트 미해석'
                    else:
                        detail = '메시지 설명 주소, 내부 버퍼 미해석'
                    details.append(node(f'{role}: {detail}; 완료량 미확인'))
                if t.get('kernel_frames'):
                    path = [f.get('function') or f.get('ip') for f in reversed(t['kernel_frames'])
                            if f.get('function') not in ('entry_SYSCALL_64_after_hwframe', 'do_syscall_64')]
                    details.append(node('Kernel path: ' + ' → '.join(map(str, path))))
                args = t.get('syscall_arguments') or {}
                if args:
                    details.append(node('Args: ' + ', '.join(f'{k}={safe(v)}' for k, v in args.items())))
                if t.get('current_fd'):
                    current = t['current_fd']
                    file = data.get('files', {}).get(current.get('file_address'), {})
                    label = file.get('path') or ('socket' if file.get('sk_address') else 'pipe' if file.get('pipe_address') else current.get('file_address'))
                    details.append(node(f'현재 FD {current.get("fd")} 표 연결: {safe(label)}'))
                if 'buffer_memory_regions' in t:
                    regions = t['buffer_memory_regions']
                    details.append(node('Buffer: ' + ('메모리 구간 미확인' if regions is None else f'관측 메모리 구간 {len(regions)}개와 겹침')))
                if t.get('target_processes'):
                    details.append(node('Target: ' + ', '.join(person(r.get('pid')) for r in t['target_processes'])))
                if t.get('errors') or t.get('identity_errors'):
                    details.append(node('일부 해석 실패 (상세는 JSON)'))
                threads.append(node(f'TID {t.get("tid")}: {name}', details))
            branches.append(node('Kernel calls', threads or [node('미확인 / 미제공' if p.get('threads') is None else '(관측 항목 없음)')]))
            # Reuse the resolver to expand pending FD refs, without reinterpreting them.
            pending = p.get('pending_resources')
            if pending is not None:
                def expand(value):
                    if isinstance(value, dict):
                        return {k: ([resolve_pointer(data, ref) for ref in v] if k.endswith('_refs') else expand(v))
                                for k, v in value.items()}
                    if isinstance(value, list):
                        return [expand(v) for v in value]
                    return value
                pending = expand(pending)
            pending_nodes = []
            for message in (pending or {}).get('scm_messages', []):
                retained_files = message.get('file_addresses', [])
                pending_nodes.append(node(f'SCM_RIGHTS: 전달 대기 파일 {len(retained_files)}개', [
                    owners('Receiver socket holders', message.get('receiver_owner_refs', message.get('receiver_owners', []))),
                    *[node(data.get('files', {}).get(address, {}).get('path') or address) for address in retained_files]]))
            for ring in (pending or {}).get('registered_files', []):
                pending_nodes.append(node('io_uring registered files', [
                    owners('Ring holders', ring.get('owner_refs', ring.get('owners', []))),
                    *[node(f'Slot {slot.get("slot")} | ' + str(data.get('files', {}).get(slot.get('file_address'), {}).get('path') or slot.get('file_address')))
                      for slot in ring.get('slots', [])]]))
            if pending_nodes:
                branches.append(node('Pending resources', pending_nodes))
            elif data.get('analysis_feature') == 'pending':
                branches.append(node('Pending resources', [node('(관측 항목 없음)')]))
            feature = data.get('analysis_feature')
            if feature:
                labels = {'ID'}
                for field, label in (('network', 'Networks'), ('ipc', 'Pipes'), ('files', 'Files'),
                        ('address_spaces', 'Memory'), ('threads', 'Kernel calls'),
                        ('pending_resources', 'Pending resources'), ('ptrace', 'Process relations'),
                        ('children', 'Process relations')):
                    if field in p:
                        labels.add(label)
                branches = [branch for branch in branches if branch[0] in labels]
            if p.get('errors') or p.get('identity_errors'):
                branches.append(node('일부 읽기 실패 (상세는 JSON)'))
            scope = 'target' if int(pid) in data.get('target_pids', []) else 'expanded'
            roots.append(node(f'PID {pid} | {safe(p.get("process_name"))} | {scope}', branches))
        coverage = data.get('coverage') or {}
        notices = []
        if coverage.get('fd_owners_complete') is not True and (
                not data.get('analysis_feature') or coverage.get('fd_owners_complete') is not None):
            notices.append(node('FD 보유자 목록: 불완전 / 완전성 미확인'))
        for key in ('memory', 'activity', 'pending_resources', 'execution', 'file_mappings', 'conntrack'):
            section = coverage.get(key) or {}
            if section.get('enabled') is False:
                if not data.get('analysis_feature'):
                    notices.append(node(f'{key}: 미검사'))
            elif section.get('complete') is False or section.get('errors') or section.get('limit_reached') or section.get('incomplete_owner_pids'):
                notices.append(node(f'{key}: 일부 누락 / 읽기 실패'))
        for key in ('missing_pids', 'identity_rejected_pids'):
            if coverage.get(key):
                notices.append(node(f'{key}: {coverage[key]}'))
        if coverage.get('expansion_truncated'):
            notices.append(node('주변 프로세스 분석 한도 도달'))
        if data.get('errors') or coverage.get('identity_errors') or coverage.get('resource_errors'):
            notices.append(node('추가 읽기 오류 있음'))
        if notices:
            roots.append(node('Coverage (오류 상세는 JSON; 관계가 없다는 뜻은 아님)', notices))
        lines = []
        def emit(item, prefix='', connector=''):
            label, children = item
            lines.append(prefix + connector + '[' + label + ']')
            next_prefix = prefix + ('   ' if connector == '└─ ' else '│  ' if connector else '')
            for i, child in enumerate(children):
                emit(child, next_prefix, '└─ ' if i == len(children)-1 else '├─ ')
        feature = data.get('analysis_feature')
        title = (f'{feature} | {len(selected)}개 프로세스' if feature else
                 f'Process relations | {len(selected)}개 프로세스 | 현재 호출의 완료 여부는 미확정')
        emit(node(title, roots))
        return '\n'.join(lines) + '\n'
    return _Component(**locals())

_components['process_output'] = _load_process_output()


# ---- analysis_pipeline ----
def _load_analysis_pipeline():
    """Target relationship assembly and analysis execution; owns dump lifetime."""

    import time
    identity = _components['process_identity']
    from collections import deque
    from pathlib import Path
    from types import MappingProxyType
    AnalysisError = _components['process_identity'].AnalysisError; load_manifests = _components['process_identity'].load_manifests; match_manifest = _components['process_identity'].match_manifest; acquisition_metadata = _components['process_identity'].acquisition_metadata; TaskCatalog = _components['process_identity'].TaskCatalog
    RelationLayout = _components['kernel_io'].RelationLayout; Reader = _components['kernel_io'].Reader
    FileResources = _components['process_files'].FileResources; FdOwnership = _components['process_files'].FdOwnership; FileContents = _components['process_files'].FileContents
    ConntrackIndex = _components['process_network'].ConntrackIndex; SocketRelations = _components['process_network'].SocketRelations; SocketContents = _components['process_network'].SocketContents
    link_call_memory = _components['process_activity'].link_call_memory; IOContents = _components['process_activity'].IOContents
    ContentBudget = _components['kernel_io'].ContentBudget
    ActivityInputs = _components['analysis_contracts'].ActivityInputs; MemoryInputs = _components['analysis_contracts'].MemoryInputs; FileInputs = _components['analysis_contracts'].FileInputs; ExecutionInputs = _components['analysis_contracts'].ExecutionInputs; PendingInputs = _components['analysis_contracts'].PendingInputs; MappingSnapshot = _components['analysis_contracts'].MappingSnapshot; apply_stage = _components['analysis_contracts'].apply_stage; IO_REQUESTS = _components['analysis_contracts'].IO_REQUESTS


    # ---- Target relationship assembly ----
    class RelationAssembly:
        def __init__(self, catalog, resources, fd_owners, network):
            self.catalog, self.resources, self.fd, self.network = catalog, resources, fd_owners, network

        def process(self, pid, paths=True, groups=('files', 'network', 'ipc'), file_addresses=None):
            process = {**self.catalog.identities[pid], 'identity_evidence': self.catalog.evidence[pid],
                       'files': [], 'network': [], 'ipc': [], 'errors': list(self.fd.process_errors[pid])}
            selected = sorted({file for table in self.fd.process_tables[pid]
                               for _, file in self.fd.tables[table]['entries']})
            for file in selected:
                value = self.resources.files[file]
                if file_addresses is not None and value['file_address'] not in file_addresses:
                    continue
                group = 'network' if value.get('kind') == 'socket' else 'ipc' if value.get('kind') == 'pipe' else 'files'
                if group not in groups:
                    continue
                owners = self.fd.owners([file], pid)
                mine = [owner for owner in owners if owner['pid'] == pid]
                same_inode = self.resources.inode_files.get(value.get('inode_address'), set())
                if value.get('inode_relation_semantics') == 'shared_anonymous_metadata_not_same_resource':
                    same_inode = {file}
                item = {**value, 'descriptors': mine,
                        'same_open_file_owners': [o for o in owners if o['pid'] != pid],
                        'same_inode_owners': self.fd.owners(same_inode - {file}, pid),
                        'owner_search_status': 'complete_in_task_fd_scope' if self.fd.owner_index_complete else 'partial'}
                if paths and value.get('kind') not in ('socket', 'pipe'):
                    item.update(self.resources.path(file))
                if value.get('kind') == 'socket' and value.get('sk_address'):
                    sk = int(value['sk_address'], 16)
                    sock = self.network.sockets.get(sk, {'errors': ['null/unindexed sk']})
                    network = {**item, **sock, **self.network.network_relations(sk, pid)} if sk in self.network.sockets else {**item, **sock}
                    network['mptcp_subflows'] = [
                        {**self.network.sockets[int(flow, 16)], **self.network.network_relations(int(flow, 16), pid)}
                        for flow in sock.get('subflow_sk_addresses', [])]
                    process['network'].append(network)
                elif value.get('kind') == 'pipe':
                    item['relation'] = 'same_pipe_inode'
                    item['endpoints'] = []
                    for other in same_inode:
                        mode = self.resources.files[other].get('access_mode', 0)
                        item['endpoints'].append({'file_address': hex(other),
                                                  'read_end': bool(mode & 1), 'write_end': bool(mode & 2),
                                                  'owners': self.fd.owners([other], pid)})
                    process['ipc'].append(item)
                else:
                    process['files'].append(item)
            process['family'] = {'parent': self.catalog.identities.get(process['host_ppid']),
                                 'children': [p for p in self.catalog.identities.values() if p['host_ppid'] == pid]}
            process['shared_fd_tables'] = [
                {'files_struct': hex(table), 'users': [{'pid': p, 'tid': t} for p, t in self.fd.table_users[table]]}
                for table in sorted(self.fd.process_tables[pid])]
            process['status'] = 'partial' if process['errors'] or any(
                x.get('errors') or x.get('path_status') == 'read_error'
                for group in ('files', 'network', 'ipc') for x in process[group]) else 'analyzed'
            return process


    # ---- Analysis execution ----


    def recover_contents(reader, isf, cache, processes, extra_files, per_resource, total_bytes, max_nodes,
                         groups=('file_cache', 'sockets', 'pipes', 'user_buffers')):
        """Selected-resource recovery; no node-wide carving or independent PID expansion."""
        budget = ContentBudget(per_resource, total_bytes, max_nodes)
        files = {}
        sockets = {}
        for process in processes.values():
            for group in ('files', 'network', 'ipc'):
                for file in process.get(group, []):
                    files[file['file_address']] = file
                    if group == 'network':
                        for socket in [file] + file.get('mptcp_subflows', []):
                            if socket.get('sk_address'):
                                sockets.setdefault(socket['sk_address'], []).append(socket)
        for index in extra_files:
            for address, file in index.items():
                files[address] = {**files.get(address, {}), **file}
        output = {'file_cache': {}, 'sockets': {}, 'pipes': {}, 'user_buffers': {}}
        io = IOContents(reader, IOContents.layout(isf, cache), budget) if {'pipes', 'user_buffers'} & set(groups) else None
        # Preserve immediate communication and current call evidence before large images.
        for pid, process in processes.items():
            for thread in process.get('activity', {}).get('threads', []) if 'user_buffers' in groups else []:
                if (thread.get('syscall_status') == 'verified_saved_context' and
                        thread.get('syscall', {}).get('number') in IO_REQUESTS and thread.get('syscall_arguments')):
                    output['user_buffers'].setdefault(pid, {})[str(thread['tid'])] = io.recover(thread)
        net = SocketContents(reader, SocketContents.layout(isf, cache), budget) if 'sockets' in groups else None
        for sk, uses in sorted(sockets.items()) if 'sockets' in groups else []:
            output['sockets'][sk] = net.recover(int(sk, 16), uses[0], {u['file_address'] for u in uses if u.get('file_address')})
        pipes = {}
        mappings = {}
        for address, file in files.items():
            if file.get('kind') == 'pipe' and file.get('pipe_address'):
                pipes.setdefault(file['pipe_address'], set()).add(address)
            if file.get('kind') == 'regular' and file.get('mapping_address'):
                mappings.setdefault(file['mapping_address'], []).append(file)
        for pipe, addresses in sorted(pipes.items()) if 'pipes' in groups else []:
            output['pipes'][pipe] = io.pipe(int(pipe, 16), addresses)
        file_reader = FileContents(reader, FileContents.layout(isf, cache), budget) if 'file_cache' in groups else None
        for mapping, uses in (sorted(mappings.items(), key=lambda pair: (pair[1][0].get('size') or 0, pair[0]))
                              if 'file_cache' in groups else []):
            file = uses[0]
            output['file_cache'][mapping] = file_reader.recover(int(mapping, 16), int(file['inode_address'], 16),
                file.get('size'), {u['file_address'] for u in uses})
        output['limits'] = {'per_resource_bytes': per_resource, 'total_bytes': total_bytes, 'nodes_per_walk': max_nodes,
                            'attempted_bytes': budget.attempted, 'recovered_bytes': budget.recovered,
                            'not_collected_bytes': budget.not_collected}
        return {key: value for key, value in output.items() if key == 'limits' or key in groups}


    def analyze_dump(dump_path, symbols, manifests=None, pids=None, cache_dir=None,
                     clock_ticks=100, depth=0, max_processes=10000, paths=True,
                     max_fds=1_048_576, conntrack=True, activity=True,
                     payload_bytes=0, max_activity_nodes=4096, memory_context=True,
                     max_memory_pages=4_000_000, max_shared_ranges=20000,
                     pending_resources=True, max_pending_nodes=4096, execution=True,
                     physical_sharing=False, contents=True, max_content_bytes=1024 * 1024,
                     max_total_content_bytes=32 * 1024 * 1024, max_content_nodes=4096, feature='all'):
        started = time.perf_counter()
        if feature not in ('all', 'identity', 'network', 'files', 'memory', 'activity', 'pending', 'execution'):
            raise AnalysisError('Unknown analysis feature: ' + str(feature))
        if feature != 'all':
            activity = activity and feature == 'activity'
            memory_context = memory_context and feature in ('files', 'memory', 'activity')
            pending_resources = pending_resources and feature == 'pending'
            execution = execution and feature == 'execution'
            conntrack = conntrack and feature == 'network'
            contents = contents and feature not in ('identity', 'memory')
        need_fd = feature not in ('identity', 'memory')
        need_network = feature in ('all', 'network', 'activity', 'pending')
        resource_groups = (('network',) if feature == 'network' else ('files', 'ipc') if feature == 'files' else
                           () if feature in ('identity', 'memory', 'activity', 'pending', 'execution') else ('files', 'network', 'ipc'))
        content_groups = (('sockets',) if feature == 'network' else ('file_cache', 'pipes') if feature == 'files' else
                          ('user_buffers',) if feature == 'activity' else
                          ('file_cache', 'pipes') if feature in ('pending', 'execution') else
                          ('file_cache', 'sockets', 'pipes', 'user_buffers'))
        if not manifests and not pids:
            raise AnalysisError('Provide PodDump manifests or explicit host PIDs; whole-node analysis is not a default')
        if physical_sharing and not memory_context:
            raise AnalysisError('Physical sharing requires memory relationship analysis')
        if not 0 <= depth <= 16 or min(max_processes, max_fds, clock_ticks) <= 0:
            raise AnalysisError('Invalid positive limit or depth')
        if not 0 <= payload_bytes <= 65536 or not 1 <= max_activity_nodes <= 1000000:
            raise AnalysisError('Invalid activity payload/node limit')
        if min(max_memory_pages, max_shared_ranges) <= 0:
            raise AnalysisError('Memory page/range limits must be positive')
        if not 1 <= max_pending_nodes <= 1_000_000:
            raise AnalysisError('Invalid pending resource limit')
        if min(max_content_bytes, max_total_content_bytes, max_content_nodes) <= 0 or max_content_nodes > 1_000_000:
            raise AnalysisError('Invalid content byte/node limit')
        if pids is not None and any(not isinstance(p, int) or isinstance(p, bool) or p <= 0 for p in pids):
            raise AnalysisError('Host PIDs must be positive integers')
        dump = Path(dump_path).resolve()
        before = identity.file_identity(dump)
        cache = identity.Cache(Path(cache_dir) if cache_dir else None)
        metadata, adjacent, payload_verified = acquisition_metadata(dump, cache)
        if metadata.get('artifact', dump.name) != dump.name or metadata.get('file_bytes', before['size']) != before['size']:
            raise AnalysisError('Adjacent KernelDump manifest disagrees with input')
        sources, targets = load_manifests(manifests) if manifests else ([], {})
        if pids is not None:
            selected = set(pids)
            if manifests and selected - targets.keys():
                raise AnalysisError(f'PID filter not present in supplied PodDump manifests: {sorted(selected - targets.keys())}')
            targets = {pid: value for pid, value in targets.items() if pid in selected}
        isf = identity.choose_isf(Path(symbols).resolve(), metadata)
        base_layout, base_cached = identity.Layout.load(isf, cache)
        layout, cached = RelationLayout.load(isf, cache) if feature != 'identity' else (base_layout, base_cached)
        activity_layout, activity_cached = None, None
        if activity:
            ActivityLayout = _components['process_activity'].ActivityLayout; Activity = _components['process_activity'].Activity
            activity_layout, activity_cached = ActivityLayout.load(isf, cache, RelationLayout)
        memory_layout, memory_cached = None, None
        if memory_context or execution:
            MemoryLayout = _components['memory_context'].MemoryLayout; MemoryContext = _components['memory_context'].MemoryContext
            memory_layout, memory_cached = MemoryLayout.load(isf, cache, RelationLayout)
        execution_layout, execution_cached = None, None
        if execution:
            ExecutionLayout = _components['process_execution'].ExecutionLayout; Execution = _components['process_execution'].Execution
            execution_layout, execution_cached = ExecutionLayout.load(isf, cache, RelationLayout)
        pending_layout, pending_cached = None, None
        if pending_resources:
            PendingLayout = _components['process_pending'].PendingLayout; PendingResources = _components['process_pending'].PendingResources
            pending_layout, pending_cached = PendingLayout.load(isf, cache, RelationLayout)
        memory = identity.SparseLime(dump)
        try:
            kernel, bootstrap_cached = identity.bootstrap(memory, base_layout, cache,
                {'dump': before, 'isf': identity.file_identity(isf)})
            source = metadata.get('source', {})
            if source.get('kernel_banner') and source['kernel_banner'].strip() != base_layout.banner.rstrip(b'\0').decode().strip():
                raise AnalysisError('KernelDump manifest banner disagrees with acquired kernel')
            if source.get('page_offset_base', kernel.direct_base) != kernel.direct_base:
                raise AnalysisError('KernelDump manifest direct map disagrees with acquired kernel')
            process_result = identity.ProcessAnalyzer(kernel, 1_000_000).analyze()
            identity_done = time.perf_counter()
            reader = Reader(kernel, layout)
            catalog = TaskCatalog(reader, process_result)
            resources = FileResources(reader)
            fd_owners = FdOwnership(reader, catalog, resources, max_fds)
            if not need_fd:
                fd_owners.owner_index_complete = None
            connections = ConntrackIndex(reader)
            network = SocketRelations(reader, resources.files, fd_owners.owners, connections.ct_index)
            assembly = RelationAssembly(catalog, resources, fd_owners, network)
            activity_inputs = ActivityInputs(reader, MappingProxyType(catalog.tasks), catalog.threads,
                                            MappingProxyType(fd_owners.tables), MappingProxyType(resources.files))
            activity_analyzer = Activity(activity_inputs, activity_layout, max_activity_nodes, payload_bytes) if activity else None
            if need_fd:
                fd_owners.index_owners()
            if need_network:
                network.index_sockets()
            memory_inputs = MemoryInputs(reader, MappingProxyType(catalog.tasks), catalog.threads, resources.path)
            file_inputs = FileInputs(reader, MappingProxyType(resources.files), MappingProxyType(resources.inode_files),
                                    resources.decode_file, resources.path, fd_owners.owners, fd_owners.owner_index_complete)
            execution_inputs = ExecutionInputs(**vars(file_inputs), tasks=MappingProxyType(catalog.tasks), threads=catalog.threads)
            pending_inputs = PendingInputs(reader, MappingProxyType(catalog.tasks), catalog.threads,
                                           MappingProxyType(resources.files), MappingProxyType(network.sockets),
                                           resources.decode_file, resources.path, fd_owners.owners,
                                           network.socket_owners, fd_owners.owner_index_complete)
            indexed = time.perf_counter()
            if conntrack:
                connections.index_conntrack()
            elif feature != 'all':
                connections.conntrack['status'] = 'disabled'
            conntrack_done = time.perf_counter()
            requested = sorted(targets if manifests else pids)
            matches = {}
            queue = deque((pid, 0, True) for pid in requested)
            processes, missing, rejected = {}, [], []
            for pid in requested:
                if pid not in catalog.identities:
                    missing.append(pid)
                    continue
                if manifests:
                    matches[pid] = match_manifest(catalog.identities[pid], catalog.evidence[pid],
                                                  targets[pid], source, clock_ticks)
                    if not any(m['match_status'] == 'matched' for m in matches[pid]):
                        rejected.append(pid)
            truncated = False
            while queue:
                pid, distance, seed = queue.popleft()
                if str(pid) in processes or pid not in catalog.identities:
                    continue
                if len(processes) >= max_processes:
                    truncated = True
                    break
                if seed and pid in rejected:
                    processes[str(pid)] = {**catalog.identities[pid], 'status': 'manifest_identity_unverified',
                                           'manifest_matches': matches[pid], 'files': [], 'network': [], 'ipc': []}
                    continue
                value = assembly.process(pid, paths, resource_groups)
                if activity_analyzer:
                    value.update(activity_analyzer.run(pid, value))
                if feature == 'activity':
                    # Only resources named by the current calls belong in this result.
                    current_files = {target['file_address']
                        for thread in value.get('activity', {}).get('threads', [])
                        for target in (thread.get('wait_target') or {}, thread.get('directory_fd') or {})
                        if target.get('file_address')}
                    current = assembly.process(pid, paths, file_addresses=current_files)
                    for group in ('files', 'network', 'ipc'):
                        value[group] = current[group]
                    value['errors'] = current['errors']
                    value['status'] = current['status']
                value['target'] = seed
                value['distance_from_target'] = distance
                value['manifest_matches'] = matches.get(pid, [])
                value['related_pids'] = []
                neighbors, expansion_neighbors = set(), set()
                for group in ('files', 'network', 'ipc'):
                    for item in value[group]:
                        owners = item.get('same_open_file_owners', []) + item.get('same_inode_owners', [])
                        for peer in item.get('peers', []):
                            owners += peer['owners']
                        for ct in item.get('conntrack', []):
                            for peer in ct['peer_candidates']:
                                owners += peer['owners']
                        for flow in item.get('mptcp_subflows', []):
                            owners += flow['remote_processes']
                        # Endpoint-only candidates do not drive automatic expansion.
                        found = {o['pid'] for o in owners if o['pid'] != pid}
                        neighbors.update(found)
                        # Device nodes/directories can be shared by almost every
                        # process. Show their owners without expanding the whole node.
                        if group != 'files' or item.get('kind') == 'regular':
                            expansion_neighbors.update(found)
                for thread in value.get('activity', {}).get('threads', []):
                    for target in thread.get('target_processes') or []:
                        other = target['pid']
                        if other != pid:
                            neighbors.add(other)
                            expansion_neighbors.add(other)
                value['related_pids'] = sorted(neighbors)
                processes[str(pid)] = value
                if distance < depth:
                    queue.extend((other, distance + 1, False) for other in sorted(expansion_neighbors))
            relations_done = time.perf_counter()
            pending_analyzer, pending_scope = None, {'enabled': False}
            pending_files, execution_files = {}, {}
            if pending_resources:
                pending_analyzer = PendingResources(pending_inputs, pending_layout, max_pending_nodes, payload_bytes, paths)
                pending_result = pending_analyzer.run(processes)
                apply_stage(processes, pending_result)
                pending_scope, pending_files = pending_result['scope'], pending_result['files']
            pending_done = time.perf_counter()
            memory_analyzer, memory_scope = None, {'enabled': False}
            if memory_context:
                memory_analyzer = MemoryContext(memory_inputs, memory_layout, max_memory_pages, max_shared_ranges, paths=paths)
                memory_result = memory_analyzer.run(processes, physical=physical_sharing)
                apply_stage(processes, memory_result)
                memory_scope = memory_result['scope']
            memory_done = time.perf_counter()
            execution_analyzer, execution_scope = None, {'enabled': False}
            if execution:
                mappings = memory_analyzer or MemoryContext(memory_inputs, memory_layout, paths=paths)
                execution_analyzer = Execution(execution_inputs, execution_layout, mappings.get_mapping, paths)
                execution_result = execution_analyzer.run(processes)
                apply_stage(processes, execution_result)
                execution_scope, execution_files = execution_result['scope'], execution_result['files']
            execution_done = time.perf_counter()
            build_file_mappings = _components['process_files'].build_file_mappings
            mapping_reader = (memory_analyzer.snapshot() if memory_analyzer else mappings.snapshot() if execution else
                MappingSnapshot({}, {}, paths, ()))
            file_mappings, file_mapping_scope = (build_file_mappings(file_inputs, mapping_reader, processes,
                [pending_files, execution_files], node_scope=bool(memory_context))
                if feature not in ('identity', 'network', 'pending') else ({}, {'enabled': False}))
            if activity_analyzer:
                apply_stage(processes, link_call_memory(processes, mapping_reader))
            file_mapping_scope['enabled'] = bool(memory_context or execution)
            mappings_done = time.perf_counter()
            content_result = recover_contents(reader, isf, cache, processes,
                [file_mappings.get('files', {}), pending_files, execution_files], max_content_bytes,
                max_total_content_bytes, max_content_nodes, content_groups) if contents else None
            content_scope = None
            if contents:
                records = [record for group in ('file_cache', 'sockets', 'pipes') for record in content_result.get(group, {}).values()]
                records += [record for group in content_result.get('user_buffers', {}).values() for record in group.values()]
                incomplete = sum(bool(record.get('errors') or record.get('byte_limit_reached') or
                    record.get('complete_file_bytes') is False or record.get('status') == 'partial') for record in records)
                content_scope = {'enabled': True, **content_result['limits'], 'records': len(records),
                                 'incomplete_records': incomplete, 'status': 'partial' if incomplete else 'read_in_source_scope'}
            finished = time.perf_counter()
            if identity.file_identity(dump) != before:
                raise AnalysisError('Input dump changed during analysis')
            for pid in missing:
                processes[str(pid)] = {'host_pid': pid, 'target': True, 'status': 'not_found_in_task_walk',
                                       'manifest_inputs': targets.get(pid, [])}
            errors = fd_owners.errors
            partial = bool(missing or rejected or truncated or errors or (need_fd and not fd_owners.owner_index_complete) or
                           (content_scope and content_scope['status'] == 'partial') or
                           process_result['status'] != 'complete' or any(p['status'] == 'partial' for p in processes.values()) or
                           any(p.get('activity', {}).get('status') == 'partial' for p in processes.values()) or
                           memory_scope.get('status') == 'partial' or
                           pending_scope.get('status') == 'partial' or
                           execution_scope.get('status') == 'partial' or
                           file_mapping_scope.get('status') == 'partial' or
                           any(v['errors'] for v in resources.files.values()) or
                           any(v['errors'] for v in network.sockets.values()) or
                           (conntrack and connections.conntrack['status'] != 'complete_in_hash'))
            return {'schema_version': 1, 'status': 'partial' if partial else 'analyzed_in_supported_scope',
                    **({'analysis_feature': feature} if feature != 'all' else {}),
                    **({'contents': content_result} if contents else {}),
                    'processes': dict(sorted(processes.items(), key=lambda x: int(x[0]))),
                    'pending_file_index': pending_files,
                    'execution_file_index': execution_files,
                    'file_mapping_index': file_mappings,
                    'process_index': {str(pid): {**value, 'start_boottime_ns': catalog.evidence[pid].get('start_boottime_ns'),
                                                  'task_address': catalog.evidence[pid]['task_address']}
                                      for pid, value in catalog.identities.items()},
                    'input': {'kernel': before, 'kernel_manifest': str(adjacent) if adjacent and adjacent.name == 'manifest.json' else None,
                              'collection_record': str(adjacent) if adjacent and adjacent.name == 'collection.json' else None,
                              'poddump_manifests': sources, 'isf': str(isf), 'clock_ticks_per_second': clock_ticks,
                              'clock_ticks_source': 'argument',
                              'kernel_sha256_verified': payload_verified,
                              'capture': {'node': source.get('node'), 'boot_id': source.get('boot_id'),
                                          'sha256': metadata.get('lime_sha256'),
                                          'sha256_verified': payload_verified,
                                          'atomic': metadata.get('atomic', False),
                                          'start_ns': metadata.get('start_ns'), 'end_ns': metadata.get('end_ns'),
                                          'timebase': metadata.get('timebase'),
                                          'metadata_origin': metadata.get('metadata_origin', 'kernel_manifest')}},
                    'scope': {'target_pids': requested, 'missing_pids': missing, 'identity_rejected_pids': rejected,
                              'owner_index_complete': fd_owners.owner_index_complete,
                              'tasks': len(catalog.identities), 'threads': fd_owners.thread_count if need_fd else None,
                              'unique_fd_tables': len(fd_owners.tables) if need_fd else None,
                              'unique_files': len(resources.files) if need_fd or memory_context else None,
                              'unique_sockets': len(network.sockets) if need_network else None, 'expansion_depth': depth,
                              'max_processes': max_processes, 'expansion_truncated': truncated,
                              'conntrack': connections.conntrack,
                              'memory': memory_scope,
                              'pending_resources': pending_scope,
                              'execution': execution_scope,
                              'file_mappings': file_mapping_scope,
                              **({'contents': content_scope} if contents else {}),
                              'activity': {'enabled': activity, 'payload_prefix_limit': payload_bytes,
                                           'max_nodes_per_resource': max_activity_nodes,
                                           'pid_target_index_errors': activity_analyzer.pid_target_errors if activity_analyzer else [],
                                           'stats': activity_analyzer.stats if activity_analyzer else {}},
                              'resource_decode_errors': [v for v in resources.files.values() if v['errors']],
                              'socket_decode_errors': [v for v in network.sockets.values() if v['errors']]},
                
                    'errors': errors, 'owner_index_errors': {str(k): v for k, v in fd_owners.process_errors.items() if v},
                    'identity_errors': process_result['errors'], 'warnings': cache.warnings,
                    'stats': {'isf_cache_hit': base_cached and cached, 'bootstrap_cache_hit': bootstrap_cached,
                              'activity_isf_cache_hit': activity_cached,
                              'memory_isf_cache_hit': memory_cached,
                              'pending_isf_cache_hit': pending_cached,
                              'execution_isf_cache_hit': execution_cached,
                              'page_table_walks': reader.pt_walks, **memory.stats,
                              'seconds': {'setup_identity': identity_done - started,
                                          'owner_index': indexed - identity_done,
                                          'conntrack': conntrack_done - indexed,
                                          'relations': relations_done - conntrack_done,
                                          'pending_resources': pending_done - relations_done,
                                          'memory_context': memory_done - pending_done,
                                          'execution': execution_done - memory_done,
                                          'file_mappings': mappings_done - execution_done,
                                          **({'contents': finished - mappings_done} if contents else {}),
                                          'activity_in_relations': activity_analyzer.seconds if activity_analyzer else 0,
                                          'total': finished - started}}}
        finally:
            memory.close()
    return _Component(**locals())

_components['analysis_pipeline'] = _load_analysis_pipeline()


# ---- process_relations ----
def _load_process_relations():
    """Process-centred KernelDump analysis: public API and command line."""

    import argparse
    import json
    import struct
    import sys
    import tempfile
    from pathlib import Path
    AnalysisError = _components['process_identity'].AnalysisError; load_manifests = _components['process_identity'].load_manifests; match_manifest = _components['process_identity'].match_manifest; acquisition_metadata = _components['process_identity'].acquisition_metadata; MissingBytes = _components['process_identity'].MissingBytes
    analyze_dump = _components['analysis_pipeline'].analyze_dump
    RelationLayout = _components['kernel_io'].RelationLayout; Reader = _components['kernel_io'].Reader
    normalize_ip = _components['process_network'].normalize_ip; tuple_key = _components['process_network'].tuple_key; reverse_key = _components['process_network'].reverse_key; endpoint = _components['process_network'].endpoint; namespace_compatible = _components['process_network'].namespace_compatible
    build_data = _components['process_output'].build_data; resolve_pointer = _components['process_output'].resolve_pointer; resolve_file = _components['process_output'].resolve_file; resolve_call = _components['process_output'].resolve_call; resolve_fd = _components['process_output'].resolve_fd; resolve_resource = _components['process_output'].resolve_resource; resolve_thread = _components['process_output'].resolve_thread; resolve_fields = _components['process_output'].resolve_fields; resolve_resource_links = _components['process_output'].resolve_resource_links; resolve_contents = _components['process_output'].resolve_contents; content_spans = _components['process_output'].content_spans; socket_streams = _components['process_output'].socket_streams; find_memory_regions = _components['process_output'].find_memory_regions; render_tree = _components['process_output'].render_tree


    # ---- Command line ----


    FEATURES = ('all', 'identity', 'network', 'files', 'memory', 'activity', 'pending', 'execution')


    def _run_cli(argv=None, *, analyze, feature=None):
        parser = argparse.ArgumentParser(description=__doc__ if feature is None else f'KernelDump {feature} analysis only')
        if feature is None:
            parser.add_argument('--feature', choices=FEATURES, default='all', help='Run only this feature (default: all)')
        else:
            parser.set_defaults(feature=feature)
        parser.add_argument('-s', '--symbols', type=Path, required=True)
        parser.add_argument('-f', '--file', type=Path, required=True)
        parser.add_argument('-m', '--manifest', type=Path, nargs='+', help='PodDump manifest(s), or directory containing them')
        parser.add_argument('--pid', type=int, nargs='+', help='Host PID filter; with -m only verified manifest targets')
        parser.add_argument('-o', '--output', type=Path, help='JSON path (default stdout)')
        parser.add_argument('--tree', action='store_true', help='Print process relationship branches to stdout; -o still saves JSON')
        parser.add_argument('--raw', action='store_true', help='Full reader result including internal kernel evidence (schema 1)')
        parser.add_argument('--evidence-output', type=Path, help='Also save internal reader evidence for reproduction')
        parser.add_argument('--depth', type=int, default=0, help='Explicitly expand related process details (default 0: targets only; target relationships are always included)')
        parser.add_argument('--max-processes', type=int, default=10000)
        parser.add_argument('--max-fds', type=int, default=1_048_576)
        parser.add_argument('--clock-ticks', type=int, default=100)
        parser.add_argument('--no-paths', action='store_true', help='Skip display-only VFS paths')
        parser.add_argument('--no-conntrack', action='store_true')
        parser.add_argument('--no-activity', action='store_true', help='Skip thread waits and kernel data progress')
        parser.add_argument('--no-memory', action='store_true', help='Skip node mapping ownership and shared address-space analysis')
        parser.add_argument('--physical-sharing', action='store_true',
                            help='Additionally walk user page tables and compare all present physical pages (off by default)')
        parser.add_argument('--no-execution', action='store_true', help='Skip executable backing, retained mappings and established ptrace links')
        parser.add_argument('--no-pending', action='store_true', help='Skip queued SCM_RIGHTS and io_uring registered files')
        parser.add_argument('--max-pending-nodes', type=int, default=4096, help='Bound each queue and registered file table')
        parser.add_argument('--max-memory-pages', type=int, default=4_000_000, help='Global present mapping page budget (4KiB units)')
        parser.add_argument('--max-shared-ranges', type=int, default=20000, help='Shared mapping range limit per detailed PID')
        parser.add_argument('--max-activity-nodes', type=int, default=4096, help='Bound each activity list/tree/queue traversal')
        parser.add_argument('--no-contents', action='store_true', help='Skip file cache, socket/pipe queues and current IO buffer contents')
        parser.add_argument('--max-content-bytes', type=int, default=1024 * 1024, help='Attempted content bytes per resource (default 1 MiB)')
        parser.add_argument('--max-total-content-bytes', type=int, default=32 * 1024 * 1024, help='Shared attempted content byte budget (default 32 MiB)')
        parser.add_argument('--max-content-nodes', type=int, default=4096, help='Bound each content tree/queue walk')
        parser.add_argument('--no-cache', action='store_true')
        parser.add_argument('--cache-dir', type=Path, default=Path(tempfile.gettempdir()) / 'kkudrok_process_relations')
        parser.add_argument('--stats', action='store_true')
        args = parser.parse_args(argv)
        disabled = {'activity': args.no_activity, 'memory': args.no_memory,
                    'pending': args.no_pending, 'execution': args.no_execution}
        if disabled.get(args.feature):
            parser.error('Cannot disable the selected analysis feature')
        if args.physical_sharing and args.feature not in ('all', 'files', 'memory', 'activity'):
            parser.error('--physical-sharing requires a feature with memory analysis')
        if args.physical_sharing and args.no_memory:
            parser.error('--physical-sharing cannot be combined with --no-memory')
        if not 0 <= args.depth <= 16 or min(args.max_processes, args.max_fds, args.clock_ticks) <= 0:
            parser.error('Invalid depth/positive limit')
        if args.pid and any(p <= 0 for p in args.pid):
            parser.error('PIDs must be positive')
        if not 1 <= args.max_activity_nodes <= 1000000:
            parser.error('Invalid activity node limit')
        if min(args.max_memory_pages, args.max_shared_ranges) <= 0:
            parser.error('Memory page/range limits must be positive')
        if not 1 <= args.max_pending_nodes <= 1_000_000:
            parser.error('Invalid pending resource limit')
        if min(args.max_content_bytes, args.max_total_content_bytes, args.max_content_nodes) <= 0 or args.max_content_nodes > 1_000_000:
            parser.error('Invalid content byte/node limit')
        if not args.manifest and not args.pid:
            parser.error('Provide -m PodDump manifest(s) or --pid host PID(s)')
        if args.raw and args.evidence_output:
            parser.error('--raw and --evidence-output cannot be used together')
        if args.tree and args.raw:
            parser.error('--tree requires the normal JSON contract; cannot be combined with --raw')
        if args.output or args.evidence_output:
            inputs = {args.file.resolve(), (args.file.parent / 'manifest.json').resolve(),
                      (args.file.parent / 'collection.json').resolve()}
            if args.symbols.is_file():
                inputs.add(args.symbols.resolve())
            for path in args.manifest or []:
                inputs.update(p.resolve() for p in path.rglob('manifest.json')) if path.is_dir() else inputs.add(path.resolve())
            outputs = [path.resolve() for path in (args.output, args.evidence_output) if path]
            if len(outputs) != len(set(outputs)):
                parser.error('JSON and evidence outputs must have different paths')
            if any(path in inputs for path in outputs):
                parser.error('Output must not overwrite an input or acquisition record')
        try:
            selection = {'feature': args.feature} if args.feature != 'all' else {}
            result = analyze(args.file, args.symbols, args.manifest, args.pid,
                                  None if args.no_cache else args.cache_dir, args.clock_ticks,
                                  args.depth, args.max_processes, not args.no_paths, args.max_fds,
                                  not args.no_conntrack, not args.no_activity,
                                  0, args.max_activity_nodes, not args.no_memory,
                                  args.max_memory_pages, args.max_shared_ranges, not args.no_pending,
                                  args.max_pending_nodes, not args.no_execution, args.physical_sharing,
                                  not args.no_contents, args.max_content_bytes,
                                  args.max_total_content_bytes, args.max_content_nodes, **selection)
            displayed = result
            if not args.raw:
                build_data = _components['process_output'].build_data
                displayed = build_data(result)
                if args.evidence_output:
                    evidence = {'schema_version': 1, 'format': 'kernel_relations_evidence', 'analysis': result}
                    args.evidence_output.parent.mkdir(parents=True, exist_ok=True)
                    args.evidence_output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            encoded = json.dumps(displayed, ensure_ascii=args.raw, indent=2) + '\n'
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(encoded, encoding='utf-8')
            elif not args.tree:
                print(encoded, end='')
            if args.tree:
                render_tree = _components['process_output'].render_tree
                tree = render_tree(displayed)
                encoding = sys.stdout.encoding or 'utf-8'
                print(tree.encode(encoding, errors='backslashreplace').decode(encoding), end='')
            if args.stats:
                print(json.dumps({'stats': result['stats'], 'scope': {k: v for k, v in result['scope'].items()
                      if k not in ('conntrack', 'uncovered')}}), file=sys.stderr)
            return 2 if result['status'] == 'partial' else 0
        except (AnalysisError, OSError, ValueError, KeyError, struct.error) as exc:
            print(f'ERROR: {exc}', file=sys.stderr)
            return 1


    # ---- Public API ----
    def main(argv=None, *, feature=None):
        return _run_cli(argv, analyze=analyze_dump, feature=feature)
    return _Component(**locals())

_components['process_relations'] = _load_process_relations()


# Public reader API and the single command-line entry point.
analyze_dump = _components['process_relations'].analyze_dump
load_manifests = _components['process_relations'].load_manifests
build_data = _components['process_output'].build_data
resolve_pointer = _components['process_output'].resolve_pointer
resolve_file = _components['process_output'].resolve_file
resolve_contents = _components['process_output'].resolve_contents
content_spans = _components['process_output'].content_spans
socket_streams = _components['process_output'].socket_streams
resolve_call = _components['process_output'].resolve_call
resolve_fd = _components['process_output'].resolve_fd
resolve_resource = _components['process_output'].resolve_resource
resolve_thread = _components['process_output'].resolve_thread
resolve_fields = _components['process_output'].resolve_fields
resolve_resource_links = _components['process_output'].resolve_resource_links
find_memory_regions = _components['process_output'].find_memory_regions
render_tree = _components['process_output'].render_tree
main = _components['process_relations'].main

if __name__ == '__main__':
    raise SystemExit(main())
