"""Detect In-Memory Code Tampering (PageAnon on File-Backed Executable VMA).

Reports anonymous pages and writable mappings in file-backed executable VMAs.
These are investigation candidates, not proof of an attack or a byte difference
from the original file. Missing pages are reported as incomplete analysis.
Extracts physical memory content previews from modified code pages.
"""
from __future__ import annotations
import argparse
import json
import struct
import hashlib
import sys
from pathlib import Path

from kernel_analyzer.relations import kernel_io as kio
from kernel_analyzer.relations.kernel_io import (
    AnalysisError,
    KernelReader,
    Layout,
    RelationLayout,
    SparseLime,
    bootstrap,
    file_identity,
    Cache,
    Reader
)
from kernel_analyzer.relations.memory_context import walk_vmas
from kernel_analyzer.web_checks.shared import (PATH_FIELDS, FD_FIELDS, merge_fields, cache_page,
                             open_capture, source_metadata, path_name, Issues, find_task)
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

PAGE_SIZE = 4096
PAGE_MAPPING_ANON = 1
VM_EXEC = 0x00000004
VM_WRITE = 0x00000002

TAMPER_FIELDS = {
    'task_struct': 'comm pid tgid mm tasks',
    'mm_struct': 'pgd mm_mt.ma_root map_count exe_file',
    'vm_area_struct': 'vm_mm vm_start vm_end vm_flags vm_file vm_pgoff',
    'maple_node': 'parent slot mr64.slot mr64.pivot mr64.meta.end ma64.slot ma64.pivot ma64.meta.end',
    'file': 'f_path f_inode',
    'path': 'mnt dentry',
    'dentry': 'd_parent d_name.len d_name.name',
    'page': 'flags mapping compound_head',
}

TAMPER_SYMBOLS = ('vmemmap_base', 'init_task', '_end', 'init_top_pgt',
                  'init_level4_pgt', 'swapper_pg_dir', '__pgtable_l5_enabled', 'pgtable_l5_enabled')
TAMPER_FIELDS=merge_fields(TAMPER_FIELDS,PATH_FIELDS,FD_FIELDS,CONTENT_FIELDS)


def resolve_dentry_path(reader: Reader, path_addr: int) -> str | None:
    try:
        dentry = reader.value(path_addr, 'path', 'dentry')
        parts = []
        visited = set()
        name = ''
        for _ in range(64):
            if not dentry or dentry in visited:
                break
            visited.add(dentry)
            parent = reader.value(dentry, 'dentry', 'd_parent')
            name_len = reader.value(dentry, 'dentry', 'd_name.len')
            name_ptr = reader.value(dentry, 'dentry', 'd_name.name')
            if 0 < name_len < 256:
                name_bytes = reader.read(name_ptr, name_len)
                name = name_bytes.decode('utf-8', 'replace')
                if name != '/':
                    parts.append(name)
            if parent == dentry:
                if not parts and name:
                    parts.append(name)
                break
            dentry = parent
        return '/' + '/'.join(reversed(parts)) if parts and parts[0].startswith('/') else '/'.join(reversed(parts)) if parts else '/'
    except Exception:
        return None


def walk_page_table(reader: Reader, pgd_phys: int, va: int, levels: int = 4):
    """Return raw leaf entry, actual 4KiB PFN, large flag, effective writable.
    Missing dump bytes raise; non-present entries are a separate outcome.
    """
    if levels not in (4, 5):
        raise AnalysisError('Unsupported page-table depth')
    table, writable = pgd_phys, True
    for level in range(levels, 0, -1):
        shift = 12 + (level - 1) * 9
        entry = struct.unpack('<Q', reader.memory.read(table + ((va >> shift) & 511) * 8, 8))[0]
        if not entry & 1:
            return None, None, False, False
        if not entry & 4:
            raise AnalysisError('Supervisor entry in user page table')
        writable = writable and bool(entry & 2)
        if level == 1 or (level in (2, 3) and entry & 128):
            mask = (1 << shift) - 1
            physical = (entry & 0x000ffffffffff000 & ~mask) + (va & mask)
            return entry, physical >> 12, level != 1, writable
        if entry & 128:
            raise AnalysisError('Invalid upper-level large-page flag')
        table = entry & 0x000ffffffffff000
    raise AnalysisError('No leaf page-table entry')


class CodeTamperingDetector:
    def __init__(self, reader: Reader, layout: Layout):
        self.r = reader
        self.k = reader.base
        self.l = layout
        self.vmemmap_base = self.r.uint(layout.symbols['vmemmap_base'] + self.k.slide)
        self.page_size = layout.sizes['page']
        layout.field('page', 'mapping')
        layout.field('page', 'flags')

    def analyze_process(self, task_addr: int, pid: int) -> dict:
        comm = self.r.bytes_field(task_addr, 'task_struct', 'comm').split(b'\0', 1)[0].decode('utf-8', 'replace')
        mm = self.r.value(task_addr, 'task_struct', 'mm')
        if not mm:
            return {'pid': pid, 'comm': comm, 'task_address': hex(task_addr),
                    'status': 'no_mm', 'tampered_regions': [], 'summary': 'Kernel thread (no mm)',
                    'analysis_complete': True, 'error_count': 0, 'errors': [],
                    'scanned_executable_vmas': 0, 'total_scanned_pages': 0}

        pgd_virt = self.r.value(mm, 'mm_struct', 'pgd')
        pgd_phys = self.r.physical(pgd_virt)
        meta = {'vmas': [], 'errors': [], 'error_count': 0}
        errors = []
        error_count = 0
        def error(stage, exc, *args, **context):
            nonlocal error_count
            error_count += 1
            if len(errors) < 32:
                errors.append({'stage': stage, 'error': str(exc), **context})
        try:
            vmas = walk_vmas(self.r, self.l, self.r.value, error, 4096, mm, meta)
        except AnalysisError as exc:
            error('vma_walk', exc)
            vmas = meta['vmas']

        tampered_regions = []
        scanned_executable_vmas = 0
        total_scanned_pages = 0
        nonpresent_pages = 0
        compared_pages = 0

        for vma in vmas:
            flags = vma['flags']
            is_exec = bool(flags & VM_EXEC)
            vm_file = vma['file']
            if not (is_exec and vm_file):
                continue

            scanned_executable_vmas += 1
            start = vma['start']
            end = vma['end']
            pgoff = vma['file_page_offset']
            try:
                file_path=path_name(self.r,self.l,vm_file+self.l.off('file','f_path'))
            except AnalysisError as exc:
                file_path=None;error('file_path',exc,file_address=hex(vm_file))
            vma_writable = bool(flags & VM_WRITE)

            anomalous_pages = []
            va = start
            while va < end:
                if total_scanned_pages >= 262144:
                    error('page_limit', 'Executable mapping page limit reached')
                    break
                total_scanned_pages += 1
                try:
                    pte, pfn, is_large, is_writable = walk_page_table(self.r, pgd_phys, va, levels=self.r.levels)
                except AnalysisError as exc:
                    error('page_table', exc, virtual_address=hex(va))
                    va += PAGE_SIZE
                    continue
                if pte is None:
                    nonpresent_pages += 1
                if pte is not None and pfn is not None:
                    page_addr = self.vmemmap_base + pfn * self.page_size
                    try:
                        flags_val = self.r.value(page_addr, 'page', 'flags')
                        head_addr = page_addr
                        if self.l.has('page', 'compound_head'):
                            head = self.r.value(page_addr, 'page', 'compound_head')
                            if head & 1:
                                head_addr = head - 1
                        mapping_val = self.r.value(head_addr, 'page', 'mapping')
                        is_anon = bool(mapping_val & PAGE_MAPPING_ANON)

                        if is_anon or is_writable:
                            offset_in_file = pgoff * PAGE_SIZE + (va - start)
                            # Read in-memory bytes of the modified page
                            preview_hex, preview_ascii = '', ''
                            preview_status = 'collected'
                            try:
                                raw_bytes = self.r.memory.read(pfn * PAGE_SIZE, min(64, PAGE_SIZE))
                                preview_hex = raw_bytes.hex()
                                preview_ascii = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw_bytes)
                            except AnalysisError as exc:
                                preview_status = 'not_collected_or_unreadable'
                                error('code_bytes', exc, virtual_address=hex(va), physical_address=hex(pfn * PAGE_SIZE))

                            anomalous_pages.append({
                                'virtual_address': hex(va),
                                'pfn': hex(pfn),
                                'pte': hex(pte),
                                'pte_writable': is_writable,
                                'page_mapping': hex(mapping_val),
                                'is_anonymous_copy_on_write': is_anon,
                                'is_large_page': is_large,
                                'page_flags': hex(flags_val),
                                'offset_in_file': hex(offset_in_file),
                                'code_preview_hex': preview_hex,
                                'code_preview_status': preview_status,
                                'code_preview_ascii': preview_ascii
                            })
                            page_result=anomalous_pages[-1]
                            page_result['virtual_end']=hex(va+PAGE_SIZE)
                            page_result['physical_address']=hex(pfn*PAGE_SIZE)
                            page_result['candidate_reasons']=(['anonymous_cow'] if is_anon else [])+(['effective_writable'] if is_writable else [])
                            page_result['comparison']={'status':'unavailable','baseline':'captured_resident_page_cache','attack_proven':False}
                            try:
                                if compared_pages>=256:raise AnalysisError('Comparison page limit reached')
                                compared_pages+=1
                                memory_bytes=self.r.memory.read(pfn*PAGE_SIZE,PAGE_SIZE)
                                start_in_dump,_,where=self.r.memory.locate(pfn*PAGE_SIZE)
                                page_result['memory_source']={'physical_address':hex(pfn*PAGE_SIZE),'dump_file_offset':where+pfn*PAGE_SIZE-start_in_dump,
                                                              'length':PAGE_SIZE,'sha256':hashlib.sha256(memory_bytes).hexdigest()}
                                inode=self.r.value(vm_file,'file','f_inode');mapping=self.r.value(vm_file,'file','f_mapping')
                                file_size=self.r.value(inode,'inode','i_size');valid=min(PAGE_SIZE,max(0,file_size-offset_in_file))
                                if not valid:raise AnalysisError('Candidate page is outside captured inode size')
                                baseline,provenance=cache_page(self.r,self.l,mapping,inode,offset_in_file//PAGE_SIZE)
                                changed=[i for i in range(valid) if memory_bytes[i]!=baseline[i]]
                                spans=[]
                                for position in changed:
                                    if spans and spans[-1]['end']==position:spans[-1]['end']+=1
                                    else:spans.append({'start':position,'end':position+1})
                                span_count=len(spans)
                                spans=spans[:64]
                                for span in spans:
                                    span.update(virtual_start=hex(va+span['start']),virtual_end=hex(va+span['end']),file_offset=offset_in_file+span['start'],
                                                memory_hex=memory_bytes[span['start']:span['end']].hex(),cache_hex=baseline[span['start']:span['end']].hex())
                                page_result['comparison']={'status':'different_from_captured_cache' if changed else 'same_as_captured_cache','compared_bytes':valid,
                                    'changed_bytes':len(changed),'changed_ranges':spans,'changed_range_count':span_count,'omitted_changed_ranges':max(0,span_count-64),'cache_source':provenance,'attack_proven':False,
                                    'limitation':'The captured cache is current memory, not a trusted original executable; writes and relocations may be legitimate.'}
                            except AnalysisError as exc:
                                page_result['comparison']['error']=str(exc)
                                error('page_comparison',exc,virtual_address=hex(va))
                    except AnalysisError as exc:
                        error('page_metadata', exc, virtual_address=hex(va), page_address=hex(page_addr))
                va += PAGE_SIZE

            if anomalous_pages or vma_writable:
                tampered_regions.append({
                    'vma_start': hex(start),
                    'vma_end': hex(end),
                    'file_path': file_path,
                    'file_address': hex(vm_file),
                    'vma_writable_wx_violation': vma_writable,
                    'anomalous_pages_count': len(anomalous_pages),
                    'anomalous_pages': anomalous_pages
                })

        verdict = ('CANDIDATES_FOUND' if tampered_regions else
                   'INCOMPLETE' if error_count else 'NO_CANDIDATE_OBSERVED')
        return {
            'pid': pid,
            'comm': comm,
            'task_address': hex(task_addr),
            'status': verdict,
            'analysis_complete': error_count == 0,
            'error_count': error_count,
            'errors': errors,
            'nonpresent_pages': nonpresent_pages,
            'scope': 'Present pages in file-backed executable VMAs; nonpresent pages have no recoverable resident content in this walk.',
            'interpretation': 'Anonymous copies and writable executable mappings are candidates. Compare captured bytes with the matching original file to establish a byte change; attack intent is not established here.',
            'scanned_executable_vmas': scanned_executable_vmas,
            'total_scanned_pages': total_scanned_pages,
            'compared_candidate_pages':compared_pages,
            'different_from_cache_pages':sum(p.get('comparison',{}).get('status')=='different_from_captured_cache' for region in tampered_regions for p in region['anomalous_pages']),
            'tampered_regions_count': len(tampered_regions),
            'tampered_regions': tampered_regions
        }


def find_task_by_pid(kernel: KernelReader, base_layout: Layout, target_pid: int) -> int | None:
    head = kernel.head
    tasks_off = base_layout.off('task_struct', 'tasks')
    pid_off = base_layout.off('task_struct', 'pid')
    curr = kernel.unpack(head, kio.PAIR)[0]
    seen = set()
    while curr != head and curr not in seen and len(seen) < 10000:
        seen.add(curr)
        task = curr - tasks_off
        try:
            pid = kernel.i32(task + pid_off)
            if pid == target_pid:
                return task
        except Exception:
            pass
        curr = kernel.unpack(curr, kio.PAIR)[0]
    return None


def main():
    parser = argparse.ArgumentParser(description="Detect in-memory code tampering (PageAnon on file-backed executable VMA)")
    parser.add_argument('-f', '--dump', required=True, help="Path to LiME memory dump")
    parser.add_argument('-s', '--symbols', required=True, help="Path to ISF JSON symbols file")
    parser.add_argument('-p', '--pid', type=int, required=True, help="Target process PID")
    parser.add_argument('--json', action='store_true', help="Output pure JSON format")
    args = parser.parse_args()

    dump_path = Path(args.dump).resolve()
    isf_path = Path(args.symbols).resolve()

    cache = Cache(None)
    base_layout, _ = Layout.load(isf_path, cache)

    with open(isf_path, 'r', encoding='utf-8') as f:
        raw_isf = json.load(f)
    layout = RelationLayout.compile(raw_isf, TAMPER_FIELDS, TAMPER_SYMBOLS)

    lime = SparseLime(dump_path)
    kernel, _ = bootstrap(lime, base_layout, cache, {
        'dump': file_identity(dump_path),
        'isf': file_identity(isf_path)
    })
    reader = Reader(kernel, layout)

    task_addr = find_task_by_pid(kernel, base_layout, args.pid)
    if not task_addr:
        print(f"[-] PID {args.pid} not found in kernel task list", file=sys.stderr)
        sys.exit(1)

    detector = CodeTamperingDetector(reader, layout)
    result = detector.analyze_process(task_addr, args.pid)
    result['source']=source_metadata(dump_path,isf_path,reader,__file__)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"=== Code Tampering Analysis: PID {result['pid']} ({result['comm']}) ===")
        print(f"Task Address: {result['task_address']}")
        print(f"Status: {result['status']}")
        print(f"Scanned Executable VMAs: {result['scanned_executable_vmas']}, Pages: {result['total_scanned_pages']}")
        if result['tampered_regions']:
            print(f"[!] Executable Regions Requiring Review: {len(result['tampered_regions'])}")
            for r in result['tampered_regions']:
                wx = " [W^X VIOLATION]" if r['vma_writable_wx_violation'] else ""
                print(f"  - VMA {r['vma_start']} - {r['vma_end']}{wx} | File: {r['file_path']}")
                print(f"    Candidate Pages: {r['anomalous_pages_count']}")
                for p in r['anomalous_pages'][:5]:
                    print(f"      VA: {p['virtual_address']} -> PFN: {p['pfn']}, COW Anon: {p['is_anonymous_copy_on_write']}, Writable: {p['pte_writable']}")
                    if p['code_preview_ascii']:
                        print(f"      Code Preview: {p['code_preview_ascii'][:40]}")
        elif result['analysis_complete']:
            print("No candidate observed in inspected resident file-backed executable pages.")
        if not result['analysis_complete']:
            print(f"Incomplete analysis: {result['error_count']} read/coverage errors. See JSON errors.")
    lime.close()
    return 0 if result['analysis_complete'] else 2


if __name__ == '__main__':
    sys.exit(main())
