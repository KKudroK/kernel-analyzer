"""Recover bounded executable memfd functions from captured ELF metadata and pages."""
import hashlib
import io
import os
from pathlib import Path
import struct
import sys

for _candidate in [
    os.environ.get('KERNEL_ANALYZER_VENDOR'),
    str(Path(__file__).resolve().parent.parent / 'vendor'),
    r'D:\BoB\Project\KKudroK\experiments\kernel_web_preview_20261104\vendor',
]:
    if _candidate and Path(_candidate).is_dir() and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    import capstone
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    from elftools.common.exceptions import ELFError
    HAS_CAPSTONE_ELFTOOLS = True
except ImportError:
    capstone = None
    ELFFile = None
    SymbolTableSection = None
    HAS_CAPSTONE_ELFTOOLS = False

    class ELFError(ValueError):
        pass


def _stdlib_elf_functions(raw: bytes):
    if len(raw) < 64 or raw[:4] != b'\x7fELF' or raw[4] != 2 or raw[5] != 1:
        raise ValueError('Only captured little-endian x86-64 ELF code is supported')
    e_machine, _e_version, _e_entry, _e_phoff, e_shoff, _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        '<HIQQQIHHHHHH', raw, 18
    )
    if e_machine != 62:
        raise ValueError('Only captured little-endian x86-64 ELF code is supported')
    if e_shnum > 512 or e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(raw):
        raise ValueError('Invalid ELF section table')
    sections = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = struct.unpack_from(
            '<IIQQQQIIQQ', raw, off
        )
        sections.append({
            'sh_name': sh_name, 'sh_type': sh_type, 'sh_flags': sh_flags,
            'sh_addr': sh_addr, 'sh_offset': sh_offset, 'sh_size': sh_size,
            'sh_link': sh_link, 'sh_entsize': sh_entsize, 'name': '',
        })
    if 0 <= e_shstrndx < len(sections):
        shstr = sections[e_shstrndx]
        s_tab = raw[shstr['sh_offset']:shstr['sh_offset'] + shstr['sh_size']]
        for sec in sections:
            if sec['sh_name'] < len(s_tab):
                sec['name'] = s_tab[sec['sh_name']:].split(b'\0', 1)[0].decode('utf-8', 'replace')
    functions = {}
    for sec in sections:
        if sec['sh_type'] not in (2, 11) or sec['sh_entsize'] < 24:
            continue
        count = sec['sh_size'] // sec['sh_entsize']
        if count > 16384 or sec['sh_offset'] + sec['sh_size'] > len(raw):
            raise ValueError('ELF symbol limit reached')
        strtab = b''
        if 0 <= sec['sh_link'] < len(sections):
            lsec = sections[sec['sh_link']]
            strtab = raw[lsec['sh_offset']:lsec['sh_offset'] + lsec['sh_size']]
        for i in range(count):
            soff = sec['sh_offset'] + i * sec['sh_entsize']
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', raw, soff)
            if (st_info & 0xF) != 2 or not (0 < st_shndx < len(sections)) or not st_size:
                continue
            target = sections[st_shndx]
            if not (target['sh_flags'] & 4):
                continue
            offset = target['sh_offset'] + st_value - target['sh_addr']
            if not (0 <= offset < len(raw)) or not (0 < st_size <= len(raw) - offset):
                raise ValueError('ELF function lies outside captured file bytes')
            sym_name = strtab[st_name:].split(b'\0', 1)[0].decode('utf-8', 'replace') if st_name < len(strtab) else f'sub_{offset:x}'
            functions[(offset, st_size)] = {
                'name': sym_name, 'file_offset': offset,
                'declared_size': st_size, 'section': target['name'],
            }
    return list(functions.values())


def elf_functions(raw):
    if not HAS_CAPSTONE_ELFTOOLS:
        return _stdlib_elf_functions(raw)
    elf = ELFFile(io.BytesIO(raw))
    if elf.elfclass != 64 or not elf.little_endian or elf['e_machine'] != 'EM_X86_64':
        raise ValueError('Only captured little-endian x86-64 ELF code is supported')
    if elf.num_sections() > 512:
        raise ValueError('ELF section limit reached')
    functions = {}
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        if section.num_symbols() > 16384:
            raise ValueError('ELF symbol limit reached')
        for symbol in section.iter_symbols():
            index = symbol['st_shndx']
            if symbol['st_info']['type'] != 'STT_FUNC' or not isinstance(index, int):
                continue
            target = elf.get_section(index)
            if not target['sh_flags'] & 4 or not symbol['st_size']:
                continue
            offset = target['sh_offset'] + symbol['st_value'] - target['sh_addr']
            size = symbol['st_size']
            if not 0 <= offset < len(raw) or not 0 < size <= len(raw)-offset:
                raise ValueError('ELF function lies outside captured file bytes')
            functions[(offset, size)] = {'name':symbol.name, 'file_offset':offset,
                                        'declared_size':size, 'section':target.name}
    return list(functions.values())


def _fallback_disasm(raw: bytes, base_addr: int):
    pos = 0
    out = []
    while pos < len(raw):
        addr = base_addr + pos
        if raw[pos:pos + 2] == b'\x0f\x05':
            out.append({'address': hex(addr), 'size': 2, 'bytes_hex': '0f05', 'mnemonic': 'syscall', 'operands': ''})
            pos += 2
        elif raw[pos] == 0xC3:
            out.append({'address': hex(addr), 'size': 1, 'bytes_hex': 'c3', 'mnemonic': 'ret', 'operands': ''})
            pos += 1
        elif raw[pos] == 0x55:
            out.append({'address': hex(addr), 'size': 1, 'bytes_hex': '55', 'mnemonic': 'push', 'operands': 'rbp'})
            pos += 1
        elif raw[pos:pos + 3] == b'\x48\x89\xe5':
            out.append({'address': hex(addr), 'size': 3, 'bytes_hex': '4889e5', 'mnemonic': 'mov', 'operands': 'rbp, rsp'})
            pos += 3
        else:
            b = raw[pos:pos + 1]
            out.append({'address': hex(addr), 'size': 1, 'bytes_hex': b.hex(), 'mnemonic': 'db', 'operands': f'0x{b[0]:02x}'})
            pos += 1
    return out


def read_mapping(reader, layout, mm, address, size):
    from kernel_analyzer.relations.kernel_io import FieldAccess, user_physical
    raw = bytearray()
    extents = []
    while len(raw) < size:
        point = address + len(raw)
        count = min(size-len(raw), 4096-(point % 4096))
        physical = user_physical(reader, FieldAccess(reader, layout), mm, point)
        chunk = reader.memory.read(physical, count)
        begin, _, offset = reader.memory.locate(physical)
        extents.append({'virtual_address':hex(point), 'physical_address':hex(physical),
                        'dump_file_offset':offset+physical-begin, 'length':count,
                        'sha256':hashlib.sha256(chunk).hexdigest()})
        raw.extend(chunk)
    return bytes(raw), extents


def inspect_memfd_code(reader, layout, processes, issues):
    from kernel_analyzer.forensics.shared import cache_page, fds, path_name, task_threads
    from kernel_analyzer.relations.kernel_io import AnalysisError
    from kernel_analyzer.relations.memory_context import walk_vmas
    objects = {}
    def identify(file):
        inode=reader.value(file,'file','f_inode')
        if not inode:
            return None
        sb=reader.value(inode,'inode','i_sb')
        if reader.value(sb,'super_block','s_magic') != 0x01021994:
            return None
        path=path_name(reader,layout,file+layout.off('file','f_path'))
        if not path or not path.lstrip('/').startswith('memfd:'):
            return None
        mapping=reader.value(file,'file','f_mapping')
        if not mapping or reader.value(mapping,'address_space','host') != inode:
            raise AnalysisError('memfd mapping/inode backlink mismatch')
        key=(inode,mapping)
        if key not in objects:
            objects[key]={'path':path,'inode_address':hex(inode),'mapping_address':hex(mapping),
                          'file_size':reader.value(inode,'inode','i_size'),'holders':[], 'mappings':[]}
        return key
    for process in processes:
        pid, task=process['pid'], int(process['task_address'],16)
        seen_files = set()
        for thread_addr, _tid in task_threads(reader, layout, task, pid, issues):
            try:
                files_ptr = reader.value(thread_addr, 'task_struct', 'files')
            except AnalysisError:
                files_ptr = None
            if not files_ptr or files_ptr in seen_files:
                continue
            seen_files.add(files_ptr)
            for fd, file in fds(reader,layout,thread_addr,issues):
                try:
                    key=identify(file)
                    if key:
                        mode=reader.value(file,'file','f_mode')
                        objects[key]['holders'].append({'pid':pid,'fd':fd,'file_address':hex(file),
                                                        'readable':bool(mode&1),'writable':bool(mode&2)})
                except AnalysisError as error:
                    issues.issue('memfd_fd',error,pid=pid,fd=fd)
        mm=reader.value(task,'task_struct','mm')
        if not mm:
            continue
        meta={'vmas':[],'errors':[],'error_count':0}
        def report(stage,error,*_): issues.issue('memfd_'+stage,error,pid=pid)
        try:
            for vma in walk_vmas(reader,layout,reader.value,report,4096,mm,meta):
                if not vma['file']:
                    continue
                try:
                    key=identify(vma['file'])
                    if not key:
                        continue
                    flags=vma['flags']
                    objects[key]['mappings'].append({'pid':pid,'task_address':process['task_address'],
                        'mm_address':hex(mm),'start':hex(vma['start']),'end':hex(vma['end']),
                        'file_offset':vma['file_page_offset']*4096,
                        'permissions':''.join(letter if flags&bit else '-' for bit,letter in [(1,'r'),(2,'w'),(4,'x')]),
                        'shared':bool(flags&8),'functions':[]})
                except AnalysisError as error:
                    issues.issue('memfd_mapping',error,pid=pid,virtual_address=hex(vma['start']))
        except AnalysisError as error:
            issues.issue('memfd_vmas',error,pid=pid)
    executable=[(key,obj) for key,obj in objects.items() if any('x' in m['permissions'] for m in obj['mappings'])]
    if len(executable)>16:
        issues.issue('memfd_code_limit','More than 16 executable memfd objects')
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64) if HAS_CAPSTONE_ELFTOOLS else None
    functions_read=0
    bytes_read=0
    budget_reported=False
    for (inode,mapping),obj in executable[:16]:
        obj['metadata_status']='unavailable'
        try:
            size=obj['file_size']
            if not 0<size<=65536:
                raise AnalysisError('Captured ELF file size exceeds 64 KiB metadata budget or is empty')
            pages=[];sources=[]
            for index in range((size+4095)//4096):
                raw,source=cache_page(reader,layout,mapping,inode,index)
                pages.append(raw);sources.append(source)
            image=b''.join(pages)[:size]
            functions=elf_functions(image)
            obj.update(metadata_status='collected',architecture='x86_64',file_sha256=hashlib.sha256(image).hexdigest(),
                       metadata_sources=sources,function_count=len(functions))
            for mapped in obj['mappings']:
                if 'x' not in mapped['permissions']:
                    continue
                begin,end=int(mapped['start'],16),int(mapped['end'],16)
                selected=[f for f in functions if mapped['file_offset']<=f['file_offset']<mapped['file_offset']+end-begin]
                mapped['function_count']=len(selected)
                for function in selected[:16]:
                    if functions_read>=64 or bytes_read>=32768:
                        mapped['code_budget_exceeded']=True
                        if not budget_reported:
                            issues.issue('memfd_code_budget','64 functions or 32 KiB case code budget reached')
                            budget_reported=True
                        break
                    address=begin+function['file_offset']-mapped['file_offset']
                    count=min(function['declared_size'],end-address,512,32768-bytes_read)
                    functions_read+=1
                    bytes_read+=count
                    item={**function,'virtual_start':hex(address),'virtual_end':hex(address+count),
                          'status':'unavailable','truncated':count<function['declared_size']}
                    mapped['functions'].append(item)
                    try:
                        raw,extents=read_mapping(reader,layout,int(mapped['mm_address'],16),address,count)
                        if decoder is not None:
                            instructions=[{'address':hex(ins.address),'size':ins.size,'bytes_hex':ins.bytes.hex(),
                                           'mnemonic':ins.mnemonic,'operands':ins.op_str} for ins in decoder.disasm(raw,address)]
                        else:
                            instructions=_fallback_disasm(raw,address)
                        item.update(status='collected',bytes_hex=raw.hex(),length=len(raw),extents=extents,
                                    sha256=hashlib.sha256(raw).hexdigest(),instructions=instructions,
                                    decoded_bytes=sum(i['size'] for i in instructions),
                                    cache_equals_memory=raw==image[function['file_offset']:function['file_offset']+count])
                    except AnalysisError as error:
                        item['error']=str(error);issues.issue('memfd_function_bytes',error,pid=mapped['pid'],address=hex(address))
        except (AnalysisError, ELFError, ValueError, KeyError, IndexError, TypeError) as error:
            obj['error']=str(error);issues.issue('memfd_elf',error,inode_address=hex(inode))
    return {'objects':[obj for _,obj in executable[:16]],
            'decoder':{'name':'capstone' if HAS_CAPSTONE_ELFTOOLS else 'stdlib_fallback','version':capstone.__version__ if HAS_CAPSTONE_ELFTOOLS else '1.0'},
            'scope':{'selected_processes_only':True,'file_metadata_limit':65536,'objects_limit':16,
                     'functions_per_mapping_limit':16,'bytes_per_function_limit':512,
                     'case_functions_limit':64,'case_code_bytes_limit':32768},
            'interpretation':'Captured ELF symbols describe function ranges; instructions are decoded from process mapping bytes, not an external binary. Execute permission alone does not prove execution.'}
