"""Extract only explicit scalar accessors from pinned Linux Netfilter sources.

Input policies alone do not describe reply layouts. Conflicting accessors stay
unresolved; every accepted mapping retains its file hash and accessor evidence.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

def generate(root, output):
    root = Path(root)
    candidates, hashes = {}, {}
    for path in sorted((root/'net/netfilter').glob('*.c')):
        text = path.read_text(encoding='utf-8')
        rel = path.relative_to(root).as_posix()
        hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        patterns = [r'nla_get_(\w+)\(\s*\w+\[([A-Z][A-Z0-9_]+)\]\s*\)',
                    r'nla_put_(\w+)\(\s*\w+\s*,\s*([A-Z][A-Z0-9_]+)\s*,']
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                accessor, attr = match.groups()
                if not re.fullmatch(r'(?:[us](?:8|16|32|64)|be(?:16|32|64)|string|flag|u64_64bit)', accessor): continue
                kind = accessor.replace('be', 'u').replace('_64bit', '')
                order = 'big-endian' if accessor.startswith('be') else 'little-endian'
                # A native accessor wrapped in a byte swap still carries network
                # order on the wire (nft_osf_dump is one such implementation).
                if not accessor.startswith('be') and kind in ('u16','u32','u64'):
                    before=text[max(0,match.start()-40):match.start()]
                    after=text[match.end():match.end()+80]
                    swap=r'(?:ntohl|htonl|ntohs|htons|be64_to_cpu|cpu_to_be64)\s*\('
                    if (match.group(0).startswith('nla_get_') and re.search(swap+r'\s*$',before)) or (match.group(0).startswith('nla_put_') and re.match(r'\s*'+swap,after)):
                        order='big-endian'
                candidates.setdefault(attr, []).append({'type':kind, 'byte-order':order,
                    'source':rel, 'line':text.count('\n',0,match.start())+1, 'accessor':accessor})
    attributes, conflicts = {}, {}
    for attr, evidence in candidates.items():
        choices = {(r['type'], r['byte-order']) for r in evidence}
        if len(choices) == 1:
            kind, order = next(iter(choices))
            attributes[attr] = {'type':kind, 'byte-order':order, 'evidence':evidence}
        else: conflicts[attr] = evidence
    result = {'source':'https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.tar.xz',
              'source_sha256':hashes,'attributes':attributes,'conflicts':conflicts}
    Path(output).write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('explicit scalar mappings',len(attributes),'conflicts',len(conflicts))

if __name__ == '__main__': generate(*sys.argv[1:])
