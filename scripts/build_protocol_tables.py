"""Build offline tables from RFC 7541 and a pinned Kubernetes CRI api.proto."""
import hashlib
import json
from pathlib import Path
import re
import sys


def generate(rfc_path, proto_path, output):
    rfc = Path(rfc_path).read_bytes()
    proto = Path(proto_path).read_bytes()
    text = rfc.decode()
    huffman = {}
    for line in text.splitlines():
        m = re.search(r'\(\s*(\d+)\)\s+\|[01|]+\s+([0-9a-f]+)\s+\[\s*(\d+)\]', line)
        if m:
            huffman[int(m[1])] = [int(m[2], 16), int(m[3])]
    if set(huffman) != set(range(257)):
        raise ValueError('RFC Huffman table incomplete')
    static = {}
    for line in text.splitlines():
        m = re.match(r'\s*\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|', line)
        if m and 1 <= int(m[1]) <= 61 and re.fullmatch(r':?[a-z][a-z-]*', m[2].strip()):
            static.setdefault(int(m[1]), [m[2].strip(), m[3].strip()])
    if set(static) != set(range(1, 62)):
        raise ValueError('RFC static table incomplete')
    source = re.sub(r'/\*.*?\*/|//[^\n]*', '', proto.decode(), flags=re.S)
    messages = {}
    enums = {}
    declarations = []
    for match in re.finditer(r'\b(message|enum)\s+(\w+)\s*\{', source):
        depth, at = 1, match.end()
        while depth and at < len(source):
            depth += (source[at] == '{') - (source[at] == '}')
            at += 1
        parent = next((d for d in reversed(declarations) if d['start'] < match.start() < d['end']), None)
        name = (parent['name'] + '.' if parent else '') + match[2]
        declarations.append({'name': name, 'start': match.start(), 'end': at})
        if match[1] == 'enum':
            values = {}
            for item in re.finditer(r'\b(\w+)\s*=\s*(-?\d+)\s*(?:\[[^\]]*\])?\s*;', source[match.end():at-1]):
                values.setdefault(item[2], []).append(item[1])
            enums[name] = values
    # Fields inside nested declarations are not attributed to their parent.
    for match in re.finditer(r'\bmessage\s+(\w+)\s*\{', source):
        start, depth, at = match.end(), 1, match.end()
        while depth and at < len(source):
            depth += (source[at] == '{') - (source[at] == '}')
            at += 1
        body = source[start:at-1]
        body = re.sub(r'\b(?:message|enum)\s+\w+\s*\{[^{}]*\}', '', body)
        fields = {}
        for field in re.finditer(r'\b(repeated\s+)?(map\s*<\s*\w+\s*,\s*[\w.]+\s*>|[\w.]+)\s+(\w+)\s*=\s*(\d+)', body):
            fields[field[4]] = {'name': field[3], 'type': re.sub(r'\s+', '', field[2]),
                                'repeated': bool(field[1])}
        messages[match[1]] = fields
    for name, fields in messages.items():
        for field in fields.values():
            if name + '.' + field['type'] in enums:
                field['type'] = name + '.' + field['type']
    methods = {m[1]: {'request': m[2], 'response': m[3]}
               for m in re.finditer(r'\brpc\s+(\w+)\s*\(\s*(\w+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?(\w+)\s*\)', source)}
    for match in re.finditer(r'\bservice\s+(\w+)\s*\{', source):
        start, depth, at = match.end(), 1, match.end()
        while depth and at < len(source):
            depth += (source[at] == '{') - (source[at] == '}')
            at += 1
        for name in re.findall(r'\brpc\s+(\w+)', source[start:at-1]):
            methods[name]['service'] = 'runtime.v1.' + match[1]
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    common = {'rfc7541_sha256': hashlib.sha256(rfc).hexdigest(),
              'cri_proto_sha256': hashlib.sha256(proto).hexdigest(),
              'cri_source': 'https://raw.githubusercontent.com/kubernetes/cri-api/v0.34.0/pkg/apis/runtime/v1/api.proto'}
    for name, value in [('hpack_tables.json', {'source': 'RFC 7541 Appendix A/B',
                'sha256': common['rfc7541_sha256'], 'static': [static[i] for i in range(1,62)],
                'huffman': [huffman[i] for i in range(257)]}),
                        ('cri_schema.json', {**common, 'package': 'runtime.v1',
                                             'messages': messages, 'methods': methods, 'enums': enums})]:
        (output/name).write_text(json.dumps(value, indent=2)+'\n', encoding='utf-8')


if __name__ == '__main__':
    generate(*sys.argv[1:])
