from __future__ import annotations
from collections import defaultdict
import re

from kernel_analyzer.network.text import decode_text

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
        elif response and (status_code in (204, 304) or 100 <= status_code < 200):
            # These statuses end at the header boundary. A 304 Content-Length
            # describes the selected representation, not a captured response body.
            length = 0
        elif 'transfer-encoding' in fields:
            row['status'] = 'ambiguous_framing' if 'content-length' in fields else 'transfer_encoding_not_decoded'
        elif 'content-length' in fields:
            values = [v.strip() for field in fields['content-length'] for v in field.split(',')]
            if not values or any(not re.fullmatch('[0-9]{1,16}', v) for v in values) or len({int(v) for v in values}) != 1:
                row['status'] = 'ambiguous_framing'
            else:
                length = int(values[0])
        elif not response:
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
