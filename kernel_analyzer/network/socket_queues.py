from __future__ import annotations
import hashlib
import ipaddress
from pathlib import Path
import re
import struct

from kernel_analyzer.common.capture import require
from kernel_analyzer.network.text import decode_text
from kernel_analyzer.common.provenance import digest

class Inspector:
    def __init__(self, backend, isf, output):
        self.b = backend
        self.types = isf['user_types']
        self.bases = isf['base_types']
        self.output = output
        self.layouts = {}
        self.buffers = {}
        self.unverified_references = {}

    def find(self, kind, member):
        cache_key = (kind, member)
        if cache_key in self.layouts:
            return self.layouts[cache_key]
        result = self.b.kernel.types.field(kind, member)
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
        row = {'name': name, 'head_address': hex(address), 'buffers': [],
               'unverified_buffers': [], 'errors': []}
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
                back = self.field('sk_buff', at, 'prev')
                if back != previous:
                    # The collector is non-atomic. Keep this bounded byte
                    # candidate, but never claim that the socket owns it.
                    key = self.buffer(at)
                    row['unverified_buffers'].append(key)
                    self.unverified_references.setdefault(key, []).append({
                        'queue': name, 'head_address': hex(address),
                        'forward_pointer': hex(at), 'expected_prev': hex(previous),
                        'observed_prev': hex(back),
                        'reason': 'queue_reverse_link_mismatch',
                        'backlink_evidence': self.evidence('sk_buff', at, 'prev')})
                    require(False, 'Queue reverse link mismatch')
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
            stack = [(root, 0)] if root else []
            visited = set()
            offset, _ = self.find('sk_buff', 'rbnode')
            while stack:
                node, parent = stack.pop()
                require(node not in visited and len(visited) < 4096,
                        'Cyclic/unbounded retransmission tree')
                visited.add(node)
                parent_color = self.field('rb_node', node, '__rb_parent_color')
                require(self.b.norm(parent_color & ~3) == self.b.norm(parent),
                        'Socket tree parent mismatch')
                row['buffers'].append(self.buffer(node - offset))
                for member in ('rb_left', 'rb_right'):
                    child = self.field('rb_node', node, member)
                    if child:
                        stack.append((child, node))
            row['status'] = 'empty' if not visited else 'traversed'
        except Exception as exc:
            row['status'] = 'partial'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return row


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
        chunks = []
        assembled = 0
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
                    require(self.buffers[child_key]['status'] == 'complete' and child_key in self.payloads,
                            'Child skb data is incomplete')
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
            if assembled and chunks:
                prefix = b''.join(chunks)
                require(len(prefix) == assembled, 'Recovered skb prefix length mismatch')
                self.payloads[key] = prefix
                row.update(status='partial_prefix', recovered_bytes=len(prefix),
                           sha256=hashlib.sha256(prefix).hexdigest(),
                           payload_scope='contiguous_start_of_skb_only')
        finally:
            self.visiting.remove(address)
        return key


TCP_STATES = {1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
              5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
              9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING', 12: 'NEW_SYN_RECV'}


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
            require(key in probe.payloads and probe.buffers[key]['status'] == 'complete',
                    f'Incomplete skb {key} cannot form a verified TCP stream')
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
        if family not in (1, 2, 10) or (family != 1 and protocol not in (6, 17)):
            row['status'] = 'outside_scope'
            return row
        if family == 1:
            row.update(family_name='AF_UNIX', protocol_name='UNIX',
                       state_raw=probe.field('sock_common', common, 'skc_state'))
            for field, label in (('peer', 'peer_sock_address'), ('addr', 'unix_address')):
                try:
                    value = probe.field('unix_sock', sock, field)
                    row[label] = hex(value) if value else None
                    row['evidence']['unix_sock.' + field] = probe.evidence('unix_sock', sock, field)
                except Exception as exc:
                    row['errors'].append(f'UNIX {field}: {type(exc).__name__}: {exc}')
            if row.get('unix_address'):
                try:
                    address = int(row['unix_address'], 16)
                    length = probe.field('unix_address', address, 'len')
                    name_offset = probe.find('unix_address', 'name')[0]
                    path_offset = probe.find('sockaddr_un', 'sun_path')[0]
                    size = length - path_offset
                    require(0 <= size <= 108, 'Invalid UNIX socket name length')
                    raw = b.layer.read(address + name_offset + path_offset, size, pad=False)
                    row['unix_name_hex'] = raw.hex()
                    row['unix_name'] = ('@' + raw[1:].decode('utf-8', 'backslashreplace')
                                        if raw.startswith(b'\0') else
                                        raw.rstrip(b'\0').decode('utf-8', 'backslashreplace'))
                except Exception as exc:
                    row['errors'].append(f'UNIX name: {type(exc).__name__}: {exc}')
        else:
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
        if family != 1 and protocol == 17:
            specs.append(('udp_sock', 'reader_queue', False))
        if all_queues:
            specs += [('sock', 'sk_write_queue', False), ('sock', 'sk_error_queue', False)]
            if family != 1 and protocol == 6:
                specs += [('sock', 'tcp_rtx_queue', True), ('tcp_sock', 'out_of_order_queue', True)]
        for kind, field, tree in specs:
            try:
                address = probe.address(kind, sock, field)[0]
                queue = probe.tree(field, address) if tree else probe.queue(field, address)
            except Exception as exc:
                queue = {'name': field, 'status': 'partial', 'buffers': [], 'errors': [str(exc)]}
            row['queues'].append(queue)
        if family != 1 and protocol == 6 and state != 10:
            row['receive_stream'] = receive_stream(probe, sock, row['queues'][0], probe.output,
                                                    'socket-' + format(filp, 'x'))
        keys = {key for q in row['queues'] for key in q['buffers']}
        row['unique_buffer_bytes'] = sum(len(probe.payloads[key]) for key in keys if key in probe.payloads)
        row['status'] = 'decoded'
        if (row['errors'] or any(q['status'] == 'partial' for q in row['queues'])
                or any(key not in probe.payloads or probe.buffers[key]['status'] != 'complete' for key in keys)
                or row.get('receive_stream', {}).get('status') == 'partial'):
            row['status'] = 'partial'
    except Exception as exc:
        row['errors'].append(f'{type(exc).__name__}: {exc}')
    return row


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
