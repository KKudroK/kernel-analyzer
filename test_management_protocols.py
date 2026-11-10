"""Independent protocol examples and corrupt/truncated forensic evidence."""
import gzip
import struct
import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from kernel_analyzer.network.application import http2_frames, HTTP2_PREFACE
from kernel_analyzer.network.grpc import HPACK, DecodeError, grpc_messages, protobuf, huffman
from kernel_analyzer.network.kernel_protocols import netlink_messages, packet_observation, socket_metadata
from kernel_analyzer.network.packet_ring import rx_packets
from kernel_analyzer.network.packet_ring import inspect_rings
from kernel_analyzer.network.socket_queues import inspect_socket
from kernel_analyzer.network.output import make_item, correlate_cri_responses


def frame(kind, flags, stream, data):
    return len(data).to_bytes(3, 'big') + bytes([kind, flags]) + stream.to_bytes(4,'big') + data


def literal(name, value):
    name, value = name.encode(), value.encode()
    return b'\x00' + bytes([len(name)]) + name + bytes([len(value)]) + value


def headers(method='StartContainer'):
    return b'\x83' + literal(':path','/runtime.v1.RuntimeService/'+method) + literal('content-type','application/grpc')


def envelope(data):
    return b'\0' + len(data).to_bytes(4,'big') + data


class ManagementTests(unittest.TestCase):
    def test_socket_family_namespace_prevents_netlink_tcp_confusion(self):
        for family in (16,17):
            values = {('file','f_op'):100, ('file','private_data'):200,
                      ('socket','file'):400,('socket','sk'):300,
                      ('sock_common','skc_family'):family,('sock','sk_protocol'):6,
                      ('sock','sk_type'):3}
            b = SimpleNamespace(kernel=SimpleNamespace(get_symbol=lambda n:SimpleNamespace(address=100),offset=0),
                                norm=lambda n:n,layer=SimpleNamespace(read=lambda *a,**k:b''))
            probe = SimpleNamespace(b=b,field=lambda k,a,f:values.get((k,f),0),
                address=lambda k,a,f:(a,{}),evidence=lambda *a:{},payloads={},buffers={},
                queue=lambda name,a:{'name':name,'status':'empty','buffers':[],'errors':[]})
            row = inspect_socket(probe,400,[{'pid':1,'fd':4}],True)
            self.assertEqual(row['status'],'decoded',row)
            self.assertNotIn('receive_stream',row)
            self.assertEqual([q['name'] for q in row['queues']],['sk_receive_queue','sk_write_queue','sk_error_queue'])

    def test_ring_integration_large_block_provenance_and_budget(self):
        data = bytearray(8192)
        struct.pack_into('<IIIHHII',data,0,1,4,4,64,64,1,2)
        struct.pack_into('<H',data,32,17)
        data[34:36] = (0x800).to_bytes(2,'big')
        struct.pack_into('<iH',data,36,7,1)
        data[64:68] = b'test'
        with tempfile.TemporaryDirectory() as tmp:
            layer = SimpleNamespace(read=lambda a,n,**kw:bytes(data[:n]),
                                    mapping=lambda a,n:[(a,n,0x1000,n,None)])
            backend = SimpleNamespace(layer=layer,case=SimpleNamespace(spans=lambda a,n:[{'physical_start':a,'bytes':n}]),
                                      evidence_at=lambda a,n:{'address':a,'bytes':n})
            probe = SimpleNamespace(b=backend,field=lambda *a:0x10000,evidence=lambda *a:{},
                types={'pgv':{'size':8}},max_buffer_bytes=16384,max_total_bytes=16384,
                max_buffers=8,attempted_bytes=0,output=Path(tmp))
            ring = {'status':'configured','pg_vec':0x2000,'pg_vec_len':1,'pg_vec_pages':2,
                    'frame_size':8192,'frames_per_block':1}
            meta = {'rx_ring':ring,'tx_ring':{'status':'not_configured'},'tp_version':1}
            result = inspect_rings(probe,0x3000,meta,3)
            self.assertEqual(result[0]['status'],'decoded_user_slots',result)
            packet = result[0]['blocks'][0]['packets'][0]
            self.assertEqual((Path(tmp)/packet['file']).read_bytes(),b'test')
            self.assertEqual(packet['evidence']['physical_spans'][0]['bytes'],4)
            probe.max_total_bytes = probe.attempted_bytes
            self.assertEqual(inspect_rings(probe,0x3000,meta,3)[0]['status'],'partial')

    def test_cri_response_pairing_requires_opposite_direction_and_identity(self):
        request = frame(1,4,1,headers('CreateContainer'))+frame(0,1,1,envelope(b''))
        response = frame(1,4,1,b'\x88'+literal('content-type','application/grpc'))+frame(0,1,1,envelope(b'\x0a\x01x'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'response.bin').write_bytes(response)
            req = make_item('req','plaintext','',request,'request.bin',
                            [{'kind':'queue_payload_range','queue':'sk_write_queue'}],socket='0x1')
            for socket, queue, matched in (('0x1','sk_receive_queue',True),('0x2','sk_receive_queue',False),('0x1','sk_write_queue',False)):
                res = make_item('res','plaintext','',response,'response.bin',
                                [{'kind':'queue_payload_range','queue':queue}],socket=socket)
                correlate_cri_responses([req,res],[],root)
                grpc = res['applications'][0]['streams'][0]['grpc']
                self.assertEqual('cri_message_type' in grpc,matched)
                if matched:
                    self.assertEqual(grpc['cri_message_type'],'CreateContainerResponse')
                    self.assertEqual(grpc['request_evidence_ids'],['req'])

    def test_unix_response_pairing_requires_reciprocal_peer(self):
        request = frame(1,4,1,headers('CreateContainer'))+frame(0,1,1,envelope(b''))
        response = frame(1,4,1,b'\x88'+literal('content-type','application/grpc'))+frame(0,1,1,envelope(b''))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'response.bin').write_bytes(response)
            req = make_item('req','plaintext','',request,'request.bin',[{'kind':'unix_receive_range'}],socket='0x1')
            for peer, matched in (('0x1',True),('0x3',False)):
                res = make_item('res','plaintext','',response,'response.bin',[{'kind':'unix_receive_range'}],socket='0x2')
                sockets = [{'family':1,'sock_address':'0x1','peer_sock_address':'0x2'},
                           {'family':1,'sock_address':'0x2','peer_sock_address':peer}]
                correlate_cri_responses([req,res],sockets,root)
                self.assertEqual('cri_message_type' in res['applications'][0]['streams'][0]['grpc'],matched)

    def test_rfc_huffman_request(self):
        self.assertEqual(huffman(bytes.fromhex('f1e3c2e5f23a6ba0ab90f4ff')),b'www.example.com')
        rows = HPACK().decode(bytes.fromhex('828684418cf1e3c2e5f23a6ba0ab90f4ff'))
        self.assertIn([':authority','www.example.com'], rows)

    def test_huffman_eos_and_padding_rejected(self):
        for data in (b'\xff\xff\xff\xff',b'\xff',b'\x00'):
            with self.assertRaises(DecodeError):
                huffman(data)

    def test_hpack_dynamic_state_and_isolation(self):
        decoder = HPACK()
        self.assertEqual(decoder.decode(b'\x40\x03foo\x03bar'),[['foo','bar']])
        self.assertEqual(decoder.decode(b'\xbe'),[['foo','bar']])
        with self.assertRaises(DecodeError):
            HPACK().decode(b'\xbe')
        decoder.decode(b'\x20')
        with self.assertRaises(DecodeError):
            decoder.decode(b'\xbe')

    def test_cri_message_across_data_and_continuation_frames(self):
        block = headers()
        msg = envelope(b'\x0a\x03abc')
        raw = HTTP2_PREFACE + frame(1,0,1,block[:9]) + frame(9,4,1,block[9:])
        raw += frame(0,0,1,msg[:3]) + frame(0,1,1,msg[3:])
        parsed = http2_frames(raw)
        stream = parsed['streams'][0]
        self.assertEqual(stream['grpc']['cri_method'],'StartContainer')
        field = stream['grpc']['messages'][0]['protobuf'][0]
        self.assertEqual((field['name'],field['value']),('container_id','abc'))
        self.assertEqual(len(stream['data_spans']),2)

    def test_midstream_static_headers_and_missing_dynamic(self):
        parsed = http2_frames(frame(1,4,3,headers()) + frame(0,1,3,envelope(b'')))
        self.assertEqual(parsed['streams'][0]['grpc']['cri_method'],'StartContainer')
        parsed = http2_frames(frame(1,4,3,b'\xbe')+frame(0,1,3,envelope(b'')))
        self.assertTrue(parsed['streams'][0]['errors'])
        self.assertNotIn('grpc',parsed['streams'][0])

    def test_padded_data_removes_padding(self):
        msg = envelope(b'\x0a\x01x')
        parsed = http2_frames(frame(1,4,1,headers())+frame(0,9,1,b'\x02'+msg+b'\0\0'))
        self.assertEqual(parsed['streams'][0]['grpc']['messages'][0]['protobuf'][0]['value'],'x')

    def test_incomplete_grpc_and_unknown_compression(self):
        h = {':method':'POST',':path':'/runtime.v1.RuntimeService/StartContainer','content-type':'application/grpc'}
        self.assertEqual(grpc_messages(b'\0\0\0\0\x20x',h)['status'],'partial')
        self.assertEqual(grpc_messages(b'\x01\0\0\0\x01x',h)['messages'][0]['status'],'unsupported_compression')

    def test_gzip_and_bomb_limit(self):
        for body, status in ((b'\x0a\x01x','decoded'),(b'x'*(1024*1024+1),'partial')):
            compressed = gzip.compress(body)
            data = b'\x01'+len(compressed).to_bytes(4,'big')+compressed
            result = grpc_messages(data,{'content-type':'application/grpc','grpc-encoding':'gzip'})
            self.assertEqual(result['status'],status)

    def test_response_does_not_guess_method(self):
        h = {':status':'200','content-type':'application/grpc'}
        result = grpc_messages(envelope(b'\x0a\x03abc'),h)
        self.assertNotIn('cri_method',result)
        result = grpc_messages(envelope(b'\x0a\x03abc'),h,'CreateContainer')
        self.assertEqual(result['cri_message_type'],'CreateContainerResponse')
        self.assertEqual(result['messages'][0]['protobuf'][0]['name'],'container_id')

    def test_trailers_only_grpc_status(self):
        block = b'\x88'+literal('content-type','application/grpc')+literal('grpc-status','7')
        row = http2_frames(frame(1,5,1,block))['streams'][0]['grpc']
        self.assertEqual(row['grpc_status'],'7')
        self.assertEqual(row['messages'],[])

    def test_continuation_interruption_and_end_stream(self):
        raw = frame(1,0,1,headers())+frame(4,0,0,b'')+frame(9,4,1,b'')
        self.assertTrue(http2_frames(raw)['streams'][0]['errors'])
        raw = frame(1,5,1,headers())+frame(0,0,1,envelope(b''))
        self.assertTrue(http2_frames(raw)['streams'][0]['errors'])

    def test_protobuf_wire_mismatch_truncation_and_unknown(self):
        for body in (b'\x0a\x04x',b'\x08\x01',b'\0',b'\xff'*11):
            with self.assertRaises(ValueError):
                protobuf(body,'StartContainerRequest')
        self.assertIsNone(protobuf(b'\x98\x06\x01','StartContainerRequest')[0]['name'])

    def test_create_container_nested_config(self):
        # ContainerConfig.metadata.name and CreateContainerRequest.pod_sandbox_id
        body = b'\x0a\x03pod\x12\x05\x0a\x03\x0a\x01x'
        rows = protobuf(body,'CreateContainerRequest')
        self.assertEqual(rows[0]['name'],'pod_sandbox_id')
        self.assertEqual(rows[1]['value'][0]['value'][0]['value'],'x')

    def test_netlink_route_interface_and_ack(self):
        attr = struct.pack('<HH',9,3)+b'eth0\0'+b'\0'*3
        payload = struct.pack('<BBHiII',0,0,1,7,1,0)+attr
        message = struct.pack('<IHHII',16+len(payload),16,1,42,1234)+payload
        ack_payload = struct.pack('<i',0)+message[:16]
        ack = struct.pack('<IHHII',36,2,0,42,0)+ack_payload
        parsed = netlink_messages(message+ack,0)
        self.assertEqual(parsed['status'],'decoded')
        self.assertEqual(parsed['messages'][0]['route']['attributes'][0]['value'],'eth0')
        self.assertTrue(parsed['messages'][1]['acknowledgement'])
        self.assertEqual(parsed['messages'][0]['header_port_id'],1234)

    def test_netlink_protocol_namespace_not_route_guessed(self):
        data = struct.pack('<IHHII',20,16,0,0,0)+b'\x03\x02\0\0'
        generic = netlink_messages(data,16)['messages'][0]
        self.assertNotIn('route',generic)
        self.assertEqual(generic['generic']['family_name'],'nlctrl')
        self.assertNotIn('generic',netlink_messages(data,9)['messages'][0])

    def test_netlink_bad_lengths_and_partial_preserve(self):
        done = struct.pack('<IHHII',16,3,16,1,0)
        parsed = netlink_messages(done+b'\0',0)
        self.assertEqual(parsed['status'],'partial')
        self.assertTrue(parsed['messages'][0]['dump_interrupted'])
        self.assertEqual(netlink_messages(struct.pack('<IHHII',4,16,0,0,0),0)['status'],'partial')

    def test_route_gateway_address(self):
        payload = struct.pack('<BBBBBBBBI',2,24,0,0,254,3,0,1,0)
        payload += struct.pack('<HH',8,5)+bytes([10,0,0,1])
        message = struct.pack('<IHHII',16+len(payload),24,1,8,99)+payload
        self.assertEqual(netlink_messages(message,0)['messages'][0]['route']['attributes'][0]['value'],'10.0.0.1')

    def test_packet_raw_and_cooked_are_distinct(self):
        ip = bytearray(24)
        ip[0],ip[9] = 0x45,17
        ip[2:4] = (24).to_bytes(2,'big')
        ip[12:20] = bytes([10,0,0,1,10,0,0,2])
        ip[20:] = struct.pack('>HH',53,1234)
        raw = bytes.fromhex('00112233445566778899aabb0800')+ip
        self.assertEqual(packet_observation(raw,3,hardware_type=1)['source_port'],53)
        self.assertEqual(packet_observation(bytes(ip),2,0x800)['source_ip'],'10.0.0.1')
        self.assertEqual(packet_observation(b'x',3,hardware_type=1)['status'],'partial')
        self.assertEqual(packet_observation(raw,3)['status'],'unverified_link_layout')

    def test_packet_ring_v1_v2_and_non_user_slots(self):
        for version in (0,1):
            block = bytearray(128)
            fmt = '<QIIHHII' if version == 0 else '<IIIHHII'
            struct.pack_into(fmt,block,0,1,4,4,64,64,1,2)
            block[64:68] = b'test'
            rows = rx_packets(block,version,128,1)
            self.assertEqual(rows[0]['offset'],64)
            block[0] = 0
            self.assertEqual(rx_packets(block,version,128,1),[])

    def test_packet_ring_v3_and_bad_next_offset(self):
        block = bytearray(256)
        struct.pack_into('<IIIIII',block,0,2,48,1,1,48,256)
        struct.pack_into('<IIIIIIHH',block,48,0,1,2,4,4,1,80,80)
        self.assertEqual(rx_packets(block,2)[0]['offset'],128)
        struct.pack_into('<I',block,12,2)
        with self.assertRaises(ValueError):
            rx_packets(block,2)

    def test_ring_snaplen_cannot_escape_frame(self):
        block = bytearray(128)
        struct.pack_into('<IIIHHII',block,0,1,1000,1000,64,64,0,0)
        with self.assertRaises(ValueError):
            rx_packets(block,1,128,1)

    def test_metadata_does_not_equate_portid_to_pid(self):
        values = {'portid':99,'dst_portid':0,'dst_group':0,'subscriptions':0,'ngroups':0,'groups':0}
        row = socket_metadata(16,lambda k,f:values[f],lambda a,n:b'',lambda k,f:0x1000)
        self.assertFalse(row['port_id_is_pid'])
        self.assertEqual(row['destination_kind'],'kernel_port')


if __name__ == '__main__':
    unittest.main()
