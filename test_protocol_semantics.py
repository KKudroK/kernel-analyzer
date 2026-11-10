import json
import struct
import unittest
from unittest.mock import patch
from kernel_analyzer.network import grpc
from kernel_analyzer.network import netlink_details as nl

def attr(kind, data):
    return struct.pack('<HH',len(data)+4,kind)+data+b'\0'*((-len(data))%4)

class ProtobufSemantics(unittest.TestCase):
    def test_real_cri_packed_ports_and_unpacked(self):
        rows=grpc.protobuf(bytes.fromhex('120350bb031050'),'PortForwardRequest')
        self.assertEqual(rows[0]['value'],[80,443])
        self.assertEqual(rows[1]['value'],80)
        self.assertTrue(rows[0]['packed'])

    def test_real_cri_double(self):
        row=grpc.protobuf(b'\x11'+struct.pack('<d',1.25),'PsiData')[0]
        self.assertEqual(row['value'],1.25)

    def test_scoped_enum_and_unknown_value(self):
        rows=grpc.protobuf(b'\x08\x01\x08\x7f','SecurityProfile')
        self.assertEqual(rows[0]['enum_names'],['Unconfined'])
        self.assertEqual(rows[1]['enum_names'],[])
        self.assertEqual(rows[1]['value'],127)

    def test_defaults_not_wire_observations(self):
        defaults=grpc.protobuf_defaults('PortForwardRequest',[])
        self.assertEqual([d['value'] for d in defaults],['',[]])
        self.assertTrue(all(not d['wire_present'] for d in defaults))
        self.assertEqual(grpc.protobuf(b'','PortForwardRequest'),[])

    def test_all_fixed_scalar_types_and_packed(self):
        for typ,fmt,value in [('fixed32','I',0xffffffff),('sfixed32','i',-5),('float','f',1.5),
                              ('fixed64','Q',2**63+1),('sfixed64','q',-9),('double','d',3.25)]:
            with self.subTest(typ=typ),patch.dict(grpc.SCHEMA['messages'],{'Fixture':{'1':{'name':'field','type':typ,'repeated':True}}}):
                raw=struct.pack('<'+fmt,value);wire=5 if len(raw)==4 else 1
                self.assertEqual(grpc.protobuf(bytes([8|wire])+raw,'Fixture')[0]['value'],value)
                self.assertEqual(grpc.protobuf(bytes([10,len(raw)*2])+raw*2,'Fixture')[0]['value'],[value,value])

    def test_nonfinite_json_and_raw_preservation(self):
        row=grpc.protobuf(b'\x11'+struct.pack('<d',float('nan')),'PsiData')[0]
        self.assertEqual(row['value']['nonfinite'],'NaN')
        json.dumps(row,allow_nan=False)
        self.assertIn('raw_sha256',row)

    def test_signed_packed_and_budget(self):
        raw=b'\x2a\x0a'+b'\xff'*9+b'\x01'
        self.assertEqual(grpc.protobuf(raw,'LinuxSandboxSecurityContext')[0]['value'],[-1])
        with self.assertRaises(ValueError):grpc.protobuf(b'\x12\x03\x01\x02\x03','PortForwardRequest',budget=[2])
        with self.assertRaises(ValueError):grpc.protobuf(b'\x12\x01\x80','PortForwardRequest')

class NetlinkSemantics(unittest.TestCase):
    def test_generated_accounting_use_and_cthelper(self):
        rows=nl.nf_attributes(attr(4,struct.pack('>I',7)),0,'nfnl_acct_type')
        self.assertEqual(rows[0]['value'],7)
        self.assertEqual(rows[0]['semantic_basis'],'linux_6.8_explicit_scalar_accessor')

    def test_scalar_array(self):
        self.assertEqual(nl.scalar(struct.pack('<ii',1,-2),{'type':'binary','sub-type':'s32'}),[1,-2])
        with self.assertRaises(ValueError):nl.scalar(b'123',{'type':'binary','sub-type':'u32'})

    def test_stateful_nft_counter_object(self):
        body=attr(3,struct.pack('>I',1))+attr(4|0x8000,attr(1,struct.pack('>Q',123)))
        rows=nl.nf_attributes(body,0,'nft_object_attributes')
        self.assertEqual(rows[1]['children'][0]['name'],'NFTA_COUNTER_BYTES')
        self.assertEqual(rows[1]['children'][0]['value'],123)

    def test_dynamic_set_nested_expression(self):
        expression=attr(1,b'counter\0')+attr(2|0x8000,attr(2,struct.pack('>Q',4)))
        enum=nl.TABLE['enums']['nft_dynset_attributes']
        number=int(next(k for k,v in enum.items() if v['name']=='NFTA_DYNSET_EXPR'))
        row=nl.nf_attributes(attr(number|0x8000,expression),0,'nft_dynset_attributes')[0]
        self.assertEqual(row['children'][1]['children'][0]['value'],4)

    def test_log_header_and_tcp_flags(self):
        rows=nl.nf_attributes(attr(1,bytes.fromhex('08000300')),0,'nfulnl_attr_type')
        self.assertEqual(rows[0]['value']['hardware_protocol'],2048)
        enum=nl.TABLE['enums']['ctattr_protoinfo_tcp']
        number=int(next(k for k,v in enum.items() if v['name']=='CTA_PROTOINFO_TCP_FLAGS_ORIGINAL'))
        row=nl.nf_attributes(attr(number,b'\x12\xff'),0,'ctattr_protoinfo_tcp')[0]
        self.assertEqual(row['value'],{'flags':18,'mask':255})

    def test_unknown_object_retains_bytes(self):
        rows=nl.nf_attributes(attr(3,struct.pack('>I',999))+attr(4,b'1234'),0,'nft_object_attributes')
        self.assertEqual(rows[1]['schema_status'],'object_type_unavailable_or_unknown')
        self.assertEqual(rows[1]['value_hex'],'31323334')

    def test_osf_fixed_structure(self):
        raw=bytearray(592)
        struct.pack_into('<IIBBHHH',raw,0,1,1460,64,1,60,1460,1)
        raw[16:21]=b'Linux'
        struct.pack_into('<HHII',raw,112,2,4,0,1460)
        row=nl.nf_attributes(attr(1,raw),0,'nf_osf_attr_type')[0]
        self.assertEqual(row['value']['genre'],'Linux')
        self.assertEqual(row['value']['options'][0]['value'],1460)

    def test_helper_policy_exact_nested_schema(self):
        body=attr(1,b'ftp\0')+attr(2,struct.pack('>I',8))
        row=nl.nf_attributes(attr(2|0x8000,body),0,'nfnl_cthelper_policy_type')[0]
        self.assertEqual(row['children'][0]['value'],'ftp')
        self.assertEqual(row['children'][1]['value'],8)

if __name__=='__main__':unittest.main()
