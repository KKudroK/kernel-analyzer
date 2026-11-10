"""UAPI byte fixtures independent of parser construction and layout variants."""
import struct
import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from kernel_analyzer.network.packet_ring import tx_slots, inspect_rings
from kernel_analyzer.network.netlink_details import (decode_attributes, extended_ack,
    generic_message, netfilter_message, audit_message, TABLE)
from kernel_analyzer.network.netlink_registry import add_control_observations, multipart_groups, inspect_generic_registry
from kernel_analyzer.network.compatibility import fragment_fields, inspect_layout, TARGET_BUILDS
from kernel_analyzer.common.linux import ISFTypes
from kernel_analyzer.relations.kernel_io import RelationLayout
from kernel_analyzer.network.kernel_protocols import socket_metadata


def nla(kind, raw):
    return struct.pack('<HH',len(raw)+4,kind)+raw+b'\0'*((-len(raw))%4)


class TxTests(unittest.TestCase):
    def slot(self,version=1,status=1,length=8,mac=64,net=80,following=0):
        data=bytearray(128)
        if version==0:struct.pack_into('<QIIHHII',data,0,status,length,0,mac,net,1,2)
        elif version==1:struct.pack_into('<IIIHHII',data,0,status,length,0,mac,net,1,2)
        else:struct.pack_into('<IIIIIIHH',data,0,following,1,2,0,length,status,mac,net)
        return data

    def read(self,data,version=1,**kw):
        options=dict(tx_has_off=False,header_length=68 if version==2 else 52,vnet_header_size=0)
        options.update(kw)
        return tx_slots(data,version,128,len(data)//128,options.pop('socket_type',3),**options)

    def test_versions_use_length_not_snaplen(self):
        for version in range(3):
            row=self.read(self.slot(version),version)[0]
            self.assertEqual((row['offset'],row['bytes']),(48 if version==2 else 32,8))
            self.assertFalse(row['delivery_proven'])

    def test_offset_option_selects_raw_mac_or_dgram_net(self):
        for kind,offset in ((3,64),(2,80)):
            self.assertEqual(self.read(self.slot(),tx_has_off=True,socket_type=kind)[0]['offset'],offset)

    def test_states_and_timestamp_flags(self):
        for status,name in ((0,'available_residual'),(1,'send_request'),(2,'sending'),(4,'wrong_format')):
            row=self.read(self.slot(status=status|(1<<30)))[0]
            self.assertEqual(row['tx_state'],name)
            self.assertFalse(row['delivery_proven'])

    def test_v3_fixed_slots_and_nonzero_next_offset(self):
        rows=self.read(self.slot(2)+self.slot(2),2)
        self.assertEqual([r['offset'] for r in rows],[48,176])
        self.assertEqual(self.read(self.slot(2,following=128),2)[0]['status'],'unresolved_slot')

    def test_invalid_slot_does_not_hide_next(self):
        rows=self.read(self.slot(length=200)+self.slot())
        self.assertEqual([r['status'] for r in rows],['unresolved_slot','bounded_tx_bytes'])

    def test_unknown_config_never_guesses(self):
        self.assertEqual(self.read(self.slot(),tx_has_off=None)[0]['status'],'unresolved_slot')
        self.assertEqual(self.read(self.slot(),vnet_header_size=None)[0]['packet_layout_status'],'vnet_configuration_unavailable')

    def test_virtio_and_empty(self):
        row=self.read(self.slot(length=18),vnet_header_size=10)[0]
        self.assertEqual((row['packet_offset'],row['packet_bytes']),(42,8))
        self.assertEqual(self.read(self.slot(status=0,length=0))[0]['status'],'empty_available_slot')

    def test_contradictory_flags_and_bad_offset(self):
        self.assertEqual(self.read(self.slot(status=3))[0]['status'],'unresolved_slot')
        self.assertEqual(self.read(self.slot(mac=1),tx_has_off=True)[0]['status'],'unresolved_slot')

    def test_ring_export_retains_tx_body_and_unknown_slot(self):
        for known in (True,False):
            data=self.slot()+bytearray(4096-128);data[32:40]=b'TX-BYTES'
            with tempfile.TemporaryDirectory() as tmp:
                backend=SimpleNamespace(layer=SimpleNamespace(read=lambda a,n,**kw:bytes(data[:n]),
                    mapping=lambda a,n:[(a,n,0x1000,n,None)]),
                    case=SimpleNamespace(spans=lambda a,n:[{'physical_start':a,'bytes':n}]))
                probe=SimpleNamespace(b=backend,field=lambda *a:0x10000,evidence=lambda *a:{},
                    types={'pgv':{'size':8}},max_buffer_bytes=8192,max_total_bytes=8192,
                    max_buffers=8,attempted_bytes=0,output=Path(tmp))
                config={'status':'configured','pg_vec':0x5000,'pg_vec_len':1,'pg_vec_pages':1,'frame_size':128,'frames_per_block':1}
                metadata={'rx_ring':{'status':'not_configured'},'tx_ring':config,'tp_version':1,'tp_hdrlen':52,
                    'tx_has_off':False if known else None,'vnet_header_size':0}
                result=inspect_rings(probe,0x3000,metadata,3)[1]
                slot=result['blocks'][0]['slots'][0]
                saved=slot if known else slot['raw_slot']
                content=(Path(tmp)/saved['file']).read_bytes()
                self.assertEqual(content,b'TX-BYTES' if known else bytes(data[:128]))
                self.assertTrue(saved['evidence']['physical_spans'])


class NetlinkDetailsTests(unittest.TestCase):
    def test_ack_capped_and_success_skip_original_body(self):
        for error,flags in ((-22,0x300),(0,0x200)):
            raw=struct.pack('<iIHHII',error,128,16,1,5,10)+nla(1,b'bad field\0')
            row=extended_ack(raw,2,flags)
            self.assertEqual(row['extended_ack'][0]['value'],'bad field')

    def test_ack_uncapped_and_truncated(self):
        raw=struct.pack('<iIHHII',-22,20,16,1,5,10)+b'body'+nla(2,struct.pack('<I',24))
        row=extended_ack(raw,2,0x200)
        self.assertEqual(row['extended_ack'][0]['value'],24)
        with self.assertRaises(ValueError):extended_ack(raw[:22],2,0x200)

    def test_done_error_and_interruption(self):
        row=extended_ack(struct.pack('<i',-4)+nla(1,b'interrupted\0'),3,0x210)
        self.assertTrue(row['dump_interrupted'])
        self.assertEqual(row['error_code'],-4)

    def test_nested_offsets_and_bad_child(self):
        row=decode_attributes(nla(0x8001,nla(2,b'abcd')),base=16)[0]
        self.assertEqual(row['children'][0]['offset'],20)
        row=decode_attributes(nla(0x8001,b'\x03\0\x02\0'))[0]
        self.assertEqual(row['status'],'partial')

    def test_generic_unknown_dynamic_id_is_not_guessed(self):
        self.assertEqual(generic_message(32,b'\1\1\0\0',1)['status'],'family_identity_unavailable')

    def test_generic_fixed_header_and_exact_identity(self):
        registry={32:{'status':'verified','name':'ovs_datapath','header_size':4}}
        row=generic_message(32,b'\1\1\0\0'+struct.pack('<i',9)+nla(1,b'br0\0'),1,registry)
        self.assertEqual(row['fixed_header']['dp-ifindex'],9)
        self.assertEqual(row['attributes'][0]['value'],'br0')
        registry[32]['header_size']=0
        with self.assertRaises(ValueError):generic_message(32,b'\1\1\0\0'+struct.pack('<i',9),1,registry)

    def test_unknown_family_policy_not_assumed_reply_schema(self):
        registry={32:{'status':'verified','name':'custom','header_size':0,'policy':{'1':{'type':'u32'}}}}
        row=generic_message(32,b'\1\1\0\0'+nla(1,b'xyz'),0,registry)
        self.assertNotIn('value',row['attributes'][0])

    def test_conntrack_nested_tuple_network_order(self):
        ip=nla(0x8001,nla(1,b'\x0a\0\0\1')+nla(2,b'\x0a\0\0\2'))
        proto=nla(0x8002,nla(1,b'\6')+nla(2,struct.pack('>H',12345))+nla(3,struct.pack('>H',443)))
        row=netfilter_message(0x100,b'\2\0\0\0'+nla(0x8001,ip+proto))
        tuple_=row['attributes'][0]['children']
        self.assertEqual(tuple_[0]['children'][0]['value'],'10.0.0.1')
        self.assertEqual(tuple_[1]['children'][2]['value'],443)

    def test_nft_counter_expression(self):
        expression=nla(1,b'counter\0')+nla(0x8002,nla(1,struct.pack('>Q',123))+nla(2,struct.pack('>Q',4)))
        row=netfilter_message(0xa06,b'\2\0\0\0'+nla(0x8004,nla(0x8001,expression)))
        children=row['attributes'][0]['children'][0]['children'][1]['children']
        self.assertEqual([r['value'] for r in children],[123,4])

    def test_nfqueue_packed_header(self):
        row=netfilter_message(0x300,b'\2\0\0\5'+nla(1,struct.pack('>IHB',42,0x800,3)))
        self.assertEqual(row['attributes'][0]['value'],{'packet_id':42,'hardware_protocol':0x800,'hook':3})

    def test_timeout_protocol_selection(self):
        raw=b'\2\0\0\0'+nla(3,b'\6')+nla(0x8004,nla(3,struct.pack('>I',300)))
        row=netfilter_message(0x800,raw)
        child=row['attributes'][1]['children'][0]
        self.assertEqual((child['name'],child['value']),('CTA_TIMEOUT_TCP_ESTABLISHED',300))

    def test_wireguard_nested_endpoint(self):
        endpoint=struct.pack('<H',2)+struct.pack('>H',51820)+b'\xc0\0\2\1'+bytes(8)
        peer=nla(4,endpoint)+nla(7,struct.pack('<Q',123))
        registry={32:{'status':'verified','name':'wireguard','header_size':0}}
        row=generic_message(32,b'\0\1\0\0'+nla(0x8008,nla(0x8000,peer)),0,registry)
        children=row['attributes'][0]['children'][0]['children']
        self.assertEqual(children[0]['value']['address'],'192.0.2.1')
        self.assertEqual(children[1]['value'],123)

    def test_audit_binary_rule_and_text(self):
        row=audit_message(1000,struct.pack('<8I',*range(8)))
        self.assertEqual(row['audit_status']['auditd_pid'],3)
        words=[0]*260;words[2]=1;words[67]=105;words[131]=7
        self.assertEqual(audit_message(1011,struct.pack('<260I',*words))['fields'][0]['value'],7)
        row=audit_message(1300,b'audit(123.456:78): pid=42 key="hello world"')
        self.assertEqual(row['event']['serial'],78)
        words[2]=65
        with self.assertRaises(ValueError):audit_message(1011,struct.pack('<260I',*words))

    def test_control_sender_and_conflicts(self):
        def item(sender,name):
            attrs=[{'name':n,'value':v,'status':'decoded'} for n,v in [('family_id',32),('family_name',name),('header_size',0)]]
            return {'id':'e1','applications':[{'netlink_protocol':16,'sender':{'netlink_sender_port_id':sender},'messages':[
                {'offset':0,'generic':{'family_id':16,'command':1,'attributes':attrs}}]}]}
        registry={};add_control_observations(registry,[item(99,'fake')]);self.assertFalse(registry)
        add_control_observations(registry,[item(0,'ethtool')]);self.assertEqual(registry[32]['name'],'ethtool')
        add_control_observations(registry,[item(0,'devlink')]);self.assertNotEqual(registry[32]['status'],'verified')

    def test_multipart_does_not_prove_complete_history(self):
        items=[{'id':'e1','socket':'s1','sources':[{'kind':'queue_payload_range','payload_offset':0,'queue':'rx','window_status':'complete'}],
            'applications':[{'protocol':'Netlink','netlink_protocol':0,'sender':{'netlink_sender_port_id':0},'messages':[
                {'offset':0,'type':16,'multipart_flag':True,'sequence':5}, {'offset':32,'type':3,'sequence':5}]}]}]
        row=multipart_groups(items)[0]
        self.assertEqual(row['status'],'terminator_observed');self.assertFalse(row['history_complete_proven'])
        items[0]['applications'][0]['messages'][0]['sequence']=0
        self.assertEqual(multipart_groups(items)[0]['status'],'ambiguous_sequence_reuse')


class CompatibilityTests(unittest.TestCase):
    def test_vendor_backport_vnet_enum_layout(self):
        # Observed in exact Rocky/Alma 5.14 and Amazon 6.1 ISFs.
        enums={'packet_sock_flags':{'constants':{'PACKET_SOCK_TX_HAS_OFF':2,'PACKET_SOCK_HAS_VNET_HDR':4}}}
        for flag,expected in ((0,0),(16,10)):
            def value(kind,field):
                if field in ('tp_tx_has_off','vnet_hdr_sz','has_vnet_hdr'):raise KeyError(field)
                return flag if field=='flags' else 0
            row=socket_metadata(17,value,lambda a,n:b'\0'*n,lambda *a:0,enums)
            self.assertEqual(row['vnet_header_size'],expected)
            self.assertEqual(row['tx_configuration_errors'],[])
    def test_idr_layouts_validate_family_index(self):
        for modern,tag in ((True,2),(False,1),(False,2)):
            values={('idr',0x1000,'idr_base'):0,('genl_family',0x3000,'id'):32,
                ('genl_family',0x3000,'hdrsize'):0,('genl_family',0x3000,'version'):1}
            node='xa_node' if modern else 'radix_tree_node'
            values.update({('idr',0x1000,'idr_rt.xa_head' if modern else 'idr_rt.rnode'):0x2000|tag,
                (node,0x2000,'shift'):0,(node,0x2000,'parent'):0,(node,0x2000,'array'):0x1008})
            def field(k,a,f):return values[(k,a,f)]
            def address(k,a,f):
                return {'idr_rt':(0x1008,{}),'slots':(0x2100,{'kind':'array','count':64}),
                    'name':(0x3010,{})}[f]
            slots=[0]*64;slots[32]=0x3000
            b=SimpleNamespace(kernel=SimpleNamespace(get_symbol=lambda n:SimpleNamespace(address=0x1000),offset=0),
                layer=SimpleNamespace(read=lambda a,n,**kw:struct.pack('<64Q',*slots) if a==0x2100 else b'ethtool'+bytes(9)),
                evidence_at=lambda a,n:{'address':a})
            probe=SimpleNamespace(b=b,field=field,address=address,evidence=lambda *a:{})
            report=inspect_generic_registry(probe)
            self.assertEqual(report['families'][32]['name'],'ethtool')
            values[('genl_family',0x3000,'id')]=33
            self.assertFalse(inspect_generic_registry(probe)['families'])

    def test_fragment_layout_variants(self):
        for fields in [('netmem','offset','len'),('bv_page','bv_offset','bv_len'),('page.p','page_offset','size'),('page','page_offset','size')]:
            self.assertEqual(fragment_fields(lambda f:f in fields),fields)
        with self.assertRaises(ValueError):fragment_fields(lambda f:False)

    def test_embedded_field_paths_and_relation_array_type(self):
        raw={'base_types':{'u32':{'size':4,'kind':'int','signed':False}},'enums':{},'symbols':{},'user_types':{
            'inner':{'size':4,'fields':{'value':{'offset':0,'type':{'kind':'base','name':'u32'}}}},
            'outer':{'size':16,'fields':{'child':{'offset':8,'type':{'kind':'struct','name':'inner'}}}},
            'array':{'size':8,'fields':{'items':{'offset':0,'type':{'kind':'array','count':2,'subtype':{'kind':'struct','name':'inner'}}}}}}}
        raw['base_types']['pointer']={'size':8,'endian':'little'}
        self.assertEqual(ISFTypes(raw).field('outer','child.value')[0],8)
        layout=RelationLayout.compile(raw,{'array':'items','outer':'child.value'},())
        self.assertEqual(layout.field('array','items')['element_type'],'inner')
        self.assertEqual(layout.off('outer','child.value'),8)

    def test_report_never_turns_missing_layout_into_support(self):
        raw={'base_types':{'pointer':{'size':8,'endian':'little'}},'user_types':{},'enums':{},'symbols':{}}
        row=inspect_layout(raw)
        self.assertFalse(row['runtime_verified'])
        self.assertEqual(row['features']['packet_rings']['status'],'missing_layout')
        self.assertEqual(len(TARGET_BUILDS),9)


class VendorLayoutRegressions(unittest.TestCase):
    def test_named_untagged_member_is_not_anonymous(self):
        base={'kind':'base','name':'u32'};nested={'kind':'struct','name':'unnamed_inner'}
        data={'symbols':{},'base_types':{'u32':{'size':4},'pointer':{'size':8,'endian':'little'}},'user_types':{
            'unnamed_inner':{'size':4,'fields':{'transport_header':{'offset':0,'type':base}}},
            'outer':{'size':8,'fields':{'headers':{'offset':0,'type':nested},
                'unnamed_field_0':{'offset':4,'type':nested,'anonymous':True}}}}}
        types=ISFTypes(data)
        self.assertEqual(types.field('outer','transport_header')[0],4)
        self.assertEqual(types.field('outer','headers.transport_header')[0],0)

    def test_ipv6_stats_count_and_config_word_width(self):
        from kernel_analyzer.network.netlink_details import uapi_struct
        family=TABLE['families']['rt-link']
        row=uapi_struct(struct.pack('<7Q',7,11,12,13,14,15,16),'ifla-icmp6-stats',family)
        self.assertEqual(row['inmsgs'],11)
        self.assertEqual(row['ratelimithost'],16)
        config=uapi_struct(struct.pack('<49i',*range(49)),'ipv6-devconf',family)
        self.assertEqual(config['addr-gen-mode'],47)
        self.assertEqual(config['disable-policy'],48)
        with self.assertRaises(ValueError):uapi_struct(struct.pack('<2Q',7,1),'ifla-icmp6-stats',family)

    def test_vendor_stats_prefix_and_native_alignment(self):
        from kernel_analyzer.network.netlink_details import uapi_struct
        family=TABLE['families']['rt-link']
        row=uapi_struct(struct.pack('<24Q',*range(24)),'rtnl-link-stats64',family)
        self.assertEqual(row['rx-nohandler'],23)
        self.assertEqual(row['_layout']['unobserved_fields'],['rx-otherhost-dropped'])
        row=uapi_struct(struct.pack('<QQQHBB4s',1,2,3,4,5,6,b'pad!'),'rtnl-link-ifmap',family)
        self.assertEqual(row['port'],6)
        self.assertEqual(row['_alignment_padding_hex'],b'pad!'.hex())

    def test_route_ipv6_hint_comes_from_message_family(self):
        from kernel_analyzer.network.netlink_details import schema_message
        header=struct.pack('<BBBBBBBBI',10,128,0,0,254,2,0,1,0)
        row=schema_message(TABLE['families']['rt-route'],24,header+nla(1,b'\0'*15+b'\1'),False)
        self.assertEqual(row['attributes'][0]['value'],'::1')


if __name__=='__main__':unittest.main()
