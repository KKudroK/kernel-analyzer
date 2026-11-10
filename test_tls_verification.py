"""NIST AES-GCM known answers and authenticated record rejection cases.

Vectors: NIST AES_GCM.pdf, AES128/AES256 examples 1 and 2; AES256
example 3 covers nonempty AAD. No third-party crypto package is required.
https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf
"""
import unittest
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from types import SimpleNamespace

from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.network.tls import (AESGCM, InvalidTag, TrafficKey, TLSRecovery, TLSInspector,
                                         decrypt_record, record_candidates, tls13_content)

H = bytes.fromhex

class ActiveCipherStorage(unittest.TestCase):
    def inspector(self, spec, values):
        def read(address, size, pad=False):
            result=values[address]
            if len(result)!=size:raise EvidenceError('missing pointed bytes')
            return result
        backend=SimpleNamespace(layer=SimpleNamespace(read=read),
            evidence_at=lambda address,size:{'kernel_address':hex(address),'bytes':size})
        probe=SimpleNamespace(b=backend,bases={'u8':{'size':1}},address=lambda *args:(0x100,spec))
        return TLSInspector(probe)

    def test_vendor_pointer_requires_captured_target_and_preserves_pointer_proof(self):
        pointer=0xffff888000001000
        spec={'kind':'pointer','subtype':{'kind':'base','name':'u8'}}
        inspect=self.inspector(spec,{0x100:pointer.to_bytes(8,'little'),pointer:b'123456789012'})
        self.assertEqual(inspect.byte_storage('cipher_context',0,'iv',12),b'123456789012')
        self.assertEqual([p['bytes'] for p in inspect.proof],[8,12])
        with self.assertRaises(EvidenceError):
            self.inspector(spec,{0x100:(0).to_bytes(8,'little')}).byte_storage('cipher_context',0,'iv',12)
        with self.assertRaises(KeyError):
            self.inspector(spec,{0x100:pointer.to_bytes(8,'little')}).byte_storage('cipher_context',0,'iv',12)

    def test_inline_sequence_has_exact_width(self):
        spec={'kind':'array','count':16,'subtype':{'kind':'base','name':'u8'}}
        inspect=self.inspector(spec,{0x100:b'x'*16})
        self.assertEqual(inspect.byte_storage('cipher_context',0,'iv',12),b'x'*12)
        with self.assertRaises(EvidenceError):inspect.byte_storage('cipher_context',0,'rec_seq',8,exact=True)
KEY = H('feffe9928665731c6d6a8f9467308308')
NONCE = H('cafebabefacedbaddecaf888')
PLAIN = H('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255')
CIPHER128 = H('42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e'
              '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985')
CIPHER256 = H('522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
              '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad')


class GCMKnownAnswers(unittest.TestCase):
    def test_nist_aes128_empty_and_four_blocks(self):
        aes = AESGCM(KEY)
        self.assertEqual(aes.decrypt(NONCE, H('3247184b3c4f69a44dbcd22887bbb418'), b''), b'')
        self.assertEqual(aes.decrypt(NONCE, CIPHER128 + H('4d5c2af327cd64a62cf35abd2ba6fab4'), b''), PLAIN)

    def test_nist_aes256_empty_and_four_blocks(self):
        aes = AESGCM(KEY*2)
        self.assertEqual(aes.decrypt(NONCE, H('fd2caa16a5832e76aa132c1453eeda7e'), b''), b'')
        self.assertEqual(aes.decrypt(NONCE, CIPHER256 + H('b094dac5d93471bdec1a502270e3cc6c'), b''), PLAIN)

    def test_nist_aes256_aad_is_authenticated(self):
        aad = H('3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf'
                '43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4')
        tag = H('de34b6dcd4cee2fdbec3cea01af1ee44')
        aes = AESGCM(KEY*2)
        self.assertEqual(aes.decrypt(NONCE, tag, aad), b'')
        with self.assertRaises(InvalidTag):
            aes.decrypt(NONCE, tag, aad[:-1]+bytes([aad[-1]^1]))

    def test_corrupted_key_nonce_ciphertext_or_tag_never_returns_plaintext(self):
        data = CIPHER128 + H('4d5c2af327cd64a62cf35abd2ba6fab4')
        for position in (0, 15, 63, 64, 79):
            changed = bytearray(data);changed[position] ^= 1
            with self.subTest(position=position), self.assertRaises(InvalidTag):
                AESGCM(KEY).decrypt(NONCE, bytes(changed), b'')
        for key, nonce in ((bytes(16), NONCE), (KEY, bytes(12))):
            with self.assertRaises(InvalidTag):
                AESGCM(key).decrypt(nonce, data, b'')

    def test_unbounded_or_wrong_sized_inputs_fail_before_decryption(self):
        for nonce, data, aad in ((b'', bytes(16), b''), (NONCE, bytes(15), b''),
                                 (NONCE, bytes(16641), b''), (NONCE, bytes(16), bytes(1025))):
            with self.assertRaises(EvidenceError):
                AESGCM(KEY).decrypt(nonce, data, aad)

    def test_record_candidates_exclude_truncated_records(self):
        raw = b'\x17\x03\x03\x00\x18' + bytes(24)
        self.assertEqual(list(record_candidates(b'prefix'+raw)), [(6, raw)])
        self.assertEqual(list(record_candidates(raw[:-1])), [])


class LinuxKTLSRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((Path(__file__).parent/'test_data/ktls_records.json').read_bytes())['records']

    def key(self, row, **changes):
        arguments = dict(identifier=f'fixture-{row["case"]}', socket='test-only', key=H(row['key_hex']),
                         salt=H(row['salt_hex']), initial_iv=int(row['initial_iv_hex'],16),
                         initial_sequence=row['initial_sequence'], version=row['version'],
                         current_sequence=row['current_sequence'])
        return TrafficKey(**(arguments | changes))

    def test_actual_linux_tls12_and_tls13_aes128_aes256_wire_records(self):
        for row in self.records:
            with self.subTest(case=row['case'], sequence=row['sequence']):
                sequence, plain = decrypt_record(H(row['wire_hex']),self.key(row),sequence=row['sequence'])
                self.assertEqual(sequence,row['sequence'])
                if row['version']==0x304:
                    plain, content_type, padding = tls13_content(plain)
                    self.assertEqual((content_type,padding),(23,0))
                self.assertEqual(plain,H(row['plaintext_hex']))

    def test_recovery_tries_keys_fairly_and_excludes_inner_type_from_export(self):
        keys=[self.key(self.records[case*2]) for case in range(4)]
        with TemporaryDirectory() as directory:
            output=Path(directory);(output/'tls').mkdir()
            recovery=TLSRecovery(None,output,keys)
            for row in self.records:recovery.consume(H(row['wire_hex']),{'kind':'fixture'})
            result=recovery.result();self.assertEqual(result['authenticated_records'],8)
            expected={H(row['plaintext_hex']) for row in self.records}
            self.assertEqual({(output/row['plaintext_file']).read_bytes() for row in result['records']},expected)

    def test_wrong_sequence_or_modified_record_never_authenticates(self):
        for row in self.records[4:]:
            for raw,sequence in ((H(row['wire_hex']),0),(H(row['wire_hex'])[:-1]+b'\0',row['sequence'])):
                with self.assertRaises(InvalidTag):
                    decrypt_record(raw,self.key(row),sequence=sequence)

    def test_large_sequence_span_obeys_global_budget_without_expanding_list(self):
        row=self.records[4]
        with TemporaryDirectory() as directory:
            output=Path(directory);(output/'tls').mkdir()
            recovery=TLSRecovery(None,output,[self.key(row,current_sequence=1<<63)],max_attempts=3)
            with patch.object(AESGCM,'ghash',autospec=True,side_effect=AESGCM.ghash) as ghash:
                recovery.consume(H(row['wire_hex']),{'kind':'fixture'})
                self.assertEqual(ghash.call_count,1)
            self.assertEqual(recovery.stats['authentication_attempts'],3)
            self.assertEqual(recovery.stats['authentication_limit_reached'],1)
            self.assertFalse(recovery.records)

    def test_invalid_authenticated_inner_plaintext_is_rejected(self):
        self.assertEqual(tls13_content(b'data\x17\0\0'),(b'data',23,2))
        for data in (b'',bytes(12),b'data\x01',b'x'*16385+b'\x17'):
            with self.assertRaises(EvidenceError):tls13_content(data)


if __name__ == '__main__':
    unittest.main()
