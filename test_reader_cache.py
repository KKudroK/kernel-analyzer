import io
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from kernel_analyzer.common.capture import DumpCase, Range, EvidenceError
from kernel_analyzer.recovery.mapped_file_recovery import PageWalker

class ReaderCacheTests(unittest.TestCase):
 def make_case(self,path):
  c=DumpCase.__new__(DumpCase);c.image=path;c._image_stream=None;c._read_lock=threading.RLock()
  c.ranges=[Range(0,4096,'selected',0),Range(4096,8192,'policy_excluded')];c.starts=[0,4096]
  return c
 def test_reuse_close_reopen_and_truncation(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'image';p.write_bytes(b'\0'*32+b'A'*4096)
   with self.make_case(p) as c:
    self.assertEqual(c.read_physical(0,8),b'A'*8);handle=c._image_stream
    self.assertEqual(c.read_physical(64,8),b'A'*8);self.assertIs(handle,c._image_stream)
    c.close();self.assertTrue(handle.closed)
    self.assertEqual(c.read_physical(0,8),b'A'*8)
    with p.open('r+b') as out:out.truncate(36)
    with self.assertRaises(EvidenceError):c.read_physical(0,8)
 def test_holes_not_fabricated(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'image';p.write_bytes(b'\0'*32+b'A'*4096)
   with self.make_case(p) as c:
    with self.assertRaises(EvidenceError):c.read_physical(4092,8)
    with self.assertRaises(EvidenceError):c.read_physical(9000,8)
 def test_table_cache_preserves_exact_entry_proofs(self):
  class Case:
   def __init__(self):self.calls=[]
   def read_physical(self,a,n):self.calls.append((a,n));return b''.join(struct.pack('<Q',i) for i in range(512))[a:a+n]
   def spans(self,a,n):return [{'address':a,'bytes':n}]
  c=Case();out=io.StringIO();w=PageWalker(c,out)
  self.assertEqual(w.entry(8),(1,0));self.assertEqual(w.entry(16),(2,1));self.assertEqual(w.entry(8),(1,0))
  self.assertEqual(c.calls,[(0,4096)]);self.assertEqual(len(out.getvalue().splitlines()),2)
 def test_sparse_table_falls_back_and_cache_is_bounded(self):
  class Case:
   def read_physical(self,a,n):
    if n==4096 and a==0:raise EvidenceError('partial table')
    return b'\x07'+b'\0'*(n-1)
   def spans(self,a,n):return []
  w=PageWalker(Case(),io.StringIO());w.max_table_pages=1
  self.assertEqual(w.entry(0),(7,0))
  w.entry(4096);w.entry(8192)
  self.assertEqual(list(w.table_pages),[8192]);self.assertEqual(w.entry(4096),(7,1))
