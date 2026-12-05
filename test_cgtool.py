import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
import main as m

class Regression(unittest.TestCase):
    def test_depth(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'link').symlink_to(p)
            self.assertEqual(len(list(m.iter_disk(p,0,False))),1)
    def test_psi(self):
        s={'system':{},'pressure':{'cpu':{'some':{'avg10':30},'full':{'avg10':0}}}}
        a=SimpleNamespace(memory_pct=90,disk_pct=90,inode_pct=90,psi_avg10=20)
        self.assertEqual(m.health_findings(s,a)[0]['metric'],'cpu.some.avg10')
    def test_identity(self):
        a=[{'iface':'a','rx_bytes':10},{'iface':'b','rx_bytes':20}]
        b=[{'iface':'b','rx_bytes':20},{'iface':'a','rx_bytes':12}]
        self.assertEqual(m.diff_numbers(a,b)[0]['delta'],2)
    def test_block(self):
        a={'sda':[0]*11}; b={'sda':[1,0,2,4,0,0,0,0,0,10,10]}
        self.assertEqual(m.block_delta(a,b,1)['sda']['read_bytes_s'],1024)
    def test_cpu(self):
        self.assertEqual(m.cpu_delta({'cpu':[0]*8},{'cpu':[20,0,0,80,0,0,0,0]})['cpu']['busy_pct'],20)

if __name__=='__main__':
    unittest.main()
