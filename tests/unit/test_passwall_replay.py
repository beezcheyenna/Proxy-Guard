"""Tiny fabricated capture records for two offline PassWall control readers."""
import base64
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

READERS = Path(__file__).resolve().parents[1] / 'history' / 'blackhole'


def record(tag, port, *, ipv6=False):
    # Only fields consumed by the readers are populated. No socket is opened.
    header = bytearray(40 if ipv6 else 20)
    header[0] = 0x60 if ipv6 else 0x45
    addr = ipaddress.ip_address('2001:4860:99::20' if ipv6 else '9.9.9.20')
    header[24 if ipv6 else 16:] = addr.packed
    data = tag.encode()
    udp = struct.pack('!4H', port, 23456, 8 + len(data), 0)
    frame = bytes(12) + (b'\x86\xdd' if ipv6 else b'\x08\x00') + header + udp + data
    return struct.pack('<4I', 102, 0, len(frame), len(frame)) + frame


def capture(*records):
    pcap = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b''.join(records)
    return {'pcap': base64.b64encode(zlib.compress(pcap)).decode(),
            'sha256': sha256(pcap).hexdigest(), 'truncated': False}


class OfflineControl(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)

    def rows(self, name, *items):
        (self.path / (name + '.jsonl')).write_text(''.join(json.dumps(x) + '\n' for x in items))

    def trace(self, name, interfaces):
        (self.path / name).write_text(json.dumps({'interfaces': interfaces}))

    def replay(self, reader):
        return subprocess.run([sys.executable, '-I', '-B', str(READERS / reader), str(self.path)],
                              timeout=10, text=True, capture_output=True)

    def test_reused_ports_require_both_observations(self):
        a, b, c = ('QA2-fixed-' + i for i in 'abc')
        self.rows('fixed', *({'tag': k, 'sourceport': 4040, 'ok': True, 'phase': 'warm'}
                              for k in (a, b, c)))
        self.rows('arrivals', {'tag': a, 'source': '10.88.0.1'},
                  {'tag': b, 'source': '2001:4860:99::20'}, {'tag': c, 'source': '203.0.113.8'})
        self.trace('cap', {'br-lan': capture(record(a, 4040), record(b, 4040, ipv6=True),
                                             record(c, 4040)), 'wqa': capture(record(a, 4040))})
        self.trace('peer', {'lo': capture(record(b, 4040, ipv6=True))})
        result = self.replay('reuse.py')
        self.assertEqual(result.returncode, 0, result.stderr)
        for label, proof in [('direct', True), ('proxy', True), ('unknown', False)]:
            self.assertIn(f"('warm', '{label}', {proof}): 1", result.stdout)

    def test_elapsed_window_and_capture_integrity(self):
        inside, outside = 'QA2-beacon-1-4udp', 'QA2-beacon-2-4udp'
        self.rows('milestones', {'step': 'begin-test'},
                  {'step': 'test-end', 't': 1, 'wall': 101, 'rc': 0},
                  {'step': 'end-test', 't': 3, 'wall': 103})
        self.rows('arrivals', *({'tag': k, 'source': '10.77.0.2', 't': 2.3} for k in (inside, outside)))
        self.rows('beacon', {'tag': inside, 't0': 2}, {'tag': outside, 't0': 0.5})
        self.rows('fresh')
        self.rows('states', {'kind': 'sample', 't': 2})
        observed = capture(record(inside, 4040), record(outside, 4040))
        self.trace('cap', {'br-lan': observed, 'wqa': observed})
        result = self.replay('confirm.py')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("{'4udp': 1}", result.stdout)
        self.assertIn(inside, result.stdout)
        self.assertNotIn(outside, result.stdout)
        for invalid in ({'sha256': '0' * 64}, {'truncated': True}):
            self.trace('cap', {'br-lan': {**observed, **invalid}})
            failure = self.replay('confirm.py')
            self.assertNotEqual(failure.returncode, 0)
            self.assertIn('AssertionError', failure.stderr)


if __name__ == '__main__':
    unittest.main()
