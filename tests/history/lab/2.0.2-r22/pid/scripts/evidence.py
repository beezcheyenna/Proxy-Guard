if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,csv
R=P('checks')
def read(f):return json.loads(f.read_text())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
pkg=read(R/'result.json')
assert pkg['sha256']=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c' and pkg['bytes']==2038035
assert sha(P('ipk')/pkg['filename'])==pkg['sha256']
assert (P('ipk')/'SHA256SUMS').read_bytes()==(R/'SHA256SUMS').read_bytes()
assert sha(R/'logs/source.sha256')=='2ec66433ce0a68570ff862b7104432729e6d7b5cf7af7bf4b101ab9a3c9f2be8'
assert 'PASS pilot vs final' in (R/'logs/compare-pilot.log').read_text()
f=R/'first/udp-r21'
inst=read(f/'install.json')
assert inst['package_sha256']=='63efd5e0f7e6ff8141de3e84cdf128b3b255ecf87146dcac835a717e3f6fec1f'
assert inst['package']=='2.0.2-21'
assert sha(P('scripts/net/life/udp_retry_order.py')) in (f/'media.sha256').read_text()
base=(f/'udp-order.log').read_text().splitlines()
for n,case in enumerate(('denied','partial','associate-denied','eof','stall')):
    assert base[n].split()[:2]==['FAIL' if n<3 else 'PASS',case] and 'received passed true 1 2 false' in base[n]
assert (R/'logs/edge.log').read_text().count('PASS')==6
assert (R/'logs/elf.log').read_text().count('GNU_STACK')==3 and 'RWE' not in (R/'logs/elf.log').read_text()
def files(p):return dict((s.split('  ',1)[1],s[:64])for s in p.read_text().splitlines())
a,b=files(R/'first/fixture/source.sha256'),files(R/'logs/source.sha256')
assert set(a)==set(b) and [k for k in a if a[k]!=b[k]]==['./tests/net_loopback.py']
expected=read(R/'files.json')['luci-app-proxy-guard']['files']
for f in sorted((R/'clients/r22').glob('*/case.json')):
    c=read(f)
    assert pkg['sha256']==c['ipk']
    for file in ['proxy_guard_observe.so','fast-watch.uc','fast-state.uc']:
        ok=next(h for path,h in expected.items() if path.endswith('/'+file))
        assert ok in (f.parent/(file+'.txt')).read_text()
for f in sorted((R/'router').glob('*/case.json')):
    c=read(f)
    assert c[c['fw']]['exit']==0
    cmd=c[c['fw']]['command']
    assert cmd[cmd.index('-nic')+1]=='none' and cmd.count('-netdev')==1
    dev=cmd[cmd.index('-netdev')+1]
    assert dev.startswith('stream,id=only,server=on,addr.type=unix,addr.path=') and dev.endswith('/link')
    if c['scenario'] in ('fresh','upgrade'):
        assert all(('PASS '+case) in (f.parent/'udp-order.log').read_text() for case in ['denied','partial','associate-denied','eof','stall'])
rows=[s for s in csv.DictReader((R/'timings.tsv').open(),delimiter='\t') if s['version']=='r22']
assert len(rows)==30
reps=[s for s in csv.DictReader((R/'timings.tsv').open(),delimiter='\t') if s['version']=='repeat']
assert len(reps)==4 and len(set(r['file'] for r in rows+reps))==34
print('PASS hashes, observer and fast-watch files, r21 false positives and corrected order, firmware network isolation, hardening and extra C tests')

