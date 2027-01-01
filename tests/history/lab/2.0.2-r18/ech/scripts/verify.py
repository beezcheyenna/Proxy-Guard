if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json,re
get=lambda p:json.loads(P(p).read_text())
package=get('build/result.json')
cases=[]
for case in sorted(P('box').glob('*/case.json')):
    obj=get(case)
    fw=obj['fw']
    label=obj['scenario']
    ev=case.parent/fw/'evidence'
    assert obj['verified'] and obj['result']=='executed' and obj[fw]['exit']==0
    assert obj['tests'] and set(obj['tests'].values())=={0}
    info=get(ev/'install.json')
    assert info['package_sha256']==package['sha256'] and info['native']==package['module_sha256']
    assert info['release']==18 and info['files']==105
    ilog=(ev/'install.log').read_text()
    assert 'PASS network/firewall/DHCP unchanged' in ilog
    assert 'Not found' not in ilog
    rec={'fw':fw,'scenario':label,'install':info['package'],'status':'ok','path':str(ev)}
    if label=='upgrade':
        assert 'from 2.0.2-17 to 2.0.2-18' in ilog and 'preserved custom timeout' in ilog
        assert 'preserved custom configuration hash' in ilog and 'resolve_conffiles' in ilog
    if label!='authenticated':
        ech=(ev/'ech.log').read_text().splitlines()
        assert ech[-1].startswith('PASS ECH') and len(ech)==26
        for name,match in [('positive','TLSv1.3 1 hb.pghb.app cloudflare-ech.com X25519MLKEM768'),('rotate',"'accepted', 'ok'"),('reject',"'fallback', 'ok'"),('badcert-plain','transport_error'),('tls12-plain','transport_error'),('web','TLSv1.2')]:
            assert match in next(x for x in ech if x.startswith(name+' '))
        tls=(ev/'tls.log').read_text()
        assert len(re.findall('^PASS ',tls,re.M))==20
        prot=(ev/'protocol.log').read_text()
        assert all('PASS '+str(n)+' ' in prot for n in [267,76,62,55])
        rec.update(ech_cases=25,classic_tls_cases=20,protocol_checks=460)
    else:
        auth=(ev/'authenticated.log').read_text().splitlines()
        assert auth[-1].startswith('PASS authenticated') and len(auth)==8
        assert "'accepted', 'ok'] 61" in auth[0] and "'accepted', 'ok'] 21" in auth[1]
        rec.update(auth_official=60,auth_full=20,rotation=True,negative_cache=True)
    cases.append(rec)
assert len(cases)==6 and len({(c['fw'],c['scenario']) for c in cases})==6
assert json.loads(P('checks/vm.jsonl').read_text().splitlines()[-1])['count']==0
assert P('checks/after.txt').read_bytes()==P('checks/before.txt').read_bytes()
assert 'Ran 40 tests' in P('logs/unit.log').read_text() and P('logs/unit.log').read_text().endswith('OK\n')
assert '0 error(s).' in P('logs/docs.log').read_text()
assert 'PASS identical' in P('logs/repack.log').read_text()
for c in cases:print(c['fw'],c['scenario'],c['status'])
P('checks/verified.json').write_text(json.dumps(dict(package=package,cases=cases),indent=2)+'\n')
