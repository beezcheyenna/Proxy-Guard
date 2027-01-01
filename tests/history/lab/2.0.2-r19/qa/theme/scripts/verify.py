if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib
R=P('checks')
read=lambda p:json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
pkg=read(R/'result.json')
base='31fd04e699a75ede0eecee92202263afbd2d3b9f9c8f8baf190c72fabc653ed2'
assert pkg['sha256']==(R/'SHA256SUMS').read_text().split()[0]
assert pkg['module_sha256']=='1f9a0e8145003eb46f63330cb4817ef14a76e7ce5ca26324caf987489f4faa63'
assert (R/'logs/source.sha256').read_bytes()==(R/'logs/server.sha256').read_bytes()
assert len((R/'logs/source.sha256').read_text().splitlines())==402
assert 'Ran 40 tests' in (R/'logs/tools.log').read_text() and (R/'logs/tools.log').read_text().strip().endswith('OK')
for name in ['setup_ui_test','ui_test','i18n_test']:
    assert 'PASS ' in (R/'logs'/(name+'.log')).read_text(),name
rows=list(csv.DictReader((R/'logs/ipk.tsv').open(),delimiter='\t'))
assert len(rows)==111 and sum(r['changed']=='1' for r in rows)==3
assert 'PASS same permissions' in (R/'logs/ipk-check.log').read_text()
result=[]
for suite,groups in [('router',['fresh','upgrade','authenticated']),('ui',['current'])]:
    evidence=list((R/suite).glob('*/case.json'))
    assert len(evidence)==len(groups)*2
    done=set()
    for file in sorted(evidence):
        c=read(file);d=file.parent
        fw,mode=c['fw'],c['scenario']
        assert c['result']=='executed' and c['verified'] and c['variant']=='2.0.2-r19'
        assert not (d/'runner-error.txt').exists()
        assert mode in groups and fw in ('is24','ow24') and (fw,mode) not in done
        done.add((fw,mode))
        run=c['steps'] if suite=='ui' else c['tests']
        assert run and all(v==0 for v in run.values())
        log=lambda name:(d/(name+'.log')).read_text()
        if suite=='ui':
            assert set(run)=={'candidate','touch','live'} and c['r18']==base and c['r19']==pkg['sha256']
            assert 'from 2.0.2-18 to 2.0.2-19' in (d/'install-19.txt').read_text()
        else:
            inst=read(d/'install.json')
            assert inst['package_sha256']==pkg['sha256'] and inst['files']==105 and inst['native']==pkg['module_sha256']
            assert inst['release']==19 and inst['package']=='2.0.2-19'
            assert 'PASS network/firewall/DHCP unchanged' in log('install') and 'mismatches []' in log('install')
            assert 'not found' not in log('install').lower() and pkg['module_sha256'] in log('finish')
            if mode=='upgrade':
                assert base in log('install') and 'PASS preserved custom configuration hash' in log('install') and 'PASS preserved custom timeout' in log('install')
            if mode=='authenticated':
                assert 'PASS authenticated SOCKS5h' in log('authenticated') and '60 consecutive ordinary and 20 diagnostic ECH requests' in log('authenticated')
                assert 'PASS atomic timed ifname grants, isolation, rollback, expiry and invalid arguments' in log('permit')
                assert all(('PASS '+str(n)+' ') in log('status') for n in [22,14,63,19,12])
                assert len([s for s in log('status').splitlines() if s.endswith('_test')])==7
            else:
                assert all(('PASS '+str(n)+' ') in log('protocol') for n in (267,76,62,55))
                assert len(log('ech').splitlines())==26 and 'PASS ECH and TLS verification' in log('ech')
                assert "TLSv1.3 1 hb.pghb.app cloudflare-ech.com X25519MLKEM768" in log('ech')
                assert len([s for s in log('tls').splitlines() if s.startswith('PASS ')])==20
        result.append([fw,mode,d.name,round(c['finished']-c['started'],1),','.join(run),pkg['sha256']])
    states=[json.loads(x) for x in (R/suite/'guests.jsonl').read_text().splitlines()]
    peak=max(x['count'] for x in states)
    print(suite,'peak guests',peak,'last',states[-1]['count'],'cases',len(evidence))
    assert peak<=8 and states[-1]['count']==0
    assert not [x for x in states if x['event'] in ['excess-abort','external-excess']]
with (R/'runs.tsv').open('w') as fd:
    writer=csv.writer(fd,delimiter='\t')
    writer.writerow(['firmware','scenario','case','duration_seconds','passed','ipk_sha256'])
    writer.writerows(sorted(result))
u=read(R/'ui.json')
assert u['checks']==126 and not u['review']
assert u['classes']=={'notice':30,'warning':60,'danger':36}
assert u['identical_png']['warning']==60 and u['identical_png']['danger']==36
shots=sorted(P('output/playwright').glob('*/*/*.png'))
(R/'shots.sha256').write_text(''.join(sha(p)+'  '+str(p)+'\n' for p in shots))
print('PASS',len(result),'isolated cases,',u['checks'],'panel pairs,',len(shots),'PNG files;',pkg['sha256'])
