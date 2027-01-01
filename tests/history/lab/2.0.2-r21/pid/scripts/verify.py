if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib
R=P('checks')
read=lambda p:json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
pkg=read(R/'result.json')
base='d190568575c1dc82f57fdf671337061469fda1d06604d8b2347c1fc029fcb87f'
assert pkg['sha256']==(R/'SHA256SUMS').read_text().split()[0]
assert pkg['module_sha256']=='ff04bda926d4e02efe3155be51c21c0fc67e2ca52217e1e8e2e297abdff6eed0'
assert (R/'logs/source.sha256').read_bytes()==(R/'logs/server.sha256').read_bytes()
assert len((R/'logs/source.sha256').read_text().splitlines())==408
assert 'Ran 40 tests' in (R/'logs/tools.log').read_text() and (R/'logs/tools.log').read_text().strip().endswith('OK')
for name in ['setup_ui_test','ui_test','i18n_test']:
    assert 'PASS ' in (R/'logs'/(name+'.log')).read_text(),name
rows=list(csv.DictReader((R/'logs/ipk.tsv').open(),delimiter='\t'))
assert len(rows)==112 and sum(r['changed']=='1' for r in rows)==7
assert 'PASS unchanged package dependencies' in (R/'logs/ipk-check.log').read_text()
result=[]
for suite,groups in [('router',['fresh','upgrade','authenticated','cache']),('ui',['current'])]:
    evidence=list((R/suite).glob('*/case.json'))
    assert len(evidence)==len(groups)*2
    done=set()
    for file in sorted(evidence):
        c=read(file);d=file.parent
        fw,mode=c['fw'],c['scenario']
        assert c['result']=='executed' and c['verified'] and c['variant']=='2.0.2-r21'
        assert not (d/'runner-error.txt').exists()
        assert mode in groups and fw in ('is24','ow24') and (fw,mode) not in done
        done.add((fw,mode))
        run=c['steps'] if suite=='ui' else c['tests']
        assert run and all(v==0 for v in run.values())
        log=lambda name:(d/(name+'.log')).read_text()
        if suite=='ui':
            assert set(run)=={'candidate','touch','live'} and c['r20']==base and c['r21']==pkg['sha256']
            assert 'from 2.0.2-20 to 2.0.2-21' in (d/'install-21.txt').read_text()
        else:
            inst=read(d/'install.json')
            assert inst['package_sha256']==pkg['sha256'] and inst['files']==106 and inst['native']==pkg['module_sha256']
            assert inst['release']==21 and inst['package']=='2.0.2-21'
            assert 'PASS network/firewall/DHCP unchanged' in log('install') and 'mismatches []' in log('install')
            assert 'not found' not in log('install').lower() and pkg['module_sha256'] in log('finish')
            if mode=='upgrade':
                assert base in log('install') and 'PASS preserved custom configuration hash' in log('install') and 'PASS preserved custom timeout' in log('install')
            if mode=='cache':
                assert 'PASS authenticated H2 120/120 ECH' in log('cache')
                assert 'PASS missing configuration reused' in log('cache') and 'PASS query skipped' in log('cache')
                assert 'PASS cache permissions' in log('cache')
            elif mode=='authenticated':
                assert 'PASS authenticated SOCKS5h' in log('authenticated') and '60 consecutive ordinary and 20 diagnostic ECH requests' in log('authenticated')
                assert 'PASS atomic timed ifname grants, isolation, rollback, expiry and invalid arguments' in log('permit')
                assert all(('PASS '+str(n)+' ') in log('status') for n in [22,14,63,19,12])
                assert len([s for s in log('status').splitlines() if s.endswith('_test')])==7
            else:
                assert all(('PASS '+str(n)+' ') in log('protocol') for n in (267,76,62,55))
                assert 'PASS 457 fast state assertions' in log('regression')
                assert 'PASS direct service revocation preserves heartbeat' in log('regression')
                assert 'PASS 434 upstream log language assertions' in log('regression')
                assert len(log('ech').splitlines())==27 and 'PASS ECH and TLS verification' in log('ech')
                assert "TLSv1.3 1 hb.pghb.app cloudflare-ech.com X25519MLKEM768" in log('ech')
                assert len([s for s in log('tls').splitlines() if s.startswith('PASS ')])==37
                assert 'PASS OpenSSL default key shares' in log('tls')
                assert 'PARTIAL PASS' not in log('tls')
                assert len(log('h2').splitlines())==18 and 'PASS ECH and HTTP/2 on all paths' in log('h2')
                assert 'PASS original UDP reply' in log('loopback')
                tls={t['case']:t for t in map(json.loads,(d/'tls-results.jsonl').read_text().splitlines())}
                assert len(tls)==36
                for name in ('ordinary_default','official13','diagnostic13'):
                    assert tls[name]['established']==[['TLSv1.3','X25519MLKEM768']]
                assert not tls['reject_official_tls12']['established'] and not tls['reject_diagnostic_tls12']['established']
                assert tls['ordinary_tls12']['established'][0][0]=='TLSv1.2'
                for line in log('h2').splitlines()[:4]:
                    assert "'accepted'" in line and "'HTTP/2'" in line and 'cloudflare-ech.com' in line
                assert "'HTTP/1.1'" in log('h2')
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
assert u['identical_png']==u['classes']
shots=sorted(P('output/playwright').glob('*/*/*.png'))
(R/'shots.sha256').write_text(''.join(sha(p)+'  '+str(p)+'\n' for p in shots))
print('PASS',len(result),'isolated cases,',u['checks'],'panel pairs,',len(shots),'PNG files;',pkg['sha256'])
