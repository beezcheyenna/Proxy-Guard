if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib
R=P('checks')
read=lambda p:json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
pkg=read(R/'result.json')
base='63efd5e0f7e6ff8141de3e84cdf128b3b255ecf87146dcac835a717e3f6fec1f'
assert pkg['sha256']==(R/'SHA256SUMS').read_text().split()[0]
assert pkg['module_sha256']=='fc46a60c0cf1c183b6e3a66ba55db1afe0546f96a7f14fc1cae802180588709c'
assert (R/'logs/source.sha256').read_bytes()==(R/'logs/server.sha256').read_bytes()
assert len((R/'logs/source.sha256').read_text().splitlines())==409
assert 'Ran 40 tests' in (R/'logs/tools.log').read_text() and (R/'logs/tools.log').read_text().strip().endswith('OK')
for name in ['setup_ui_test','ui_test','i18n_test']:
    assert 'PASS ' in (R/'logs'/(name+'.log')).read_text(),name
rows=list(csv.DictReader((R/'logs/ipk.tsv').open(),delimiter='\t'))
assert len(rows)==112 and sum(r['changed']=='1' for r in rows)==6
assert 'PASS unchanged package dependencies' in (R/'logs/ipk-check.log').read_text()
assert pkg['sha256']=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'
assert (R/'logs/libs.initial').read_bytes()==(R/'logs/libs.final').read_bytes()
assert 'PASS identical to installed candidate' in (R/'logs/repro.log').read_text()
assert 'PASS final package' in (R/'logs/final-ipk.log').read_text()
assert 'FAIL denied' in (R/'first/udp/udp-order.log').read_text()
assert sum('FAIL' in s for s in (R/'first/udp/udp-order.log').read_text().splitlines())==3
assert len(list((R/'first/fixture').glob('*/loopback.log')))==4
for f in (R/'first/fixture').glob('*/loopback.log'):
    assert 'assert self.server.retry_response_sent.wait' in f.read_text()
for name in ['observe','common','permit','inventory','net-udp']:
    assert (R/'logs'/('analyze-'+name+'.log')).stat().st_size==0
for name in ['native','fallback','sanitize']:
    assert 'PASS 48 lifecycles' in (R/'logs'/('pid-'+name+'.log')).read_text()
assert 'FD start=6 peak=9 end=6' in (R/'logs/pid-stress.log').read_text()
result=[]
for suite,groups in [('router',['fresh','upgrade','authenticated','cache']),('ui',['current'])]:
    evidence=list((R/suite).glob('*/case.json'))
    assert len(evidence)==len(groups)*2
    done=set()
    for file in sorted(evidence):
        c=read(file);d=file.parent
        fw,mode=c['fw'],c['scenario']
        assert c['result']=='executed' and c['verified'] and c['variant']=='2.0.2-r22'
        assert not (d/'runner-error.txt').exists()
        assert mode in groups and fw in ('is24','ow24') and (fw,mode) not in done
        done.add((fw,mode))
        run=c['steps'] if suite=='ui' else c['tests']
        assert run and all(v==0 for v in run.values())
        log=lambda name:(d/(name+'.log')).read_text()
        if suite=='ui':
            assert set(run)=={'candidate','touch','live'} and c['r21']==base and c['r22']==pkg['sha256']
            assert 'from 2.0.2-21 to 2.0.2-22' in (d/'install-22.txt').read_text()
        else:
            inst=read(d/'install.json')
            assert inst['package_sha256']==pkg['sha256'] and inst['files']==106 and inst['native']==pkg['module_sha256']
            assert inst['release']==22 and inst['package']=='2.0.2-22'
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
                assert log('generation').count('PASS ')==3 and 'stale generation rejected' in log('generation')
                assert 'PASS 457 fast state assertions' in log('regression')
                assert 'PASS direct service revocation preserves heartbeat' in log('regression')
                assert 'PASS 434 upstream log language assertions' in log('regression')
                assert len(log('ech').splitlines())==27 and 'PASS ECH and TLS verification' in log('ech')
                assert "TLSv1.3 1 hb.pghb.app cloudflare-ech.com X25519MLKEM768" in log('ech')
                assert len([s for s in log('tls').splitlines() if s.startswith('PASS ')])==37
                assert 'PASS OpenSSL default key shares' in log('tls')
                assert 'PARTIAL PASS' not in log('tls')
                assert len(log('h2').splitlines())==18 and 'PASS ECH and HTTP/2 on all paths' in log('h2')
                assert log('udp-order').count('PASS ')==5 and 'FAIL' not in log('udp-order')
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

