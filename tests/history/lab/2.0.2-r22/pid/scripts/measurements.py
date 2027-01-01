if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv, json, re, sys
from collections import Counter
from statistics import median
R=P('checks')
read=lambda p:json.loads(p.read_text())
def lines(d,name):
    p=d/(name+'.jsonl')
    return [json.loads(s) for s in p.read_text().splitlines()] if p.is_file() else []
app={'pwxr':'PassWall','pwsr':'PassWall','p2x':'PassWall2','p2s':'PassWall2','ocr':'OpenClash','nkr':'Nikki','hpr':'HomeProxy'}
stages={'r20':R/'clients/r20','r21':R/'clients/r21','pilot':R/'pilot','r22':R/'clients/r22'}
hs={'r21':'63efd5e0f7e6ff8141de3e84cdf128b3b255ecf87146dcac835a717e3f6fec1f',
    'pilot':read(R/'first/result.json')['sha256'],'r22':'5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'}
if 'pilot' in sys.argv:del stages['r22']
elif (R/'clients/repeat').is_dir():
    stages['repeat']=R/'clients/repeat'
    hs['repeat']=hs['r22']
def write(file,rows):
    with (R/file).open('w') as f:
        writer=csv.DictWriter(f,delimiter='\t',fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
timings=[]; cases=[]
for ver,root in stages.items():
    for file in sorted(root.glob('*/case.json')):
        c=read(file);d=file.parent;scene=c['scenario'].split('-')[0];client=c['client']
        current=ver in ('pilot','r22','repeat')
        if ver!='r20':assert c['ipk']==hs[ver]
        installed=(d/'versions.txt').read_text()
        assert 'luci-app-proxy-guard - 2.0.2-'+('22' if current else ver[1:]) in installed
        assert '24.10.8' in installed and '6.6.144' in installed
        assert c['verified'] and c['result']=='executed' and c['vm']['exit']==0 and c['vm']['boot']
        assert c['ipk'] in c['kit'].values() and 'isolated' in c['vm']['nic']
        if current:
            assert (d/'proxy_guard_observe.so.txt').read_text().split()[0]=='0fcfd370c5602544fb63196c46258ec673bd9a2ce9739836d00a560d7ae8305f'
        watch=lines(d,'watch')
        assert watch
        if ver!='r20':
            for w in watch:
                assert w['core']['pid'] in w['bindings'] and w['info']['error']==0,(d,w)
                assert not (set(map(int,re.findall(r'/proc/(\d+)',w['dns'] or '')))-{w['core']['pid']})&set(w['bindings']),(d,w)
        data=dict(version=ver,fw=c['fw'],client=app[client],program=P(watch[0]['core']['exe']).name,case=scene)
        log=(d/'assertions.log').read_text()
        if scene=='update':
            assert lines(d,'replacement')[0]['unchanged']
            obs=lines(d,'update')
            settled=[u for u in obs if u['tag']=='settle']
            assert len(settled)==22 and all(x['exe'].endswith(' (deleted)') for x in settled)
            if client.startswith('p2'):
                assert settled[-1]['holding'] and not settled[-1]['gate']
            elif current:
                assert all(x['gate'] and x['core'] in x['pids'] and x['info']['cores'] and x['info']['error']==0 for x in settled)
                assert obs[-1]['tag']=='after' and obs[-1]['holding'] and not obs[-1]['gate'] and obs[-1]['last']['core']
            else:
                assert settled[-1]['gate'] and not settled[-1]['info']['cores']
        if scene=='reload':
            u=lines(d,'fw4check')[0]
            assert u['fw4']==u['bench']==0 and u['same'] and u['trip1']>u['trip0']
        if scene in ('restart','modes'):
            steady=lines(d,'steady')[-1]
            assert steady['stable']==steady['samples']==80
            if scene=='restart':
                runs=lines(d,'restart')
                assert len(runs)==2 and all(s['dropped'] and s['ready'] and s['ran']==0 for s in runs)
                assert runs[0]['old']!=runs[1]['old']
            else:
                assert [r['gate'] for r in lines(d,'cycle') if r['event'] in ('monitor','guard')]==[False,True]*2
        if scene=='observe':assert 'PASS service monitoring disabled' in log and 'PASS monitor observes exit without firewall' in log
        if scene=='standard':assert 'PASS revalidated under wait' in log
        measures=sorted(d.glob('*-measure.json'))
        if current and not measures:
            assert scene in ('observe','restart','modes') or (scene=='update' and client=='p2x')
        cases.append({**data,'measurements':len(measures),'ipk':c['ipk'],'evidence':str(d)})
        for p in measures:
            m=read(p);role=p.name.split('-')[0]
            assert any(m['pid'] in x['bindings'] for x in watch)
            if scene not in ['reload','update']:
                a=next(x for x in lines(d,'after') if x['kind']==role)
                assert a['rc']==0 and a['trip']>a['old'] and a['holding'] and a['last'][role]
                assert 'service_ifaces' in a['gate'] and 'br-lan' not in a['gate']
                counts=next(x for x in lines(d,'counters') if x['trial']==role)
                assert any(re.search(r'packets [1-9]\d* .*drop.*proxy-guard:services',line) for line in counts['lines'])
            unlock=''
            if scene in ('lock','busy'):
                items=[x for x in lines(d,'contention') if x['target']==m['pid']]
                held=next(x['ns'] for x in items if x['action']=='locked')
                free=next(x['ns'] for x in items if x['action']=='unlocked')
                assert held<m['kill_ns']<m['exit_ns']<free
                if current:assert m['flush_ns']<free
                unlock=round((free-m['exit_ns'])/1e6,3)
            assert m['kill_ns']<=m['last_live_ns']<=m['exit_ns'] and m['flush_ns']>0
            assert set(m['paths'])=={'tcp4','tcp6','udp4','udp6'}
            paths=m['paths'].values()
            assert all(x['last']>=35 and x['sent']-x['last']>12 and x['end_tx']>m['flush_ns']+130000000 and x['end_tx']>x['first_missing_tx']>x['last_tx'] for x in paths),p
            missed=max(x['first_missing_tx'] for x in paths)
            delta=lambda t:round((t-m['exit_ns'])/1e6,4)
            timings.append({**data,'role':role,'pid':m['pid'],'block_ms':delta(missed),'flush_ms':delta(m['flush_ns']),
                 'last_tx_ms':delta(max(x['last_tx'] for x in paths)),'last_rx_ms':delta(max(x['last_rx'] for x in paths)),
                 'exit_width_ms':-delta(m['last_live_ns']),'signal_to_block_ms':round((missed-m['kill_ns'])/1e6,4),
                 'unlock_ms':unlock,'maxgap_ms':m['maxgap_ns']/1e6,'holes':sum(x['holes'] for x in paths),
                 **{k+'_ms':delta(v['first_missing_tx']) for k,v in m['paths'].items()},'file':str(p)})
write('timings.tsv',timings)
write('client-cases.tsv',cases)
for ver in stages:
    cs=[r for r in cases if r['version']==ver]
    rows=[r for r in timings if r['version']==ver]
    print(ver,len(cs),'cases',len(rows),'measurements; missing before cutoff',sum(x['holes'] for x in rows))
    for group in ['lock','busy','update','reload','others']:
        vals=[x['block_ms'] for x in rows if (x['case'] not in ('lock','busy','update','reload') if group=='others' else x['case']==group)]
        if vals:print(' ',group,len(vals),min(vals),median(vals),max(vals))
    if ver=='repeat':
        assert len(cs)==2 and len(rows)==4 and {r['case'] for r in rows}=={'tproxy','ss'}
        for q in cs:
            original=next(p for p in cases if p['version']=='r22' and all(p[k]==q[k] for k in ('fw','client','program','case')))
            a,b=[read(P(s['evidence'])/'case.json')for s in (original,q)]
            assert a['kit']==b['kit'] and a['vm']['base']==b['vm']['base']
            assert {k:v for k,v in a['media'].items() if k!='kit.raw'}=={k:v for k,v in b['media'].items() if k!='kit.raw'}
    if ver=='r22':
        assert len(cs)>=24 and len(set(r['client'] for r in rows))==5
        assert set(r['program'] for r in rows)>={'xray','sing-box','mihomo','clash_meta','sslocal','naive','hysteria'}
        assert Counter((x['client'],x['case'],x['fw']) for x in cs) == Counter((x['client'],x['case'],x['fw']) for x in cases if x['version']=='pilot')

