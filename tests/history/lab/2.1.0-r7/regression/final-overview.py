if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv, json, statistics, math, hashlib, collections
read=lambda p:list(csv.DictReader(P('logs' if p=='isolation' else 'report',p+'.tsv').open(),delimiter='\t'))
def stats(rows,k):
 a=sorted(float(x[k]) for x in rows)
 return dict(n=len(a),median=statistics.median(a),p95=a[math.ceil(len(a)*.95)-1],peak=a[-1],gt40=sum(v>40 for v in a))
def group_by(rows,k):return dict(collections.Counter(x[k]for x in rows))
jobs=[x.split() for x in P('logs/jobs.log').read_text().splitlines() if ' end ' in x]
assert len(jobs)==74 and len(set(x[2]for x in jobs))==74
first=[j[2] for j in jobs if j[3]!='0']
retests={}
for k in first:
 logs=[p for p in P('logs').glob(k+'-retry*.log')if f'end {k} 0' in p.read_text()]
 assert logs,k
 retests[k]=[p.name for p in logs]
current='2.1.0-r7'
allrows=read('exit-timings')
runs=read('r7-intervals')
assert len(runs)==286 and all(r['version']==current for r in runs)
assert len({r['raw_sha256']for r in runs})==286
assert all(hashlib.sha256(P(r['file']).read_bytes()).hexdigest() in {s['raw_sha256']for s in runs} for r in allrows if r['version']==current)
controls=[r for r in allrows if r['version']=='2.1.0-r1']
assert len(controls)==64
pair=[r for r in runs if r['group']in ('synced','contention')]
assert len(pair)==64
matched=[pair,controls]
key=lambda x:(x['group'],x['fw'],x['client'],x['target'],x['trial'])
assert collections.Counter(map(key,pair))==collections.Counter(map(key,controls))
assert all(int(row['holes'])==0 for row in runs)
stats1={name:stats(runs,name) for name in ('stop_ms','signal_ms','last_tx_ms','last_live_bound_ms','nft_notification_ms','exit_observed_ms','maxgap_ms')}
peaks={name:max(runs,key=lambda r:float(r[name]))for name in stats1}
gates=[x for x in read('lock-boundaries') if x['version']==current and x['result']=='executed']
assert len(gates)==16 and all(r['during_lock_checked']=='True' and r['late_gate_closed']=='True' and float(r['lock_remaining_ms'])>0 for r in gates)
phases=read('recovery-stages')
restarts=[float(z['first_allow_s'])for z in phases if z['group']=='stress27'and(z['stage']=='on-restart' or z['stage'].removeprefix('restart-').isdigit())]
assert len(restarts)==20 and all(x['ok']=='True' for x in phases)
boots=read('boot-recovery')
assert len({x['boot_id_sha']for x in boots})==8
boot={k:[float(a['first_allow_s'])for a in sorted(boots,key=lambda z:z['stage']) if a['client']==k and a['phase']=='reboot']for k in ('pwxr','pwsr')}
assert all(len(v)==3 for v in boot.values())
failed=[x for x in read('firmware-cases') if x['result']!='executed']
assert all(any(r['result']=='executed' and all(r[k]==q[k]for k in ('firmware','scenario'))for r in read('firmware-cases'))for q in failed)
ech_logs=[]
for path in sorted(P('h2time/runs').glob('*is24-none-upgrade-*/is24/evidence/ech.log')):
 c=json.loads((path.parents[2]/'case.json').read_text())
 if c['result']=='executed' and c['verified'] and not any(c['tests'].values()):ech_logs.append(path)
 else:print('Preserved ECH failed run',path)
assert len(ech_logs)>=1
ech=[line.split() for line in ech_logs[-1].read_text().splitlines() if line.startswith('MEASURE ')]
assert len(ech)==24 and all(line[5:9]==['28','0','attempted','transport_error']for line in ech)
data=read('ui')
assert len(data)==126 and len(read('screens'))==380 and all(x['same_image']=='True'for x in data)
def pct(n):return {k:round(v,6)for k,v in n.items()}
summary=dict(executed=len(jobs),first_failed=first,retested=retests,initial_incomplete=failed,primary=stats1,peaks=peaks,
 versions={'r1':stats(controls,'stop_ms'),'r7':stats(pair,'stop_ms')},
 gate_min_remaining=min(float(r['lock_remaining_ms'])for r in gates),
 on_restart=[len(restarts),min(restarts),max(restarts)],recovery=group_by(phases,'group'),boots=boot,
 stopped_task={r['delayed']:float(r['first_allow_s'])for r in read('stalled-task')},
 pw27=group_by(read('results'),'setting'),ui=len(data),screens=len(read('screens')),guests=group_by(read('isolation'),'completion'),
 targets=group_by(runs,'target'),fw=group_by(runs,'fw'),
 over40=[r for r in runs if float(r['stop_ms'])>=40],
 timing_ech=dict(total=len(ech),dns=max(float(row[3])for row in ech),origin=max(float(row[4])for row in ech),elapsed=max(float(row[1])for row in ech)))
P('report/summary-r7.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n')
print('verified',len(runs),'candidate',stats1['stop_ms'],'paired',summary['versions'])
