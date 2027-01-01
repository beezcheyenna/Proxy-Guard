if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'final-set'
assert w==P.cwd() and o==w/'artifacts/v10'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rows(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def read(n):return json.loads((dest/(n+'.json')).read_text())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,ensure_ascii=False,indent=1)+'\n')
def yes(rows,keys):return all(r[k]=='True'for k in keys for r in rows)
def grid(rs,fields,expected):
 real=[tuple(r[k]for k in fields) for r in rs]
 expect=set(itertools.product(*expected))
 assert len(real)==len(expect) and set(real)==expect,(fields,len(real),len(expect),sorted(expect-set(real))[:5])
def total(rs,key):return sum(int(r[key])for r in rs)
fw=['ow24','ow25','im24','im25','is24','is25']
modes=['web','public']
clients='pwx pws pwxr pwsr p2x p2s nkr nkt hpr hpt oct ocr'.split()
arch=['x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76']
cases=rows('cases')
by={r['job']:r for r in cases}
assert len(cases)==len(by) and set(by)==set(read('case-files'))
reviews={}
def add(k,kind,note,other):
 assert k not in reviews
 reviews[k]={'type':kind,'finding':note,'comparisons':other}
findings=read('rerun-findings')
for job,n in findings.items():
 add(job,n['type'],n['finding'],n['comparisons'])
fail={k for k,r in by.items() if r['passed']!='True'}
assert fail==set(reviews),fail^set(reviews)
review_rows=[]
for k,j in sorted(reviews.items()):
 links=j['comparisons'].split()
 for link in links:
  assert by[link]['passed']=='True' and by[link]['firmware']==by[k]['firmware'],(k,link)
  assert by[link]['parameters']==by[k]['parameters'] and by[link]['test']==by[k]['test'],(k,link)
 review_rows.append(dict(job=k,firmware=by[k]['firmware'],test=by[k]['test'],raw=by[k]['disposition'],**j))
table('reviews',review_rows)
progress=list(o.glob('campaigns/*/progress.json'))
for f in progress:
 entries=json.loads(f.read_bytes())
 assert all(r['state']in ('passed','review')for r in entries),f
 assert sum(k.startswith(f.parent.name+'/')for k in by)==len(entries)
required=dict(critical=14,life=30,compat=84,policy=2,reboots=8,heart=51,wake2=18,cold=12,regression=39,longPair=2,wireAlt=4,socksAlt=4,clientSchedule=2,dnsConfirm=2,pressure=6,protocols=4,power=2,shadowCheck=2,finalMatrix=2,precise=8,focused=16,kernel=10,boundary=11,wireProtocols=12)
for label,count in required.items():
 assert sum(k.startswith(label+'/')for k in by)==count,(label,count)
grid([r for r in cases if r['job'].startswith('life/')],['firmware','test'],[fw,['active_uninstall','package_replacement','standard_install','upgrade','upgrade102']])
builds=rows('builds')
bv=read('build-validation')
grid(builds,['architecture','format'],[arch,['APK','IPK']])
assert yes(builds,['system_loader','TLS','SOCKS5h','UDP','reproducible'])
assert yes([r for r in builds if r['format']=='APK'],['verify_signature','reject_corruption','reject_missing_key'])
assert bv['version']=='2.0.0' and bv['release']==1
assert bv['repaired_tree_sha256']=='ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a'
assert bv['source']['source_digest']=='aea44855fd93bdc16e3ce9d586782375d2a0fe78b0ad6adc6daa457dc362853f'
sums=release/'SHA256SUMS'
assert sha(sums)=='bc2d43b28c38dd784c2ac5ce533f2422050063314f5388a74d989905062efa9a'
expected={r['filename']:r['sha256']for r in builds}
expected.update({'proxy-guard-local.pem':bv['public_key_sha256'],'proxy-guard-source-2.0.0-r1.tar.gz':bv['source']['archive_sha256']})
assert {l.split()[1]:l.split()[0]for l in sums.read_text().splitlines()}==expected
assert all(sha(release/k)==v for k,v in expected.items())
assert set(p.name for p in release.iterdir())==set(expected)|{'SHA256SUMS'}
matrix=rows('clients')
grid(matrix,['firmware','client','mode'],[fw,clients,modes])
assert yes(matrix,['passed']) and all(int(r['checks'])>0 for r in matrix)
cold=rows('cold')
grid(cold,['firmware','mode'],[fw,modes])
assert total(cold,'arrivals')==total(cold,'replies')==0 and yes(cold,['management_access','router_traffic','automatic_recovery'])
assert all(float(r['guard_uptime'])<=float(r['LAN_uptime'])and int(r['paths_restored'])==4 and float(r['stable_seconds'])>=60 for r in cold)
suspend=rows('suspend')
protected=[r for r in suspend if r['rejected_unchanged']=='False']
rejected=[r for r in suspend if r['rejected_unchanged']=='True']
assert len(suspend)==18 and len(protected)==16 and len(rejected)==2
assert all(not r['forwarded_early'] and not r['before_first_success'] and r['wakeup']=='0'for r in rejected)
assert total(suspend,'wakeup')==10 and total(suspend,'direct')==total(protected,'forwarded_early')==0
assert all(int(r['before_first_success'])>0 for r in protected)and total(protected,'before_first_success')>0
arm,network=rows('arm'),rows('arm-network')
for r in (arm,network):grid(r,['architecture','firmware'],[arch[1:],[read('platforms')['firmware'][f]['distribution']for f in fw[:2]]])
assert yes(arm,['installed','kernel_permits','rebooted','uninstalled']) and yes(network,['ok'])
assert all((r['HTTP_204'],r['HTTP_503'],r['recovered_204'])==('allowing','blocked','allowing')for r in network)
ui=rows('luci')
assert len(ui)==138 and yes(ui,['passed'])and len(rows('browsers'))==14
stable=rows('steady')
long=[r for r in stable if r['job'].startswith('longPair/')]
grid(long,['firmware'],[fw[:2]])
assert yes(long,['ok','config_unchanged']) and all(int(r['duration_s'])==1200 and int(r['samples'])>=79 and int(r['wire_tests'])==4*int(r['samples']) and int(r['timed_out'])==int(r['restarts'])==0 for r in long)
traffic=rows('traffic')
alt=[r for r in traffic if r['result']=='passed']
assert len(alt)>=8 and set(r['transport']for r in alt)=={'socks','vless'}
assert all(int(r['existing_failed'])==int(r['schedule_rewrites'])==int(r['guard_drops'])==0 for r in alt)
assert all(int(r['new_failed'])==0 and int(r['total'])>0 for r in alt)
assert all(r['upstream']=='sing-box' for r in alt if r['transport']=='socks')
assert len(rows('source-changes'))==86 and len(rows('optimization-changes'))==27
assert len(rows('test-coverage'))==119
press=rows('dns-stress');assert len(press)==6 and total(press,'failures')==total(press,'errors')==0
power=rows('abrupt-restart');assert len(power)==2 and total(power,'receiver_packets')==0
assert all(int(r['restored'])==4 and float(r['stable_seconds'])>=60 for r in power)
compute={}
for mode,cpus in [('parallel',['1','2','4']),('quiet-',['2'])]:
 prefix='' if mode=='parallel' else mode
 sample=rows(prefix+'cpu-windows')
 profile=rows(prefix+'cpu-runs')
 agg=rows(prefix+'cpu')
 states=['stopped','disabled','web','public','lite']
 grid(profile,['profile','firmware','vCPU'],[['ref1','v7','v10'],fw[:2],cpus])
 grid(sample,['profile','firmware','vCPU','state','window'],[['ref1','v7','v10'],fw[:2],cpus,states,['1','2']])
 grid(agg,['firmware','vCPU','state'],[fw[:2]+['both'],cpus,states])
 assert all(int(r['holding'])==int(r['unstable'])==0 for r in sample)
 compute['parallel' if mode=='parallel' else 'settled']=dict(windows=len(sample),profiles=len(profile),two_vCPU=[dict(state=r['state'],repaired_pct=float(r['repaired_1x_pct']),previous_v2_pct=float(r['previous_2_pct']),previous_change_pct=float(r['change_from_previous_pct']),v2_pct=float(r['version_2_pct']),reduction_pct=float(r['reduction_pct']),goal_pct=float(r['goal_pct']),within_goal=float(r['version_2_pct'])<=float(r['goal_pct']))for r in agg if r['firmware']=='both'and r['vCPU']=='2'and r['goal_pct']])
mem=rows('memory');assert len(rows('memory-windows'))==60
compute['settled']['memory']=[{k:(float(v)if v else None) if k.endswith('_KiB')else v for k,v in r.items() if k!='firmware'}for r in mem if r['firmware']=='both']
notes=dict(raw_case_runs=len(cases),raw_pass=sum(r['passed']=='True'for r in cases),reviewed_initial_runs=len(reviews),reviews_by_type=dict(collections.Counter(r['type']for r in review_rows)),group_counts={f.parent.name:dict(collections.Counter(r['disposition']for r in cases if r['job'].startswith(f.parent.name+'/')))for f in progress})
totals=dict(version='2.0.0',release=1,release_sha256sums_sha256=sha(sums),repaired_tree_sha256=bv['repaired_tree_sha256'],development_tree_sha256=bv['source']['source_digest'],source_archive_sha256=bv['source']['archive_sha256'],signing_public_key_sha256=bv['public_key_sha256'],packages_rebuilt=len(builds),native_elf_count=total(builds,'native_ELF64'),format=['IPK','APK'],architectures=arch,x86_KVM=[r['distribution']for r in read('platforms')['firmware'].values()],arm_TCG=dict(install_reboot_uninstall=len(arm),verified_network=len(network),physical_devices=0,fixture_retries=sum(not r['ok']for r in read('arm-trials'))),client_modes=len(matrix),client_assertions=total(matrix,'checks'),lifecycle=30,critical_faults=14,checkpoint_reboots=8,browser_scenarios=len(ui),cold_boot=dict(cases=len(cold),attempts=total(cold,'attempts'),early_arrivals=total(cold,'arrivals'),early_replies=total(cold,'replies'),minimum_stable_s=min(float(r['stable_seconds'])for r in cold)),suspend=dict(cases=len(suspend),S3=total(suspend,'wakeup'),guest_kernel=sorted({r['kernel']for r in suspend}),attempts_before_check=total(protected,'before_first_success'),early_proxy=0,direct=0),twenty_minute_runs=dict(passed=sum(r['ok']=='True'for r in stable),timed_out=sum(r['ok']!='True'for r in stable),sing_box_traffic_tests=total(long,'wire_tests'),sing_box_timeout=0,sing_box_restarts=0),exclusion='Xray SOCKS UDP upstream control',pressure=dict(samples=total(press,'count'),immediate_reads=total(press,'rescans'),incorrect=total(press,'failures'),replies=total(press,'replies'),errors=total(press,'errors')),power=dict(cases=len(power),attempts=total(power,'attempted'),arrivals=total(power,'receiver_packets')),alternate_traffic=dict(requests=total(alt,'total'),runs=len(alt),timeouts=0),raw_cases=notes,processor=compute)
save('summary',totals)
print('performance',compute['settled']['two_vCPU'])
print('summary',notes['raw_case_runs'],notes['raw_pass'],len(reviews))
files=sorted(p for p in dest.iterdir()if p.name!='checksums.json')
for p in files:
 assert p.is_file() and not p.is_symlink() and re.fullmatch('[a-z0-9-]+[.](csv|json)',p.name)
 data=p.read_text(encoding='utf-8-sig')
 assert not re.search('(/srv/|Users/|home/|PRIVATE KEY|BEGIN CERTIFICATE|192[.]168[.]|lab[.]invalid|/tmp/|passwd|Authorization:|password[=:]|token[=:])',data,re.I),p
save('checksums',{p.name:sha(p)for p in files})
print('verified',len(files),'result files',sha(dest/'checksums.json'))
