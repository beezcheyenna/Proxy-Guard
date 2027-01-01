if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'final-set'
assert w==P.cwd() and o==w/'artifacts/v7'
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
add('coldA/000','fixture','multiline serial command','coldC/000')
add('coldA/001','fixture','multiline serial command','coldC/001')
add('heart/026','test','ubus time display at binary64 rounding boundary. Raw committed times and kernel deadline checked','heartProof/002 heartProof/006')
for i in range(2):
 add('heart/'+str(49+i).zfill(3),'fixture','missing Nikki rules required blocked state. Retested live redirect counter, recovery and timed stop','hbApi/00'+str(i))
 add('heart/'+str(39+i).zfill(3),'test','worker loss clears previous session. Required new check and new grant','heartProof/00'+str(i)+' heartProof/00'+str(5-i))
 add('regression/01'+str(i),'not_exercised','clock test originally only defined functions. Executed through the heartbeat driver','heartProof/00'+str(5-i))
 add('regression/01'+str(i+8),'test','old probe state cleared during freeze. Checked live forwarding, zero probes and renewed authorization on restart','watch2'+str(4+i)+'/000')
 add('long2'+str(4+i)+'/000','fixture','isolated DNS fixture missing hb.pghb.app. No timed samples','longPair/00'+str(i))
add('wake2/006','transient','one UDP4 timeout after revalidation. No premature forwarding. Identical scenario repeated','wakeRetry/000')
add('steady/000','unresolved','UDP6 timeout in allowing state at 1065s with Xray SOCKS upstream. Separate run with sing-box peer','longPair/000')
for k in ['regression/038','fdProof/000','fdProof/001','wireOn/000']:
 add(k,'unresolved','intermittent new UDP timeouts with Xray SOCKS upstream also reproduced disabled and never installed. See xray-controls.csv','fdBase/000 wireOff/000 socksAlt/000 socksAlt/001 wireAlt/000 wireAlt/001')
fail={k for k,r in by.items() if r['passed']!='True'}
assert fail==set(reviews),fail^set(reviews)
review_rows=[]
for k,j in sorted(reviews.items()):
 links=j['comparisons'].split()
 for link in links:
  assert by[link]['passed']=='True' and by[link]['firmware']==by[k]['firmware'],(k,link)
  if j['type'] not in ('unresolved',):assert by[link]['parameters']==by[k]['parameters'],(k,link)
 review_rows.append(dict(job=k,firmware=by[k]['firmware'],test=by[k]['test'],raw=by[k]['disposition'],**j))
table('reviews',review_rows)
progress=list(o.glob('campaigns/*/progress.json'))
for f in progress:
 entries=json.loads(f.read_bytes())
 assert all(r['state']in ('passed','review')for r in entries),f
 assert sum(k.startswith(f.parent.name+'/')for k in by)==len(entries)
for group,count in dict(critical=14,life=30,compat=84,policy=2,reboots=8,heartProof=8,hbApi=2,watch24=1,watch25=1,longPair=2).items():
 items=[r for k,r in by.items() if k.startswith(group+'/')]
 assert len(items)==count and yes(items,['passed']),group
grid([r for r in cases if r['job'].startswith('life/')],['firmware','test'],[fw,['active_uninstall','package_replacement','standard_install','upgrade','upgrade102']])
builds=rows('builds')
bv=read('build-validation')
grid(builds,['architecture','format'],[arch,['APK','IPK']])
assert yes(builds,['system_loader','TLS','SOCKS5h','UDP','reproducible'])
assert yes([r for r in builds if r['format']=='APK'],['verify_signature','reject_corruption','reject_missing_key'])
assert bv['version']=='2.0.0' and bv['release']==1
assert bv['repaired_tree_sha256']=='ea297dad184d0f503e647d9939d1715b3075edb64beb848d2eea49725b581a4a'
assert bv['source']['source_digest']=='1a7bfb22328899391d7a2825b72d6113eaff2c10bd4b56ccd2630a1ee6dda4ec'
sums=release/'SHA256SUMS'
assert sha(sums)=='403c36bfba102dcfd4c9c765cc3fc013d80b81432a087a88a10a6ec21d77286c'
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
assert all(int(r['before_first_success'])>0 for r in protected)and total(protected,'before_first_success')==780
arm,network=rows('arm'),rows('arm-network')
for r in (arm,network):grid(r,['architecture','firmware'],[arch[1:],[read('platforms')['firmware'][f]['distribution']for f in fw[:2]]])
assert yes(arm,['installed','kernel_permits','rebooted','uninstalled']) and yes(network,['ok'])
assert all((r['HTTP_204'],r['HTTP_503'],r['recovered_204'])==('allowing','blocked','allowing')for r in network)
ui=rows('luci')
assert len(ui)==100 and yes(ui,['passed'])and len(rows('browsers'))==10
stable=rows('steady')
long=[r for r in stable if r['job'].startswith('longPair/')]
grid(long,['firmware'],[fw[:2]])
assert yes(long,['ok','config_unchanged']) and all(int(r['duration_s'])==1200 and int(r['samples'])==80 and int(r['wire_tests'])==320 and int(r['timed_out'])==int(r['restarts'])==0 for r in long)
traffic=rows('traffic')
traces={r['job']:r for r in read('packet-traces') if 'job'in r}
assert len(traffic)==10 and all(int(r['existing_failed'])==int(r['schedule_rewrites'])==int(r['guard_drops'])==0 for r in traffic)
alt=[r for r in traffic if r['job'].split('/')[0]in ('wireAlt','socksAlt')]
assert len(alt)==4 and total(alt,'new_failed')==0 and total(alt,'total')==81618
wire=[]
controls=rows('xray-controls')
assert len(controls)==4 and len(read('xray-absence'))==2
for k in ['wireOn/000','wireOff/000']:
 r=next(r for r in traffic if r['job']==k)
 n=int(r['new_failed'])
 assert n==int(r['udp_failed'])==traces[k]['summary']['fail 1 LAN 1 SOCKS 0 PEER']
 wire.append(dict(job=k,enabled=r['enabled']=='True',requests=int(r['total']),new_udp_timeouts=n,ingress_socks_no_echo=n,measured_guard_drops=int(r['guard_drops'])))
for control in controls:
 if control['state']=='never_installed':
  wire.append(dict(run=control['run'],installed=False,requests=int(control['total']),new_udp=int(control['new_UDP']),new_udp_timeouts=int(control['new_UDP_timeout']),ingress_socks_no_echo=int(control['arrived_at_SOCKS_no_echo'])))
 else:
  r=next(r for r in wire if r['enabled']==(control['state']=='enabled'))
  r.update(run=control['run'],installed=True,new_udp=int(control['new_UDP']))
print('validated cases',len(cases),'initial review records',len(reviews),'cold attempts',total(cold,'attempts'),'client modes',len(matrix),'checks',total(matrix,'checks'))
compute={}
for mode,cpus in [('parallel',['1','2','4']),('quiet-',['2'])]:
 prefix='' if mode=='parallel' else mode
 sample=rows(prefix+'cpu-windows')
 profile=rows(prefix+'cpu-runs')
 agg=rows(prefix+'cpu')
 states=['stopped','disabled','web','public','lite']
 grid(profile,['profile','firmware','vCPU'],[['ref1','v7'],fw[:2],cpus])
 grid(sample,['profile','firmware','vCPU','state','window'],[['ref1','v7'],fw[:2],cpus,states,['1','2']])
 grid(agg,['firmware','vCPU','state'],[fw[:2]+['both'],cpus,states])
 assert all(int(r['holding'])==int(r['unstable'])==0 for r in sample)
 compute['parallel' if mode=='parallel' else 'settled']=dict(windows=len(sample),profiles=len(profile),two_vCPU=[dict(state=r['state'],repaired_pct=float(r['repaired_1x_pct']),v2_pct=float(r['version_2_pct']),reduction_pct=float(r['reduction_pct']),goal_pct=float(r['goal_pct']),within_goal=float(r['version_2_pct'])<=float(r['goal_pct']))for r in agg if r['firmware']=='both'and r['vCPU']=='2'and r['goal_pct']])
mem=rows('memory');assert len(rows('memory-windows'))==40
compute['settled']['memory']=[{k:(float(v)if v else None) if k.endswith('_KiB')else v for k,v in r.items() if k!='firmware'}for r in mem if r['firmware']=='both']
missed=[]
for kind in ['bench','quiet']:
 for key in ['ref1','v7']:
  for d in sorted((w/'artifacts'/key/kind).glob('ow*-repeat*/manifest.json')):
   v=json.loads(d.read_bytes())
   assert v.get('stopped')
   if not (v.get('ok') and v.get('powered_off') and v.get('status')==0):
    links=[r for r in rows(('quiet-'if kind=='quiet'else'')+'cpu-runs') if r['vCPU']==str(v['cpu'])and r['profile']==key and r['firmware']==v['fw']]
    assert len(links)==1
    missed.append(dict(group=kind,profile=key,test=d.parent.name,digest=sha(d),phase=v.get('failure_phase'),repeat=links[0]['run']))
compute['incomplete_attempts']=missed
assert len(rows('source-changes'))==68
notes=dict(raw_case_runs=len(cases),raw_pass=sum(r['passed']=='True'for r in cases),reviewed_initial_runs=len(reviews),reviews_by_type=dict(collections.Counter(r['type']for r in review_rows)),group_counts={f.parent.name:dict(collections.Counter(r['disposition']for r in cases if r['job'].startswith(f.parent.name+'/')))for f in progress})
totals=dict(version='2.0.0',release=1,release_sha256sums_sha256=sha(sums),repaired_tree_sha256=bv['repaired_tree_sha256'],development_tree_sha256=bv['source']['source_digest'],source_archive_sha256=bv['source']['archive_sha256'],signing_public_key_sha256=bv['public_key_sha256'],packages_rebuilt=len(builds),native_elf_count=total(builds,'native_ELF64'),format=['IPK','APK'],architectures=arch,x86_KVM=[r['distribution']for r in read('platforms')['firmware'].values()],arm_TCG=dict(install_reboot_uninstall=len(arm),verified_network=len(network),physical_devices=0,fixture_retries=sum(not r['ok']for r in read('arm-trials'))),client_modes=len(matrix),client_assertions=total(matrix,'checks'),lifecycle=30,critical_faults=14,checkpoint_reboots=8,browser_scenarios=len(ui),cold_boot=dict(cases=len(cold),attempts=total(cold,'attempts'),early_arrivals=total(cold,'arrivals'),early_replies=total(cold,'replies'),minimum_stable_s=min(float(r['stable_seconds'])for r in cold)),suspend=dict(cases=len(suspend),S3=total(suspend,'wakeup'),guest_kernel=sorted({r['kernel']for r in suspend}),attempts_before_check=780,early_proxy=0,direct=0),twenty_minute_runs=dict(passed=sum(r['ok']=='True'for r in stable),timed_out=sum(r['ok']!='True'for r in stable),sing_box_traffic_tests=total(long,'wire_tests'),sing_box_timeout=0,sing_box_restarts=0),Xray_SOCKS_control=wire,alternate_traffic=dict(requests=total(alt,'total'),runs=len(alt),timeouts=0),raw_cases=notes,processor=compute)
save('summary',totals)
print('performance',compute['settled']['two_vCPU'])
print('summary',notes['raw_case_runs'],notes['raw_pass'],len(missed))
files=sorted(p for p in dest.iterdir()if p.name!='checksums.json')
for p in files:
 assert p.is_file() and not p.is_symlink() and re.fullmatch('[a-z0-9-]+[.](csv|json)',p.name)
 data=p.read_text(encoding='utf-8-sig')
 assert not re.search('(/srv/|Users/|home/|PRIVATE KEY|BEGIN CERTIFICATE|192[.]168[.]|lab[.]invalid|/tmp/|passwd|Authorization:|password[=:]|token[=:])',data,re.I),p
save('checksums',{p.name:sha(p)for p in files})
print('verified',len(files),'result files',sha(dest/'checksums.json'))
