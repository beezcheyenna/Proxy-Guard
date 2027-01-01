if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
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
findings=read('rerun-findings') if (dest/'rerun-findings.json').exists() else {}
for job,n in findings.items():
 add(job,n['type'],n['finding'],n['comparisons'])
fail={k for k,r in by.items() if r['passed']!='True'}
assert fail==set(reviews),fail^set(reviews)
review_rows=[]
for k,j in sorted(reviews.items()):
 links=j['comparisons'].split()
 assert links and len(links)==len(set(links)) and j['type'].strip() and j['finding'].strip(),k
 for link in links:
  assert by[link]['passed']=='True' and by[link]['firmware']==by[k]['firmware'],(k,link)
  for col in ('test','parameters'):assert by[link][col]==by[k][col],(k,link,col)
  def evidence_meta(name):
   r=by[name]
   path=o/('stability' if r['test'].startswith('safe-') else 'runs')/r['run']/'manifest.json'
   assert r['manifest_sha256']==sha(path)
   return json.loads(path.read_bytes())
  if k in ('wake2/000','wake2/001'):
   assert j['type']=='host setup before guest launch' and not by[k]['run'] and not by[k]['manifest_sha256']
   assert link=='wakeRunner/'+k.split('/')[1] and by[link]['start_utc']>by[k]['start_utc']
   si=int(k.split('/')[1])
   first=json.loads((o/'campaigns/wake2/progress.json').read_bytes())[si]
   fresh=json.loads((o/'campaigns/wakeRunner/progress.json').read_bytes())[si]
   assert first['args']==fresh['args']and first['state']=='review' and fresh['state']=='passed'
   assert first['ref']==None and first['rc']==1 and 'FileNotFoundError: [Errno 2] No such file or directory: '+repr(str(w/'stability'))in P(first['log']).read_text()
   assert sha(P(first['log']))==read('case-files')[k][0]['sha256']
   later=evidence_meta(link)
   assert later['stopped'] and later['powered_off'] and later['ok'] and later['test_sha256']==sha(w/'stability/h04guard.py')
   continue
  earlier=evidence_meta(k);later=evidence_meta(link)
  for field in ('fw','test','combo','mode','server','workload','capacity','pace','transport','tester_sha256','test_sha256','scenario'):
   if field=='transport' and k in ('matrixAgain/000','matrixAgain/001'):
    assert j['type']=='incomplete harness invocation' and link.startswith('matrixControl/')
    assert earlier.get('transport')=='socks' and not earlier.get('addon') and later.get('addon')=='late10'
    assert not later.get('transport') and not earlier.get('tester_sha256')
   elif field in earlier:assert earlier[field]==later.get(field),(k,link,field,earlier.get(field),later.get(field))
  assert by[link]['start_utc']>by[k]['start_utc']
 review_rows.append(dict(job=k,firmware=by[k]['firmware'],test=by[k]['test'],raw=by[k]['disposition'],**j))
if review_rows:table('reviews',review_rows)
progress=list(o.glob('campaigns/*/progress.json'))
for f in progress:
 entries=json.loads(f.read_bytes())
 assert all(r['state']in ('passed','review')for r in entries),f
 assert sum(k.startswith(f.parent.name+'/')for k in by)==len(entries)
required=dict(critical=14,life=30,compat=84,policy=2,reboots=8,heart=51,wake2=18,cold=12,regression=39,longPair=2,wireAlt=4,socksAlt=4,clientSchedule=2,dnsConfirm=2,pressure=6,protocols=4,power=2,shadowCheck=2,finalMatrix=2,precise=8,focused=16,kernel=10,boundary=11,wireProtocols=12,plusHeart=10,moreAPI=4,retries=12,smaller=4,optEdges=24,optLogs=18,compareOff=2,slowAlt=2,replaceV2=2,hptRepeat=2,clientRetryOct=2,gapscheduler=1,gapwatcher=1,lostBoot=2,monitorProof1=2,monitorProof2=4,stockTrust=1,liveInstall=6,liveVendors=4,liveSession=2,installFinal=6,uciDrafts=2,precision=4)
required.update(bootFault=2,bootFinal=2,bootVerify=2,clockCheck=2,clockRepeat=4,dualUDP=4,externalOff=2,gateProof=4,guardProof=2,hpTrace=1,legacyBoot=2,legacyClient=2,matrixExit=2,matrixStatus=2,outageFinal=2,pairComplete=2,pairDeps=2,peerControl=2,peerDrained=2,recoverGate=2,scheduleFinal=2,scheduleHold=2,setupExtended=2,setupFinal=2,supervise=4,superviseStress=2,superviseTrace=2,tlsBounds=6,tlsLimits=6,tlsRepeat=8,tlsVariants=8,trojanCheck=1,trojanFinal=4,trojanPinned=4,trojanProbe=1,trojanStrict=2,trojanTrace=1,trojanVerbose=1,wireControl=2,wireDrained=2,wireOff=2,wireReplay=3,endurance=6)
required.update(peerRepeat=3,setupRoundOne=2,clientRetryOcr=2,procdRecheck=2,applyControl=2,pinRecheck=1,ipv6Repeat=3,pwxPressure=3)
required.update(legacyRecheck=3,delayProof=2,wireRecheck=2,exitRepeat=2,vendorConfig1=4,vendorConfig2=4,traceConfirm=1,ocrDns=1)
required.update(kernelRepeat=10,scopeRetry=3,short25Again=1,clientRetryIs25Hpt=2,recheckPm=1,recheckVmess=2,longCaptured=2,shortPackets=2,compareSolo=1,wireSolo=1,socksSolo=1,clientRetryOwOct=2,octControl=2,octMapped=2,matrixControl=2,pinRecovery=1,clientRetryIsHpt=2,matrixReplay=2,switchReplay=2,steadyAgain=2,steadyMore=4,schedAgain=2,matrixAgain=2,clientRetryHpt=2,pending25Fix=2,orphanProof=3,policyCycle=2,repairScope=2,udpSecond=1,udpSteps=8)
for obsolete in ['kernelRepeat','scopeRetry','short25Again','recheckPm','longCaptured','matrixReplay','steadyAgain','steadyMore','matrixAgain']:del required[obsolete]
required.update(samplerTrial=2,scopeUI=6,extended=6,installRunner=1,wakeRunner=2,dnsCounters=2,pinReplacement=1,wireFresh=1)
assert set(required)=={f.parent.name for f in progress}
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
assert bv['source']['source_digest']=='424d5fcd5b512312874d5718c263a54d9a23638fa8be7f1f860f9fa15fff4bb4'
sums=release/'SHA256SUMS'
assert sha(sums)==bv['source']['manifest_sha256']=='dc5877b6327835c97a0e8e2d4f01a04b28d09edf830439f9d3546622e5c42f13'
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
for name in ['arm','arm-network','arm-compact','arm-reduced']:
 assert sha(o/'arm-precheck'/(name+'.csv'))==sha(dest/(name+'.csv')),name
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
alt=[r for r in traffic if r['result']=='passed'and r['reply_deadlines_met']=='True']
assert len(alt)>=8 and set(r['transport']for r in alt)=={'socks','vless'}
assert all(int(r['existing_failed'])==int(r['schedule_rewrites'])==int(r['guard_drops'])==0 for r in alt)
assert all(int(r['new_failed'])==0 and int(r['total'])>0 for r in alt)
assert all(r['upstream']=='sing-box' for r in alt if r['transport']=='socks')
assert len(rows('source-changes'))==102 and len(rows('optimization-changes'))==54 and len(rows('final-changes'))==19
def manifest_delta_check(source_root):
 def digest_map(root):
  return {str(p.relative_to(root)):sha(p)for p in root.rglob('*') if p.is_file()}
 current=digest_map(w/'src')
 for name,stage,col in [('source-changes','baseline/src','repaired_sha256'),('optimization-changes','opt/src-v7','previous_v2_sha256'),('final-changes','build/src-v11','previous_round_sha256')]:
  before=digest_map(source_root/stage)
  rs=rows(name)
  expected={k:(before.get(k,''),current.get(k,'')) for k in before.keys()|current.keys() if before.get(k)!=current.get(k)}
  assert len(rs)==len(expected) and {r['path']:(r[col],r['v2_sha256'])for r in rs}==expected,name
  assert all(r['change']==('added' if not r[col]else'removed'if not r['v2_sha256']else'modified')for r in rs)
manifest_delta_check(P(os.environ['PRIOR']))
assert len(rows('test-coverage'))==121
press=rows('dns-stress');assert len(press)==6 and total(press,'failures')==total(press,'errors')==0
power=rows('abrupt-restart');assert len(power)==2 and total(power,'receiver_packets')==0
assert all(int(r['restored'])==4 and float(r['stable_seconds'])>=60 for r in power)
assert len(rows('luci-cross'))==276 and len(rows('browsers-cross'))==28
assert yes(rows('luci-cross'),['passed'])
for k in ('firmware','group','scenario'):
 assert all(r[k] for r in rows('luci-cross'))
browser_all=rows('browsers')+rows('browsers-cross')
grid(browser_all,['firmware','group'],[fw,['fields','drafts','draftmore','delay','ports','nativetx','nativelang']])
assert len(ui)+len(rows('luci-cross'))==414
arm_compact=rows('arm-compact')
grid(arm_compact,['architecture','firmware'],[arch[1:],[read('platforms')['firmware'][f]['distribution']for f in fw[:2]]])
assert yes(arm_compact,['ok']) and all(r['vCPU']=='1' and r['mem_MiB']=='256' and (r['HTTP_204'],r['HTTP_503'],r['recovered_204'])==('allowing','blocked','allowing') for r in arm_compact)
assert len(rows('boot-state-loss'))==2
assert len(rows('live-installation'))==6
assert yes(rows('same-version'),['forced_reinstall','retained_request','config_preserved','rollback_verified']) and total(rows('same-version'),'replies')==0
assert all(r['verified']for r in read('service-lease-review')['positive_controls'])
assert len(read('service-lease-review')['repeated'])==3
assert len(read('monitor-replays'))==10
assert len(rows('protocols'))==22 and all(r['result']=='passed'for r in rows('protocols'))
assert read('shadow-control')['explicit_trust_test']['refused_by_stock_client']
static=read('static-analysis')
assert static['iterations']==24576 and static['input_C']==11
kernel=rows('kernel-intervals')
assert len(kernel)==10
rk=[r for r in kernel if r['mode']=='renew']
assert total(rk,'dropped_packets')==0
assert total([r for r in kernel if r['mode']in ('steady','check')],'dropped_packets')==0
sig=read('signature-comparison')
assert len(sig['checks'])==10 and total(sig['checks'],'comparisons')==20*sig['dataset']['objects'] and sig['dataset']['objects']>200
audit=read('runtime-audit')
assert all(not r['ok']for r in audit['findings'])
assert {r['file']for r in rows('test-coverage')if r['kind']=='excluded'}=={'tests/native_socks_udp_control.py'}

assert len(rows('confirmed-retests'))==22 and yes(rows('confirmed-retests'),['verified'])
assert {v['job'] for v in rows('confirmed-retests')if v['source']=='tests/native_final_matrix.py'}=={'matrixStatus/000','matrixStatus/001','switchReplay/000','switchReplay/001'}
assert len(rows('clock-checks'))==12 and len(read('rejected-clock-results'))==0
assert len(rows('tls-timeouts'))==162 and yes(rows('tls-timeouts'),['passed'])
assert len(read('legacy-compatibility'))==4
initial_timeout,=read('delayed-replies')
assert initial_timeout['job']=='wireAlt/000' and initial_timeout['next_order_passed'] and initial_timeout['drop_counter_delta']==0
assert {z['job']for z in traffic if z['reply_deadlines_met']!='True'}=={'wireAlt/000'}
assert all(r['reply_deadline_s'] in ('2','2.0')for r in traffic)
observed=read('wire-deadline-review')
assert observed['job']=='wireAlt/000' and observed['run']==by['wireAlt/000']['run'] and observed['reply_captured'] and not observed['cause_confirmed']
assert len(observed['matched_replays'])==4 and sum(t['samples']for t in observed['matched_replays'])==82408 and len(rows('wire-deadline-window'))==8
assert {p['job']for p in observed['matched_replays']}=={'wireFresh/000','wireReplay/000','wireReplay/001','wireReplay/002'}
assert all(r['job']in {k['job']for k in alt} for r in observed['matched_replays'])
assert len({v['job']for v in alt})==34 and all(int(v['tcp_failed'])==int(v['udp_failed'])==0 for v in alt)
assert {'wireFresh/000','wireReplay/001','wireReplay/002'}<={x['job']for x in alt}
assert sum(v['enabled']=='False'for v in alt)==10 and sum(v['enabled']=='True'for v in alt)==24
assert len(traffic)==len(rows('wire-complete'))==len(read('traffic-capture-coverage'))==35
assert len(alt)==34 and total(rows('wire-complete'),'errors')==1
assert total([r for r in rows('wire-complete') if r['job']in {k['job']for k in alt}],'errors')==0
assert total(traffic,'total')>0 and total(traffic,'existing_failed')==0 and total(traffic,'new_failed')==1
assert total(traffic,'tcp_failed')==1 and total(traffic,'udp_failed')==0
assert total(alt,'existing_failed')==total(alt,'new_failed')==0
assert len({(v['firmware'],v['transport'],v['enabled'])for v in rows('wire-complete')if int(v['errors'])==0})==8
assert total(traffic,'guard_drops')==total(traffic,'backend_limit_errors')==0
assert total(rows('wire-complete'),'both_sides')==total(traffic,'total')
assert len(rows('x86-compact'))==4 and total(rows('x86-compact'),'checks')==264
assert read('structured-audit')['rejected_zero_exit']==['dnsConfirm/000']
assert len(read('runtime-audit')['expected'])==2
assert len(rows('sdk-direct'))==10 and total(rows('sdk-direct'),'matching_non_elf')==1000
assert yes(rows('sdk-direct'),['dependencies_verified','permissions_verified'])

compute={}
for mode,cpus in [('parallel',['1','2','4']),('quiet-',['2'])]:
 prefix='' if mode=='parallel' else mode
 sample=rows(prefix+'cpu-windows')
 profile=rows(prefix+'cpu-runs')
 agg=rows(prefix+'cpu')
 states=['stopped','disabled','web','public','lite']
 grid(profile,['profile','firmware','vCPU'],[['ref1','v7','v14'],fw[:2],cpus])
 grid(sample,['profile','firmware','vCPU','state','window'],[['ref1','v7','v14'],fw[:2],cpus,states,['1','2']])
 grid(agg,['firmware','vCPU','state'],[fw[:2]+['both'],cpus,states])
 assert all(int(r['holding'])==int(r['unstable'])==0 for r in sample)
 compute['parallel' if mode=='parallel' else 'settled']=dict(windows=len(sample),profiles=len(profile),two_vCPU=[dict(state=r['state'],repaired_pct=float(r['repaired_1x_pct']),previous_v2_pct=float(r['previous_2_pct']),previous_change_pct=float(r['change_from_previous_pct']),v2_pct=float(r['version_2_pct']),reduction_pct=float(r['reduction_pct']),goal_pct=float(r['goal_pct']),within_goal=float(r['version_2_pct'])<=float(r['goal_pct']))for r in agg if r['firmware']=='both'and r['vCPU']=='2'and r['goal_pct']])
mem=rows('memory');assert len(rows('memory-windows'))==60
compute['settled']['memory']=[{k:(float(v)if v else None) if k.endswith('_KiB')else v for k,v in r.items() if k!='firmware'}for r in mem if r['firmware']=='both']
notes=dict(raw_case_runs=len(cases),raw_pass=sum(r['passed']=='True'for r in cases),reviewed_initial_runs=len(reviews),reviews_by_type=dict(collections.Counter(r['type']for r in review_rows)),group_counts={f.parent.name:dict(collections.Counter(r['disposition']for r in cases if r['job'].startswith(f.parent.name+'/')))for f in progress})
totals=dict(version='2.0.0',release=1,release_sha256sums_sha256=sha(sums),repaired_tree_sha256=bv['repaired_tree_sha256'],development_tree_sha256=bv['source']['source_digest'],source_archive_sha256=bv['source']['archive_sha256'],signing_public_key_sha256=bv['public_key_sha256'],packages_rebuilt=len(builds),native_elf_count=total(builds,'native_ELF64'),format=['IPK','APK'],architectures=arch,x86_KVM=[r['distribution']for r in read('platforms')['firmware'].values()],arm_TCG=dict(install_reboot_uninstall=len(arm),verified_network=len(network),physical_devices=0,fixture_retries=sum(not r['ok']for r in read('arm-trials'))),client_modes=len(matrix),client_assertions=total(matrix,'checks'),lifecycle=30,critical_faults=14,checkpoint_reboots=8,browser_scenarios=len(ui),cold_boot=dict(cases=len(cold),attempts=total(cold,'attempts'),early_arrivals=total(cold,'arrivals'),early_replies=total(cold,'replies'),minimum_stable_s=min(float(r['stable_seconds'])for r in cold)),suspend=dict(cases=len(suspend),S3=total(suspend,'wakeup'),guest_kernel=sorted({r['kernel']for r in suspend}),attempts_before_check=total(protected,'before_first_success'),early_proxy=0,direct=0),twenty_minute_runs=dict(passed=sum(r['ok']=='True'for r in stable),timed_out=sum(r['ok']!='True'for r in stable),sing_box_traffic_tests=total(long,'wire_tests'),sing_box_timeout=0,sing_box_restarts=0),exclusion='Xray SOCKS UDP upstream control',pressure=dict(samples=total(press,'count'),immediate_reads=total(press,'rescans'),incorrect=total(press,'failures'),replies=total(press,'replies'),errors=total(press,'errors')),power=dict(cases=len(power),attempts=total(power,'attempted'),arrivals=total(power,'receiver_packets')),alternate_traffic=dict(requests=total(traffic,'total'),runs=len(traffic),timeouts=total(traffic,'existing_failed')+total(traffic,'new_failed'),delayed_responses_verified=len(read('delayed-replies')),drop_counter_delta=0,complete_trace_requests=total(rows('wire-complete'),'requests'),complete_trace_timeouts=total(rows('wire-complete'),'errors'),repeat_requests=sum(int(r['requests'])for r in rows('wire-complete')if r['job'].startswith('peerRepeat/')),repeat_timeouts=0),raw_cases=notes,processor=compute)
totals['arm_TCG']['compact_verified_network']=len(arm_compact)
ui_initial=rows('luci-initial') if (dest/'luci-initial.csv').is_file() else []
totals.update(browser_scenarios=len(ui)+len(rows('luci-cross')),browser_runs=len(browser_all),browser_initial_observations=len(ui_initial),prior_session_install_assertions=total(rows('live-installation'),'checks'),signature_comparisons=total(sig['checks'],'comparisons'),kernel_lease=dict(renewals=total(rk,'operations'),allowed=total(rk,'passed_packets'),dropped=0,interval_replacement_control_drops=total([r for r in kernel if r['mode']in ('commit','replace')],'dropped_packets')),verified_protocol_cases=len(rows('protocols')),shadow_tls_stock_control='certificate_rejected',watcher_state_loss=2,official_monitor_replays=len(read('monitor-replays')),test_directory=dict(files=len(rows('test-coverage')),kinds=dict(collections.Counter(r['kind']for r in rows('test-coverage')))),logs_scanned=audit['scanned_logs'])

totals.update(direct_sdk_builds=len(rows('sdk-direct')),clock_jumps=len(rows('clock-checks')),tls_test_rows=len(rows('tls-timeouts')),raw_result_files_audited=read('structured-audit')['result_objects'],raw_zero_exit_rejected=read('structured-audit')['rejected_zero_exit'])

assert len(ui_initial)==1 and ui_initial[0]['browser_run']=='browser-delay-sample-378089'
delayed_ui=read('luci-delay-review')
assert len(delayed_ui['verified_repeats'])==2 and len(rows('delay-browser-observations'))==delayed_ui['verified_rows']==48
assert delayed_ui['post_release_repaints']==0 and delayed_ui['delayed']==32
assert delayed_ui['verified_repeats'][0] in {r['browser_run']for r in ui if r['firmware']=='ow24'and r['group']=='delay'}
assert audit['groups']['ui-delay-repeat']==4
totals['browser_delay_review']=delayed_ui
assert all(r['verified_by'] for r in ui_initial)
assert read('tools-audit')['offline_test_count']==29 and read('tools-audit')['paired_release_checks']==10
grid(rows('sdk-direct'),['firmware','architecture'],[['24','25'],arch])
perf=read('performance-audit')
assert perf['windows']==360 and perf['manifests']==36 and perf['wire_probes']==576 and perf['samples']>12000
assert len(rows('cpu-audit'))==36 and total(rows('cpu-audit'),'samples')==perf['samples']
assert len(rows('cpu-observations'))==360
branches=['perf-data','perf-r2','perf-r3']
cpuroots=['ref1','v7','v14']
runs=rows('pooled-cpu-runs')
grid(runs,['batch','profile','firmware','vCPU'],[branches,cpuroots,fw[:2],['2']])
assert {r['run']for r in runs if r['batch']=='perf-data'}=={r['run']for r in rows('quiet-cpu-runs')}
for group in ('pooled-cpu-windows','pooled-memory-windows'):
 sample=rows(group)
 grid(sample,['batch','profile','firmware','vCPU','state','window'],[branches,cpuroots,fw[:2],['2'],states,['1','2']])
assert all(int(r['holding'])==int(r['unstable'])==0 for r in rows('pooled-cpu-windows'))
assert all(float(r['settled_s'])>=74.8 for r in rows('pooled-memory-windows'))
grid(rows('pooled-by-batch'),['batch','firmware','state'],[branches,fw[:2]+['both'],states])
grid(rows('pooled-cpu'),['firmware','vCPU','state'],[fw[:2]+['both'],['2'],states])
grid(rows('pooled-memory'),['firmware','state'],[fw[:2]+['both'],states])
selected=[r for r in rows('pooled-cpu')if r['firmware']=='both'and r['goal_pct']]
compute['settled_three_rounds']=dict(windows=180,profiles=18,note='Includes the 60 settled windows from the first paired run. RSS sums count shared mappings in each process.',two_vCPU=[dict(state=r['state'],repaired_pct=float(r['repaired_1x_pct']),previous_v2_pct=float(r['previous_2_pct']),previous_change_pct=float(r['change_from_previous_pct']),v2_pct=float(r['version_2_pct']),reduction_pct=float(r['reduction_pct']),goal_pct=float(r['goal_pct']),within_goal=float(r['version_2_pct'])<=float(r['goal_pct']))for r in selected],memory=[{k:(float(v)if v else None) if k.endswith('_KiB')else v for k,v in r.items() if k!='firmware'}for r in rows('pooled-memory')if r['firmware']=='both'])
assert len(compute['settled_three_rounds']['two_vCPU'])==3
for r in selected:
 raw=next(v for v in rows('cpu-accounting') if v['profile']=='v14' and v['mode']=='quiet' and v['state']==r['state'])
 assert abs(float(raw['mean_pct'])-float(r['version_2_pct']))<.005
totals['cpu_recount']=perf
measurement=read('timing-audit')
assert measurement['checks']==perf['wire_probes']==576
assert measurement['guests']==36 and measurement['settled_guests']==18 and measurement['settled_pairs']==6
assert len(rows('timing-records'))==36 and len(rows('timing-paired'))==6
assert {r['profile']for r in rows('timing-summary')}=={'v7','ref1','v14'}
totals['matched_timings']=dict(details=measurement,groups=rows('timing-summary'))
launch=read('benchmark-launch-record')
assert len(launch['preserved'])==4 and len(launch['missing'])==2
assert all(r['run']not in {x['run'] for x in rows('cpu-audit')}for r in launch['preserved'])
totals['cpu_initial_launch']=dict(incomplete_guests_preserved=4,not_started=2,all_six_repeated=True,partial_included=False)
sustained=[v for v in rows('endurance')if v['duration_s']=='7200']
grid(sustained,['firmware'],[fw])
assert len(rows('endurance'))==6 and all(int(v['samples'])==480 and int(v['requests'])==1920 for v in sustained)
assert total(sustained,'timeouts')==total(sustained,'process_changes')==0 and yes(sustained,['config_preserved','restored'])
assert total(rows('endurance'),'samples')==len(rows('endurance-window')) and yes(rows('endurance-window'),['verified'])
totals['two_hour_runs']=dict(guests=len(sustained),successful_round_trips=total(sustained,'requests'),timeouts=0,restarts=0,config_preserved=True,config_restored=True,p95_range_ms=[fun(float(r['p95_ms'])for r in sustained) for fun in (min,max)],max_ms=max(float(r['maximum_ms'])for r in sustained),rss_delta_kib={r['firmware']:float(r['interval_rss_delta'])for r in sustained})
arm_low=rows('arm-reduced')
grid(arm_low,['architecture','firmware'],[arch[1:],[read('platforms')['firmware'][f]['distribution']for f in fw[:2]]])
assert yes(arm_low,['ok']) and all(r['vCPU']=='1' and r['mem_MiB']=='128' and (r['HTTP_204'],r['HTTP_503'],r['recovered_204'])==('allowing','blocked','allowing') for r in arm_low)
x86_low=rows('x86-reduced')
grid(x86_low,['firmware','client'],[fw[:2],['p2s','pws']])
assert total(x86_low,'checks')==264 and all(r['mem_mib']=='256'and r['vCPU']=='1' for r in x86_low)
totals['reduced_memory']=dict(arm64=dict(virtualization='TCG',cpu=1,guests_128=len(arm_low),guests_256=len(arm_compact)),x86_64=dict(virtualization='KVM',cpu=1,guests_256=len(x86_low),guests_512=len(rows('x86-compact')),client_checks=total(x86_low,'checks')+total(rows('x86-compact'),'checks')))
retention=rows('process-retention')
grid(retention,['role','interval_s'],[['daemon','fast_watch','heartbeat_watch','supervisor'],['3','15']])
totals['process_observation']=dict(separate_runs=len(set(r['run']for r in retention)),wire_tests=sum(int(r['samples'])*4 for r in retention if r['role']=='daemon'),by_role_kib={r['role']+'_'+r['interval_s']:float(r['RssAnon_change_kib'])for r in retention})
assert len(rows('policy-equivalence'))==11 and total(rows('policy-equivalence'),'comparisons')==106496
assert len(rows('monitor-recovery'))==6 and len(rows('monitor-changes'))>=2
assert len(rows('monitor-comparison'))==2 and total(rows('monitor-comparison'),'matched')==47998
assert all(float(r['native_anon_growth_KiB'])==0 for r in rows('monitor-comparison'))
assert len(rows('latency-verified'))==10 and len(rows('latency-echoes'))==7200
assert len(rows('subscriber-retention'))==10 and len(rows('subscriber-samples'))==4320

extended=rows('extended')
grid(extended,['firmware'],[fw])
assert len({x['duration_s']for x in extended})==1 and all(21600<=int(x['duration_s'])<=28800 for x in extended)
assert all(int(x['duration_s'])==int(x['samples'])*15 and int(x['requests'])==int(x['samples'])*4 for x in extended)
assert total(extended,'timeouts')==total(extended,'process_changes')==0 and yes(extended,['config_preserved','restored'])
grid(rows('extended-telemetry'),['firmware'],[fw])
assert total(rows('extended-telemetry'),'restart_reads')==0
totals['extended_duration']=dict(firmwares=len(extended),seconds_each=int(extended[0]['duration_s']),requests=total(extended,'requests'),timeouts=total(extended,'timeouts'),passive_reads=total(rows('extended-telemetry'),'samples'),reported_blocked_snapshots=total(rows('extended-telemetry'),'reported_blocked'),not_healthy=total(rows('extended-telemetry'),'supervisor_other'),read_misses=total(rows('extended-telemetry'),'missing_files'))
short=rows('short-capture')
assert len(short)==2 and total(short,'requests')==640 and total(short,'timeouts')==0
captures=rows('endurance-capture')+rows('extended-capture')+rows('short-capture-capture')+rows('sampler-capture')
assert len(captures)==7 and total(captures,'both_complete')==total(captures,'tests')
assert total(captures,'lan_capture_drops')==total(captures,'peer_capture_drops')==0
totals['round_trip_captures']=dict(runs=len(captures),unique_requests=total(captures,'tests'),complete_both_sides=total(captures,'both_complete'),dropped_samples=0)
totals['policy_assembly']=dict(generated_comparisons=total(rows('policy-equivalence'),'comparisons'),generated_on_targets=total([a for a in rows('policy-equivalence')if a['target']!='host'],'comparisons'),module_contracts=total(builds,'native_signature_cases'),runtime_objects=sig['dataset']['objects'])
totals['network_subscriber']=dict(unique_events=total(rows('monitor-comparison'),'matched'),forced_restarts=len(rows('monitor-recovery')),parser_runs=len(read('event-parser')['runs']),isolated_anon_growth_kib=[int(x['native_anon_growth_KiB'])for x in rows('monitor-comparison')],measured_anon_deltas_kib=[float(x['RssAnon_change_kib']) for x in rows('subscriber-retention')if x['build']=='2.0.0'])
serial=[r for r in rows('latency-verified') if r['group']=='single']
totals['latency_control']=dict(single_guests=len(serial),wire_probes=total(serial,'probes'),above_500ms=total(serial,'over_500ms'),max_ms=max(float(r['max_ms'])for r in serial),pcap_all_matched=len(rows('latency-echoes')))
assert len(serial)==6
assert len(rows('x86-reduced-rechecks'))==4
assert all(15<=int(z['state_wait_s'])<=17 and int(z['state_release_uptime'])-int(z['state_start_uptime'])>=15 for z in rows('x86-late-recovery'))
assert len(rows('x86-late-recovery'))==4 and all(int(r['normal_stable_s'])>=60 for r in rows('x86-late-recovery'))
assert len(rows('cadence'))>=2
assert len(rows('previous-reviews'))==44 and len(rows('previous-browser-observations'))==13
totals['extra_checks']=dict(late_interruptions=len(rows('x86-late-recovery')),clock_observations=len(rows('cadence')),reduced_initial_observations=0,reduced_same_profile_retests=len(rows('x86-reduced-rechecks')),comparator_tree=read('previous-validation')['source_sha256'])
matched=read('matched-guest-results')
assert matched['control_guests']==2 and matched['all_guest_fixtures_passed'] and matched['common_interval_s']>=360
assert len(rows('activity-meter'))==2 and len(rows('matched-guest-sampling'))==4
totals['extra_checks']['thread_samples']=total(rows('activity-meter'),'sweeps')
totals['extra_checks']['matched_guests']=matched
prior=[q for q in rows('previous-endurance') if q['duration_s']=='7200']
grid(prior,['firmware'],[fw])
same=[]
for before in prior:
 after=next(q for q in sustained if q['firmware']==before['firmware'])
 assert before['requests']==after['requests'] and before['samples']==after['samples']
 assert before['timeouts']==after['timeouts']=='0' and before['config_preserved']==after['config_preserved']=='True'
 entry=dict(firmware=after['firmware'],seconds=int(after['duration_s']),samples_each=int(after['samples']),requests_each=int(after['requests']))
 for name,it in [('before',before),('optimized',after)]:
  for col in ('first_5min_rss_kib','final_5min_rss_kib','interval_rss_delta','peak_rss_kib','p95_ms','maximum_ms','timeouts','samples_sha256'):
   entry[name+'_'+col]=it[col]
  assert float(it['interval_rss_delta'])==float(it['final_5min_rss_kib'])-float(it['first_5min_rss_kib'])
 same.append(entry)
table('paired-endurance',same)
totals['two_hour_runs']['before_rss_change_kib']={r['firmware']:float(r['interval_rss_delta'])for r in prior}
totals['two_hour_runs']['rss_scope']='Resource sampler aggregate. First and last five-minute medians. Shared pages can be counted more than once.'
totals['network_subscriber']['before_30min_anon_deltas_kib']=[float(x['RssAnon_change_kib'])for x in rows('subscriber-retention')if x['build']=='before']
assert len(totals['network_subscriber']['before_30min_anon_deltas_kib'])==2
grid(rows('event-parser-targets'),['format','architecture'],[['IPK','APK'],arch])
assert total(rows('event-parser-targets'),'trials')==600 and yes(rows('event-parser-targets'),['objects_and_path','multipart','loss_handling'])
totals['network_subscriber']['target_parser_combinations']=600
assert len(rows('pinned-fixture'))==6 and len(rows('setup-contention'))==14
assert not static['clang_warnings']
follow=read('socket-rechecks')
assert follow['guests']==10 and follow['pairs']==120 and follow['tests_each']==21360
assert len(rows('socket-paired-runs'))==120 and len(rows('socket-paired-summary'))==4 and yes(rows('socket-paired-runs'),['equal'])
assert len(rows('socket-comparison'))==4 and all(r['identical']=='True' for r in rows('socket-comparison'))
grid(rows('port-parser-targets'),['format','architecture'],[['IPK','APK'],arch])
assert total(rows('port-parser-targets'),'trials')==3932160 and len(read('port-parser')['runs'])==5
totals['socket_lookup']=dict(extra_validation=follow,five_rounds=rows('socket-paired-summary'),parser_targets=10,comparisons=3932160,differential_host_checks=3*393216,damaged_or_truncated_host=2000000,scan_by_firmware=rows('socket-comparison'))
totals['setup']=dict(runs=len(rows('setup-contention')),assertions=total(rows('setup-contention'),'tests'),transaction_checks=total(rows('setup-contention'),'conflict_controls'),longest_short_lock_apply_s=max(float(v['released_seconds'])for v in rows('setup-contention')),longest_busy_response_s=max(float(v['busy_seconds'])for v in rows('setup-contention')))
earlier=read('previous-round')
assert earlier['included_in_release_totals']==False and earlier['interrupted_case']['prior_successes']==1800
totals['previous_round']=earlier
assert read('watch-observations')['listener_failures']==0 and len(rows('steady-rechecks'))==1
totals['extra_checks']['settings_conflict_controls']=len(rows('setup-contention'))
totals['extra_checks']['supervisor_cycles']=sum(v['cycles']for v in read('busy-restarts')['replays'])
totals['extra_checks']['control_after_retry']=len(rows('pinned-fixture'))
extra=rows('process-churn')
assert len(extra)==3 and total(extra,'observations')==81000 and total(extra,'failed_classifications')==total(extra,'dns_errors')==0
totals['extra_checks']['process_churn']=dict(observations=total(extra,'observations'),dns_replies=total(extra,'dns_replies'),temporary_udp_binds=total(extra,'udp_binds'),errors=0)





totals['matched_benchmarks']=dict(guests=perf['manifests'],windows=perf['windows'],wire_checks=perf['wire_probes'],samples=perf['samples'])
dv=rows('delay-injection')
assert len(dv)==6 and total(dv,'blocked_proofs')==8 and total(dv,'restored_proofs')==24
totals['delay_controls']=dict(cases=len(dv),blocked_proofs=total(dv,'blocked_proofs'),restored_proofs=total(dv,'restored_proofs'))
totals['supplemental']=read('extra-audit')
assert len(totals['supplemental']['web_repetitions'])==3 and len(rows('settings-contention'))==2
assert len(rows('arm-permit-confirmation'))==8 and yes(rows('arm-permit-confirmation'),['installed','permit','rebooted','uninstalled'])
assert len(rows('permit-lock-controls'))==6 and yes(rows('permit-lock-controls'),['previous_assertion_reproduced','released_lock_passed','sustained_hold_failed_as_expected','ordinary_passed','cleanup_verified'])
totals['arm_TCG']['first_permit_assertions_retried']=0
totals['arm_TCG']['permit_test_architecture_pairs']=len(rows('arm-permit-confirmation'))
totals['kernel_permit_test']=read('permit-test-update')
continuity=rows('continuity-verified')
assert len(continuity)==14 and {r['job']for r in continuity}=={k for k in by if k.startswith('critical/')}
retry=rows('udp-retries')
udp=rows('udp-state-transitions')
assert len(retry)==24 and len(udp)==10 and yes(udp,['independent_https','exit_passed','udp_blocked','restored'])
assert all(int(q['retries'])==1 and int(q['packets'])>=2 for q in udp)
totals['network_controls']=dict(continuity_cases=len(continuity),isolated_UDP_checks=len(retry),UDP_failure_and_recovery=len(udp),same_round_HTTPS_success=True)
scopes=rows('private-scope-validation')
live=[q for q in scopes if q['build']==o.name]
host=read('async-policy-controls')
asks=rows('firmware-scope-recovery')
grid(live,['firmware'],[fw[:2]])
grid(asks,['firmware','mode'],[fw[:2],['missing','wrong_epoch','missing_shape']])
assert len(scopes)==18 and len(rows('on-off-comparisons'))==12 and yes(asks,['restored'])
assert host['simulated_firewall'] and len(host['checks'])==19 and len({q['scenario']for q in host['checks']})==19
assert {q['reader']for q in live}=={host['source']}
assert total(live,'cycles')==24 and total(live,'clean_off_samples')==144 and total(live,'read_errors')==0
totals['private_policy']=dict(host_controls=len(host['checks']),live_cycles=total(live,'cycles'),clean_after_off=total(live,'clean_off_samples'),observed_missing_table_errors=total(live,'read_errors'),repaired_cases=len(asks),slowest_live_repair_seconds=max(float(r['seconds'])for r in asks))
timing=rows('delayed-policy-controls')
grid(timing,['build','run','case'],[['earlier','release'],['1','2'],['brief','delayed','paused','deny','clear','busy_clear','busy_verify','missing','wrong_epoch']])
assert yes(timing,['simulated_nft'])
postpone=[t for t in timing if t['case'] in ('delayed','paused')]
assert all((r['recorded']=='True')==(r['build']=='earlier') for r in postpone)
assert all(r['suspended']=='True' and float(r['critical_section_s'])>2 for r in postpone if r['case']=='paused')
assert all(r['recorded']=='True'for r in timing if r['case']in ('clear','deny','brief'))
assert all(r['staging_present']=='False'for r in timing if r['build']=='release')
gates=rows('prior-decision-controls')
grid(gates,['build','repeat','scenario'],[['earlier','release'],['1','2'],['busy_clear','busy_verify','missing','wrong_epoch','clear']])
assert yes(gates,['simulated_environment'])
assert all(r['previous_eligible_150s']=='False' for r in gates)
for t in gates:
 if t['scenario']=='busy_clear':
  assert (t['previous_eligible_135s']=='True')==(t['grace_requested']=='True')==(t['build']=='earlier')
 if t['scenario']=='busy_verify':assert t['previous_eligible_135s']=='True'
 if t['build']=='release' and t['scenario']!='busy_verify':assert t['previous_eligible_110s']==t['previous_eligible_135s']=='False'
totals['private_policy'].update(simulated_write_runs=len(timing),decision_consumption_runs=len(gates),decision_age_observations=len(gates)*3,expired_submissions_after_fix=0,valid_busy_grace_retained=True)
evidence=rows('fixed-regressions')
assert len(evidence)==9 and len({q['case']for q in evidence})==9
assert all(all((dest/f).is_file() for f in row['evidence'].split())for row in evidence)
assert read('policy-test-repetitions')['paired_checks']==36
residual=rows('residual-confirmation')
grid(residual,['build','firmware'],[['v8','v14'],fw[:2]])
assert all(r['isolated_path']=='unverified' and r['cleanup_pending']=='True' and r['unrelated_preserved']=='True' for r in residual if r['build']=='v14')
totals['product_regressions_with_controls']=[r['case']for r in evidence]
locks=rows('orphan-lock-recovery')
grid(locks,['job','action'],[['orphanProof/000','orphanProof/001','orphanProof/002','boundary/009'],['http_apply','reload','stop','uninstall']])
assert yes(locks,['correct_status','unrelated_process_survived','tcp_udp_v4_v6'])
fixture=read('orphan-fixture-controls')
assert fixture['release_source_sha256']==bv['source']['source_digest'] and fixture['missing_process_rejected']
assert fixture['release_source_sha256']==bv['source']['source_digest'] and fixture['missing_process_rejected'] and fixture['unlocked_controls_rejected']==2

slow=read('serial-timing-review')
assert len(rows('serial-stream-timing'))==slow['over_750ms']==slow['new_tcp']==53
assert len(rows('serial-streams'))==3 and total(rows('serial-streams'),'total')==slow['requests']==63421
assert slow['deadline_failures']==slow['packet_capture_missing']==0
assert slow['guard_on_count']==16 and slow['guard_off_count']==37
totals['isolated_traffic_breakdown']=slow
activity=rows('connection-activity')
counts=read('connection-counters')
assert len(activity)==counts['guests']==4 and len(counts['metrics'])==12
assert total(activity,'requests')==83931 and total(activity,'delayed_750ms')==total(activity,'delayed_with_SYN_retry')==len(rows('connection-delays'))==67
assert all(total(activity,key)==0 for key in ('timeouts','partial_capture','interval_updates','guard_drops'))
assert yes(rows('connection-delays'),['same_sequence'])
for r in activity:
 def counter(scope):
  item,=[v for v in counts['metrics']if v['scope']==scope and v['run']==r['run']]
  return item['changes']
 assert counter('pglan')['TcpExt.TCPSynRetrans']==int(r['delayed_with_SYN_retry'])
 assert counter('main').get('TcpExt.ListenDrops',0)==0 and counter('main').get('TcpExt.ListenOverflows',0)==0
assert len(rows('serial-reuse'))==6 and total(rows('serial-reuse'),'seen_before_over_750ms')==0
totals['handshake_counters']=dict(traffic=total(activity,'requests'),new_tcp_retry=67,attribution='No application deadline exceeded. Retransmissions at the LAN client visible with and without Proxy Guard. Original missing response remains unexplained.',disabled=total([r for r in activity if r['enabled']=='False'],'delayed_750ms'),enabled=total([r for r in activity if r['enabled']=='True'],'delayed_750ms'))
assert len(read('arm-kernel-verification')['firmware'])==2
assert len(rows('single-latency-runs'))==6 and total(rows('single-latency-by-channel'),'samples')==2720
assert len(rows('extended-latency-runs'))==2 and len(rows('extended-latency-by-channel'))==8
assert len(rows('extended-echo-details'))==total(rows('extended-latency-runs'),'probes')==total(rows('extended-latency-by-channel'),'samples')
totals['additional_latency_checks']=dict(single_guests=6,serial_requests=2720,extended_captured_guests=2,extended_captured_requests=len(rows('extended-echo-details')),capture_counts_overlap_endurance_totals=True)
assert len(rows('execution-conditions'))==6 and sum(t['single_guest_check']=='True'for t in rows('execution-conditions'))==5
assert all(int(t['largest_concurrent_vm_count'])==1 for t in rows('execution-conditions') if t['single_guest_check']=='True')
assert len(rows('homeproxy-tun-controls'))==6
assert len(rows('setup-confirmation'))==6 and total(rows('setup-confirmation'),'assertions')==60 and yes(rows('setup-confirmation'),['fresh_at_submit','accepted'])
assert len(rows('snapshot-logic'))==64 and len(rows('status-time-resolution'))==4
assert len(rows('gnu17-package-comparison'))==10 and total(rows('gnu17-package-comparison'),'native_files')==30
assert total(rows('gnu17-package-comparison'),'gnu17_compilations')==110
assert read('gnu17-verification')['source_digest']==bv['source']['source_digest']
assert len(rows('candidate-changes'))==4
cmd=read('compiler-inspection')
assert cmd['translation_units']==330 and cmd['links']==90
assert cmd['files']=={f.name:sha(f)for f in (w/'src/package/src').glob('*.c')}
assert len(cmd['builds'])==30 and all(r['warnings']==r['errors']==0 for r in cmd['builds'])
for source in ('OpenWrt SDK','release','rebuild'):
 group=[c for c in cmd['builds']if c['source']==source]
 assert {v['target']for v in group}=={v['target']for v in rows('gnu17-package-comparison')}
 if source!='OpenWrt SDK':
  assert {z['packaged_sha256'] for z in group}=={t['sha256'] for t in builds}
signatures=read('apk-verification')
assert len(rows('apk-verification-matrix'))==signatures['checks']==24
assert signatures['new_public_key_sha256']==totals['signing_public_key_sha256']
assert signatures['expected_accepts']==signatures['expected_rejections']==12
totals['package_key_transition']=signatures
totals['compiler_check']=dict(builds=30,targets=10,compilations=330,links=90,reported_warnings=0,standard='gnu17')
assert len(rows('tun-installed'))==6 and all(t['retained']=='1' and t['after_close']=='0' for t in rows('tun-installed'))
totals.update(release_dialect='gnu17',cpu_suite=rows('execution-conditions'),native_verification=read('gnu17-verification'),scope_confirmation_firmwares=6)
totals['preceding_candidate']=dict(sha256='38fd883466bd15ba4fa7c2bd036ce53db6791a5a222426f4625217b12e41e108',independent=True,included_in_totals=False,results_sha256=sha(P(os.environ['PRIOR'])/'artifacts/v13/results/checksums.json'))
aa=read('arm-startup-review')
assert aa['cycles']==len(rows('arm-startup-observations'))==aa['settled_ok']==24 and len(aa['install_reboot_pairs'])==3
assert aa['first_combined_native_assertion_failed'] and aa['first_install_succeeded'] and aa['first_core_check_succeeded'] and not aa['first_exact_function_known']
assert aa['package_sha256']=={v:sha(next(release.glob('*aarch64_cortex-a76.'+e)))for v,e in [('24','ipk'),('25','apk')]}
totals['arm_TCG']['startup']=aa
cold=read('arm-first-boot-summary')
cold_rows=rows('arm-first-boot')
assert cold['verified_after_ready']==len(cold_rows)==cold['fresh_guests']==14
assert yes(cold_rows,['ready_session','ready_tables','all_native_assertions_after_ready','uninstalled'])
assert len({(r['firmware'],r['architecture'])for r in cold_rows})==8
totals['arm_TCG']['early_native_checks']=cold
hh=read('homeproxy-natural-summary')
assert not hh['proxy_guard_enabled'] and hh['cycles']==hh['restart_ok']==len(rows('homeproxy-natural'))==24
assert hh['untouched_stops']==hh['tracked_stops']==12 and hh['tracked_exit_one']==hh['tracked_tun_busy']
totals['client_stop_controls']=hh
hp=read('homeproxy-client-summary')
assert hp['original_stop_exit']==1 and hp['initial_web_checks']==28 and hp['confirmed_reruns']==2
assert hp['confirmed_rerun_mode_checks']>=132 and hp['instrumented_trials']>=3 and hp['instrumented_mode_checks']>=198
assert len(rows('homeproxy-client-reruns'))==6 and len(rows('homeproxy-client-instrumented'))==hp['observed_deletions']
assert hp['instrumented_busy']==sum(row['resource_busy']=='True' for row in rows('homeproxy-client-stops'))>=1
assert hp['observed_deletions']==len(rows('homeproxy-client-stops'))>=6 and not hp['exact_initial_cause_known']
assert 'compat/014' in reviews and by['compat/014']['run']==hp['initial_run']
totals['client_stop_observed']=hp
flow=read('homeproxy-flow-control-summary')
assert flow['cycles']==flow['restart_ok']==len(rows('homeproxy-flow-control'))==24 and flow['proxy_guard_processes']==0
assert flow['connections']==416 and flow['echoes']==832 and flow['tracked_exit_one']==flow['tracked_tun_busy']
totals['client_stop_flow_controls']=flow
recovery=rows('homeproxy-busy-recovery')
assert len(recovery)==2 and {r['mode']for r in recovery}=={'public','web'}
assert all(r['command_status']=='1' and r['enforcement']=='blocked' and r['final_state']=='allowing' and r['stable_after_restart']=='normal' for r in recovery)
totals['client_busy_controls']=dict(modes=2,checks=total(recovery,'checks'),deliberate_stop_exit=1)
dns_counts=rows('dns-observation-checks')
assert len(dns_counts)==4 and {r['job']for r in dns_counts if r['counters_readable']!='True'}=={'dnsConfirm/000'}
assert by['dnsConfirm/000']['disposition']=='invalid result with zero exit' and 'dnsConfirm/000' in reviews
valid_counts=[r for r in dns_counts if r['counters_readable']=='True']
assert len(valid_counts)==3 and total(valid_counts,'dns_errors')==0 and total(valid_counts,'samples')==40500
assert all(r['confirmed_intact']==r['transient_snapshots'] and by[r['job']]['passed']=='True' for r in valid_counts)
totals['dns_counter_check']=dict(original_output_interleaved=1,valid_trials=3,separate_counters=3,replies=total(valid_counts,'dns_replies'),errors=total(valid_counts,'dns_errors'),samples=total(valid_counts,'samples'))
assert len(rows('pinned-fixture-initial'))==1 and len(rows('pinned-fixture'))==6
assert rows('pinned-fixture-initial')[0]['job']=='trojanPinned/000' and 'trojanPinned/000' in reviews
assert len(reviews['trojanPinned/000']['comparisons'].split())==3
totals['alternate_traffic']['late_reply_detail']=observed
totals['alternate_traffic']['completed_without_deadline_miss']=len(alt)
totals['alternate_traffic']['requests_without_deadline_miss_in_clean_runs']=total(alt,'total')
around=read('deadline-adjacent')
assert around['run']==by['wireAlt/000']['run']==observed['run'] and not around['confirmed_cause']
assert len(rows('deadline-adjacent-streams'))==8 and total(rows('deadline-adjacent-streams'),'deadline_misses')==1
assert around['nearby_host_windows']==len(rows('deadline-adjacent-host')) and around['control_intervals']==len(rows('deadline-adjacent-observer'))
assert around['nearby_control_vm']==by['traceConfirm/000']['run']
assert around['channels_over_700ms']==8
assert audit['groups']['lock-control']==6
totals['alternate_traffic']['concurrent_guest_context']=around
iso=rows('vless-activity')
assert len(iso)==read('vless-counters')['guests']==6 and len({r['run']for r in iso})==6
assert len([r for r in iso if r['enabled']=='True'])==len([r for r in iso if r['enabled']=='False'])==3
assert total(iso,'partial_capture')==total(iso,'timeouts')==total(iso,'guard_drops')==total(iso,'interval_updates')==0
assert total(iso,'requests')>0
totals['alternate_traffic']['vless_isolated_guest_controls']=dict(count=len(iso),requests=total(iso,'requests'),enabled=total([r for r in iso if r['enabled']=='True'],'requests'),disabled=total([r for r in iso if r['enabled']=='False'],'requests'),timeouts=total(iso,'timeouts'),slow_over_750ms=total(iso,'delayed_750ms'))
arm_replacements=rows('arm-upgrade')
arm_steps=rows('arm-upgrade-steps')
arm_info=read('arm-upgrade-context')
assert arm_info['guests']==len(arm_replacements)==8 and len(arm_info['initial_runs'])==2
assert len(arm_steps)==56 and len([i for i in arm_steps if i['session_verified']=='True'])==32
assert len(audit['groups'])>0 and audit['groups']['arm-swap']==10
assert all(row['installed'] and row['architecture'] in row['installed'] for row in arm_replacements)
assert yes(arm_replacements,['upgrade','reinstall','rollback','forward','service_restart','removed','custom_config_byte_identical','base_configs_preserved'])
assert len({(v['series'],v['architecture'])for v in arm_replacements})==8
assert all(t['repeat_run']in {k['run']for k in arm_replacements}for t in arm_info['initial_runs'])
totals['arm_TCG']['inactive_upgrade_checks']=dict(guests=8,stages=len(arm_steps),after_start_sessions=32,initial_assumptions_retested=2,service_already_stopped_or_exited_notices=len(arm_info['installer_messages']))
oct_review=read('oct-forwarding-observation')
assert oct_review['disabled_unmapped_controls']==len(rows('oct-setup-observations'))==2
assert oct_review['checks']==total(rows('oct-forwarding-retests'),'checks')==152 and len(rows('oct-forwarding-retests'))==4
assert {r['job'] for r in rows('oct-setup-observations')}=={'octControl/000','octControl/001'}<=set(reviews)
totals['openclash_offline_dns']=oct_review
prot=read('arm-protected-summary')
arm_live=rows('arm-protected-upgrade')
assert audit['groups']['arm-live']==10 and len(prot['initial_runs'])==2 and len(arm_live)==prot['guests']==8
grid(arm_live,['series','architecture'],[['24','25'],arch[1:]])
assert all(r['corrected_repeat']in {k['run']for k in arm_live}for r in prot['initial_runs'])
assert total(arm_live,'sample_count')==total(arm_live,'blocked_set_samples')==prot['samples']>=64 and prot['sampling_only']
assert total(arm_live,'permitted_set_samples')==total(arm_live,'unreadable')==prot['misses']==0
assert total(arm_live,'failed_probes_after_upgrade')==total(arm_live,'restored_probes_after_upgrade')==16
assert yes(arm_live,['previous_blocked','upgrade','automatic_recovery','enabled_reinstall','repeat_blocked','removed','config_preserved'])
totals['arm_TCG']['protected_upgrades']=prot
save('summary',totals)
print('performance',compute['settled_three_rounds']['two_vCPU'])
print('summary',notes['raw_case_runs'],notes['raw_pass'],len(reviews))
files=sorted(p for p in dest.iterdir()if p.name!='checksums.json')
for p in files:
 assert p.is_file() and not p.is_symlink() and re.fullmatch('[a-z0-9-]+[.](csv|json)',p.name)
 data=p.read_text(encoding='utf-8-sig')
 assert not re.search('(/srv/|Users/|home/|PRIVATE KEY|BEGIN CERTIFICATE|192[.]168[.]|lab[.]invalid|/tmp/|passwd|Authorization:|password[=:]|token[=:])',data,re.I),p
save('checksums',{p.name:sha(p)for p in files})
print('verified',len(files),'result files',sha(dest/'checksums.json'))
