if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'final-set'
assert w==P.cwd() and o==w/'artifacts/v12'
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
 for link in links:
  assert by[link]['passed']=='True' and by[link]['firmware']==by[k]['firmware'],(k,link)
  allowed_changes={'regression/030':['dualUDP/000','dualUDP/002'],'legacyBoot/000':['legacyClient/000'],'legacyBoot/001':['legacyClient/001']}
  assert by[link]['test']==by[k]['test']
  if link in allowed_changes.get(k,[]):
   assert by[k]['parameters']=='' and by[link]['parameters']=='pws'
  else:assert by[link]['parameters']==by[k]['parameters'],(k,link)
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
required.update(dnsB=2,lifecycleB=2,lifecycleC=2)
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
assert bv['source']['source_digest']=='b7c1246a2fd757a71906d2a24d3c380c9820027156a8ec03b90d5fb008aaa9a8'
sums=release/'SHA256SUMS'
assert sha(sums)=='15a7b45d5ed773a85e9a0f7b9d4b55fcb7409f7764d3198be3559ba448b861fa'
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
assert len(rows('source-changes'))==99 and len(rows('optimization-changes'))==49 and len(rows('final-changes'))==11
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

assert len(rows('confirmed-retests'))==20 and yes(rows('confirmed-retests'),['verified'])
assert len(rows('clock-checks'))==12 and len(read('rejected-clock-results'))==0
assert len(rows('tls-timeouts'))==162 and yes(rows('tls-timeouts'),['passed'])
assert len(read('legacy-compatibility'))==4
assert len(read('delayed-replies'))==0
assert len(rows('wire-complete'))==31 and total(rows('wire-complete'),'errors')==0
assert len(read('traffic-capture-coverage'))==len(traffic)==31
assert total(traffic,'total')>0 and total(traffic,'existing_failed')==total(traffic,'new_failed')==0
assert total(traffic,'guard_drops')==total(traffic,'backend_limit_errors')==0
assert total(rows('wire-complete'),'both_sides')==total(traffic,'total')
assert len(rows('x86-compact'))==4 and total(rows('x86-compact'),'checks')==264
assert not read('structured-audit')['rejected_zero_exit']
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
 grid(profile,['profile','firmware','vCPU'],[['ref1','v7','v12'],fw[:2],cpus])
 grid(sample,['profile','firmware','vCPU','state','window'],[['ref1','v7','v12'],fw[:2],cpus,states,['1','2']])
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

assert len(ui_initial)==0
assert all(r['verified_by'] for r in ui_initial)
assert read('tools-audit')['offline_test_count']==29 and read('tools-audit')['paired_release_checks']==10
grid(rows('sdk-direct'),['firmware','architecture'],[['24','25'],arch])
perf=read('performance-audit')
assert perf['windows']==360 and perf['manifests']==36 and perf['wire_probes']==576 and perf['samples']>12000
assert len(rows('cpu-audit'))==36 and total(rows('cpu-audit'),'samples')==perf['samples']
assert len(rows('cpu-observations'))==360
branches=['perf-data','perf-r2','perf-r3']
cpuroots=['ref1','v7','v12']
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
 raw=next(v for v in rows('cpu-accounting') if v['profile']=='v12' and v['mode']=='quiet' and v['state']==r['state'])
 assert abs(float(raw['mean_pct'])-float(r['version_2_pct']))<.005
totals['cpu_recount']=perf
sustained=[v for v in rows('endurance')if v['duration_s']=='7200']
grid(sustained,['firmware'],[fw])
assert len(rows('endurance'))==8 and all(int(v['samples'])==480 and int(v['requests'])==1920 for v in sustained)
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
assert len(rows('endurance-capture'))==4 and total(rows('endurance-capture'),'both_complete')==4480
assert total(rows('endurance-capture'),'lan_capture_drops')==total(rows('endurance-capture'),'peer_capture_drops')==0
totals['policy_assembly']=dict(generated_comparisons=total(rows('policy-equivalence'),'comparisons'),generated_on_targets=total([a for a in rows('policy-equivalence')if a['target']!='host'],'comparisons'),module_contracts=total(builds,'native_signature_cases'),runtime_objects=sig['dataset']['objects'])
totals['network_subscriber']=dict(unique_events=total(rows('monitor-comparison'),'matched'),forced_restarts=len(rows('monitor-recovery')),parser_runs=len(read('event-parser')['runs']),isolated_anon_growth_kib=[int(x['native_anon_growth_KiB'])for x in rows('monitor-comparison')],measured_anon_deltas_kib=[float(x['RssAnon_change_kib']) for x in rows('subscriber-retention')if x['build']=='2.0.0'])
serial=[r for r in rows('latency-verified') if r['group']=='single']
totals['latency_control']=dict(single_guests=len(serial),wire_probes=total(serial,'probes'),above_500ms=total(serial,'over_500ms'),max_ms=max(float(r['max_ms'])for r in serial),pcap_all_matched=len(rows('latency-echoes')))
assert len(serial)==6
assert len(read('x86-reduced-observations'))==0 and len(rows('x86-reduced-rechecks'))==2
assert len(rows('x86-late-recovery'))==2 and all(int(r['normal_stable_s'])>=60 for r in rows('x86-late-recovery'))
assert len(rows('cadence'))>=2
assert len(rows('previous-reviews'))==44 and len(rows('previous-browser-observations'))==13
totals['extra_checks']=dict(late_interruptions=len(rows('x86-late-recovery')),clock_observations=len(rows('cadence')),reduced_initial_observations=len(read('x86-reduced-observations')),reduced_same_profile_retests=len(rows('x86-reduced-rechecks')),comparator_tree=read('previous-validation')['source_sha256'])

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
assert len(rows('pinned-fixture'))==5 and len(rows('setup-contention'))==14
assert not static['clang_warnings']
assert len(rows('socket-comparison'))==4 and all(r['identical']=='True' for r in rows('socket-comparison'))
grid(rows('port-parser-targets'),['format','architecture'],[['IPK','APK'],arch])
assert total(rows('port-parser-targets'),'trials')==3932160 and len(read('port-parser')['runs'])==5
totals['socket_lookup']=dict(parser_targets=10,comparisons=3932160,differential_host_checks=3*393216,damaged_or_truncated_host=2000000,scan_by_firmware=rows('socket-comparison'))
totals['setup']=dict(runs=len(rows('setup-contention')),assertions=total(rows('setup-contention'),'tests'),transaction_checks=total(rows('setup-contention'),'conflict_controls'),longest_short_lock_apply_s=max(float(v['released_seconds'])for v in rows('setup-contention')),longest_busy_response_s=max(float(v['busy_seconds'])for v in rows('setup-contention')))
earlier=read('previous-round')
assert earlier['included_in_release_totals']==False and earlier['interrupted_case']['prior_successes']==1800
totals['previous_round']=earlier
assert read('watch-observations')['listener_failures']==0 and len(rows('steady-rechecks'))==1
totals['two_hour_runs']['scope']='One independent test per firmware, plus a separate instrumented repeat on iStoreOS 24.'
totals['two_hour_runs']['first_attempts']=dict(planned=6,completed=6,interrupted=0,successful_requests=total(sustained,'requests'),denied_requests=0)
totals['two_hour_runs']['completed_rechecks']=rows('steady-rechecks')
totals['two_hour_runs']['extra_observer']=read('watch-observations')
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
totals['arm_TCG']['first_permit_assertions_retried']=1
totals['arm_TCG']['updated_permit_test_replays']=len(rows('arm-permit-confirmation'))
totals['network_module_controls']=read('test-tool-observations')
totals['kernel_permit_test']=read('permit-test-update')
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
