if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv,os,hashlib,collections
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);src=w/'src';d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def obj(f):return json.loads(f.read_bytes())
def rows(f):return list(csv.DictReader((d/(f+'.csv')).open(encoding='utf-8-sig')))
def log(f):return (w/'logs'/f).read_text()
def passed(s,f):assert s in f.read_text(),(s,f)
cover={"client_adapters_test.uc":"unit","client_binding_test.lua":"unit","core_test.lua":"unit","fast_state_test.uc":"unit","feature014_test.lua":"unit","heartbeat_api_test.lua":"unit","heartbeat_fast_test.uc":"unit","heartbeat_log_test.lua":"unit","migration_test.lua":"unit","native016_test.lua":"unit","native_lock.sh":"unit","native_modules.sh":"unit","native_permit.sh":"unit","native_signature.lua":"unit","net_targets_test.lua":"unit","nft_inventory_fallback_test.lua":"unit","package_context_test.py":"unit","passwall2_verdict_test.uc":"unit","passwall_event_ownership_test.sh":"unit","passwall_lock_test.uc":"unit","passwall_log_corpus.json":"unit","passwall_log_encoding.py":"unit","passwall_log_languages.uc":"unit","passwall_log_test.uc":"unit","passwall_proof_test.uc":"unit","passwall_reconcile_test.lua":"unit","passwall_redirect_test.uc":"unit","passwall_rule_wait_test.lua":"unit","passwall_runtime_binding_test.lua":"unit","passwall_runtime_profile_test.uc":"unit","passwall_verdict_test.uc":"unit","public_heartbeat_test.lua":"unit","resource_metrics_test.lua":"unit","setup_boot_test.sh":"unit","status_permit_reason_test.lua":"unit","native_active_uninstall.py":"active_uninstall","native_boot_transaction.py":"checkpoint_awaiting_user","native_client_fixture.py":"client_pair","native_client_guard.py":"client_guard","native_client_log_ready_timeout.py":"client_log_ready_timeout","native_client_nikki_restart_stability.py":"client_nikki_restart_stability","native_client_official_observation.py":"observed_pair","native_client_openclash_recovery.py":"client_openclash_recovery","native_client_pair.py":"client_pair","native_client_recovery_complete.py":"client_recovery_complete","native_client_recovery_wire.py":"client_recovery_wire","native_client_restart_stability.py":"client_restart_stability","native_client_restart_timeout_control.py":"client_restart_timeout_control","native_client_sensitive_restart_stability.py":"client_sensitive_restart_stability","native_client_stability_window.py":"client_restart_stability","native_client_udp_reopen_watch.py":"client_udp_reopen_watch","native_client_web_prefix.py":"observed_pair","native_clock_fault.py":"clock_fault","native_clock_recovery_order.py":"clock_recovery_order","native_cold_acceptance.py":"cold_boot","native_cold_prepare.py":"cold_boot","native_delay_boundary.py":"delay_boundary","native_diagnostic_binding.py":"diagnostic_binding","native_diagnostics_save_continuity.py":"diagnostics_save_continuity","native_discovery.py":"discovery","native_early_boot.py":"cold_boot","native_engine_fault.py":"engine_fault","native_exit_fallback.py":"exit_fallback","native_fast_heartbeat_snapshot.py":"fast_heartbeat_snapshot","native_fast_watch_fault.py":"fast_watch_fault","native_fault_lifecycle.py":"fault_lifecycle","native_final_matrix.py":"final_matrix","native_guarded_suspend.py":"safe-hook","native_heartbeat_api.py":"heartbeat_api","native_heartbeat_targeted_retest.py":"precise_retry","native_listener_pressure.py":"listener_pressure","native_log_gap.py":"log_gap","native_log_recovery_setup.py":"monitor_resume","native_monitor_resume.py":"monitor_resume","native_monitor_snapshot.py":"monitor_snapshot","native_overview_runtime.py":"overview_runtime","native_package_replacement.py":"package_replacement","native_packet_capture.py":"final_matrix","native_pending_probe_policy.py":"pending_probe_policy","native_policy_generation.py":"policy_generation","native_procd_budget.py":"procd_budget","native_profile_cache.py":"profile_cache","native_protocol_guard.py":"protocol_matrix","native_protocol_matrix.py":"protocol_matrix","native_schedule_client.py":"schedule_client","native_schedule_traffic.py":"schedule_traffic","native_scope_matrix.py":"scope_matrix","native_set_expiry_precision.py":"set_expiry_precision","native_setup.py":"setup","native_shadow_stock.py":"shadow_stock","native_socks_udp_control.py":"excluded","native_standard_install.py":"standard_install","native_steady_state.py":"steady_state","native_tls_policy.py":"tls_policy","native_topology.py":"topology","native_udp_retry.py":"udp_retry","heartbeat_network_fixture.py":"heartbeat_api","i18n_test.js":"catalog","interval_echo.c":"interval_renew","interval_kernel_lab.py":"interval_steady","native016_heartbeat.py":"native016_heartbeat","native016_pending.py":"native016_pending","native016_vm.py":"native016_vm","net_loopback.py":"net","orphan_fixture.sh":"vm_off_lock015","package_context_parent.c":"unit","passwall-log-legacy.json":"corpus","postinst_setup_retry_test.py":"postinst","setup_ui_test.js":"js","ui_test.js":"js","vm_boot_guard.py":"powerguard","vm_off_lock015.py":"vm_off_lock015","native_residual.sh":"residual","native_browser_explicit_languages.js":"nativelang","native_browser_foreign_transaction.js":"nativetx","native_browser_languages.js":"nativelang","native_browser_rollback.js":"nativetx","native_browser_save_only.js":"nativetx","native_browser_stable_capture.js":"nativelang"}
cases=rows('cases')
index=collections.defaultdict(list)
for r in cases:
 if r['passed']=='True':index[r['test']].append(r['job'])
cover['native_socket_test.c']='port-parser'
cover['native_events_test.c']='event-parser'
cover['native_set_expiry_precision.py']='product_precision'
assert {f.name for f in (src/'tests').iterdir()if f.is_file()}==set(cover)
legacy=obj(src/'tests/passwall-log-legacy.json')
corpus=obj(src/'tests/passwall_log_corpus.json')
assert all(any(v['message']==k and v['kind']==c for v in corpus['cases'])for k,c in legacy.items())
assert all(r['passed']=='True'for r in rows('luci')) and len(rows('browsers'))==14
plat=obj(d/'platforms.json')
bv=obj(d/'build-validation.json')
assert set(plat['components'])=={'ow24','ow25'}
assert all(set(c['results'])=={'units','auxiliary','lock','more-ucode'}for c in plat['components'].values())
assert bv['postinst_cases']==9 and len(bv['browser_units'])==4
assert bv['network_instrumented']['ASan'] and bv['network_instrumented']['UBSan']
for k in ('ow24','ow25'):
 passed('PASS cleanup',w/'logs'/('resid-'+k+'-'+o.name+'.log'))
 passed('PASS translation coverage',o/'unit'/(k+'-luci.log'))
def clips(value):return ' '.join(value[:8])
def tested(series,count,filename=None):
 found=[r for r in cases if r['job'].split('/')[0] in series.split() and r['passed']=='True']
 assert len(found)==count,(series,count,len(found))
 if filename:
  assert all(obj(o/'runs'/i['run']/'manifest.json')['tester_sha256']==sha(src/'tests'/filename)for i in found),filename
 return ' '.join(i['job']for i in found)
specific={'native_listener_pressure.py':('pressure',6),'native_clock_fault.py':('clockCheck clockRepeat',6),'native_final_matrix.py':('matrixStatus switchReplay',4),
 'native_setup.py':('setupFinal setupExtended',4),'native_fast_watch_fault.py':('recoverGate gateProof guardProof',8),
 'native_schedule_client.py':('scheduleFinal scheduleHold outageFinal',6),
 'native_schedule_traffic.py':('wireDrained peerDrained wireControl peerControl peerRepeat ipv6Repeat',14),
 'native_procd_budget.py':('supervise',4),'native_tls_policy.py':('tlsLimits tlsRepeat',14)}
mapping=[]
for filename,run in sorted(cover.items()):
 kind='test'; refs=''
 if filename in specific:
  refs=tested(*specific[filename],filename)
  mapping.append(dict(file='tests/'+filename,sha256=sha(src/'tests'/filename),kind=kind,scenario=run,evidence=refs))
  continue
 if filename=='native_standard_install.py':
  refs=tested('installFinal installRunner',6,filename)
  assert set(r['run']for r in rows('live-installation'))=={r['run']for r in cases if r['job'] in refs.split()}
  assert len(refs.split())==6
  mapping.append(dict(file='tests/'+filename,sha256=sha(src/'tests'/filename),kind=kind,scenario=run,evidence=refs))
  continue
 if filename=='native_monitor_snapshot.py':
  refs=' '.join(x['job']for x in obj(d/'monitor-replays.json')if x['latest_script'])
  assert len(refs.split())==8
  mapping.append(dict(file='tests/'+filename,sha256=sha(src/'tests'/filename),kind=kind,scenario=run,evidence=refs))
  continue
 if run=='port-parser':
  assert len(rows('port-parser-targets'))==10
  assert all(r['source_test_sha256']==sha(src/'tests'/filename)for r in rows('port-parser-targets'))
  kind='module';refs='port-parser.json port-parser-targets.csv socket-comparison.csv'
 elif run=='event-parser':
  assert obj(d/'event-parser.json')['source_test']==sha(src/'tests'/filename)
  kind='module';refs='event-parser.json monitor-comparison.csv monitor-changes.csv monitor-recovery.csv'
 elif run=='unit' or run=='corpus':
  kind='data' if filename.endswith('.json') else 'helper' if filename=='package_context_parent.c' else 'module'
  refs=' '.join(x['run'] for x in plat['components'].values())
  if filename in ('native_modules.sh','native_permit.sh'):
   update=obj(d/'permit-test-update.json')
   assert update['test_sha256']==sha(src/'tests/native_permit.sh')
   assert len(update['x86_complete_modules'])==2 and len(rows('arm-permit-confirmation'))==8
   refs=' '.join(v['run']for v in update['x86_complete_modules'])+' permit-test-update.json permit-lock-controls.csv arm-permit-confirmation.csv'
 elif run in ('nativelang','nativetx'):
  refs=' '.join(x['browser_run']for x in rows('browsers')if x['group']==run)
  assert len(refs.split())==2
  refs+=' '+' '.join(x['browser_run']for x in rows('browsers-cross')if x['group']==run)
  assert len(refs.split())==6
 elif run in ('catalog','net','postinst','js'):refs='build-validation.json'
 elif run=='residual':refs='listener-regression.json'
 elif run=='excluded':
  assert filename=='native_socks_udp_control.py'
  kind='excluded';refs='Xray SOCKS UDP'
 else:
  assert run in index,(filename,run)
  refs=clips(index[run])
  if filename=='native_set_expiry_precision.py':
   refs+=' '+clips(index['control_precision'])
   assert len(refs.split())==4
   assert sha(src/'tests'/filename)==sha(w/'opt/proto'/filename)
  if filename=='native_heartbeat_targeted_retest.py':
   refs+=' '+' '.join(clips(index['precise_'+x])for x in ('api','web','diagnostics'))
   assert len(refs.split())==8
  if filename=='native_client_fixture.py':
   refs+=' '+tested('trojanStrict trojanFinal',6,filename)
  if filename=='native_udp_retry.py':
   refs=tested('dualUDP',4)
  if filename=='vm_boot_guard.py':
   kind='legacy lifecycle and faults adapter plus current boot equivalents'
   refs+=' '+tested('bootFinal legacyClient lostBoot',6)+' '+' '.join(index['cold_boot'])+' '+clips(index['fast_watch_fault'])+' '+clips(index['active_uninstall'])+' live-installation.csv boot-state-loss.csv'
  elif filename in ('native016_heartbeat.py','native016_pending.py','native016_vm.py','vm_off_lock015.py','orphan_fixture.sh'):
   kind='legacy VM adapter'
   if filename in ('orphan_fixture.sh','vm_off_lock015.py'):
    refs=' '.join(index['vm_off_lock015'])
    assert set(refs.split())=={'orphanProof/000','orphanProof/001','orphanProof/002','boundary/009'}
    assert obj(d/'orphan-fixture-controls.json')['updated_fixture']==sha(src/'tests/orphan_fixture.sh')
  elif filename in ('native_client_stability_window.py','heartbeat_network_fixture.py','interval_echo.c','native_packet_capture.py','native_early_boot.py','native_client_fixture.py','native_log_recovery_setup.py'):
   kind='helper'
  elif run=='shadow_stock':kind='upstream TLS rejection observed'
 mapping.append(dict(file='tests/'+filename,sha256=sha(src/'tests'/filename),kind=kind,scenario=run,evidence=refs))
assert len(mapping)==121 and sum(t['kind']=='excluded' for t in mapping)==1
with (d/'test-coverage.csv').open('w',encoding='utf-8-sig',newline='')as f:
 writer=csv.DictWriter(f,list(mapping[0]));writer.writeheader();writer.writerows(mapping)
print(collections.Counter(t['kind']for t in mapping))
