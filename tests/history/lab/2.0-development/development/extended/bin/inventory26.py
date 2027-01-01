if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


cover={"client_adapters_test.uc":"unit","client_binding_test.lua":"unit","core_test.lua":"unit","fast_state_test.uc":"unit","feature014_test.lua":"unit","heartbeat_api_test.lua":"unit","heartbeat_fast_test.uc":"unit","heartbeat_log_test.lua":"unit","migration_test.lua":"unit","native016_test.lua":"unit","native_lock.sh":"unit","native_modules.sh":"unit","native_permit.sh":"unit","native_signature.lua":"unit","net_targets_test.lua":"unit","nft_inventory_fallback_test.lua":"unit","package_context_test.py":"unit","passwall2_verdict_test.uc":"unit","passwall_event_ownership_test.sh":"unit","passwall_lock_test.uc":"unit","passwall_log_corpus.json":"unit","passwall_log_encoding.py":"unit","passwall_log_languages.uc":"unit","passwall_log_test.uc":"unit","passwall_proof_test.uc":"unit","passwall_reconcile_test.lua":"unit","passwall_redirect_test.uc":"unit","passwall_rule_wait_test.lua":"unit","passwall_runtime_binding_test.lua":"unit","passwall_runtime_profile_test.uc":"unit","passwall_verdict_test.uc":"unit","public_heartbeat_test.lua":"unit","resource_metrics_test.lua":"unit","setup_boot_test.sh":"unit","status_permit_reason_test.lua":"unit","native_active_uninstall.py":"active_uninstall","native_boot_transaction.py":"checkpoint_awaiting_user","native_client_fixture.py":"client_pair","native_client_guard.py":"client_guard","native_client_log_ready_timeout.py":"client_log_ready_timeout","native_client_nikki_restart_stability.py":"client_nikki_restart_stability","native_client_official_observation.py":"observed_pair","native_client_openclash_recovery.py":"client_openclash_recovery","native_client_pair.py":"client_pair","native_client_recovery_complete.py":"client_recovery_complete","native_client_recovery_wire.py":"client_recovery_wire","native_client_restart_stability.py":"client_restart_stability","native_client_restart_timeout_control.py":"client_restart_timeout_control","native_client_sensitive_restart_stability.py":"client_sensitive_restart_stability","native_client_stability_window.py":"client_restart_stability","native_client_udp_reopen_watch.py":"client_udp_reopen_watch","native_client_web_prefix.py":"observed_pair","native_clock_fault.py":"clock_fault","native_clock_recovery_order.py":"clock_recovery_order","native_cold_acceptance.py":"cold_boot","native_cold_prepare.py":"cold_boot","native_delay_boundary.py":"delay_boundary","native_diagnostic_binding.py":"diagnostic_binding","native_diagnostics_save_continuity.py":"diagnostics_save_continuity","native_discovery.py":"discovery","native_early_boot.py":"cold_boot","native_engine_fault.py":"engine_fault","native_exit_fallback.py":"exit_fallback","native_fast_heartbeat_snapshot.py":"fast_heartbeat_snapshot","native_fast_watch_fault.py":"fast_watch_fault","native_fault_lifecycle.py":"fault_lifecycle","native_final_matrix.py":"final_matrix","native_guarded_suspend.py":"safe-hook","native_heartbeat_api.py":"heartbeat_api","native_heartbeat_targeted_retest.py":"precise_retry","native_listener_pressure.py":"listener_pressure","native_log_gap.py":"log_gap","native_log_recovery_setup.py":"monitor_resume","native_monitor_resume.py":"monitor_resume","native_monitor_snapshot.py":"monitor_snapshot","native_overview_runtime.py":"overview_runtime","native_package_replacement.py":"package_replacement","native_packet_capture.py":"final_matrix","native_pending_probe_policy.py":"pending_probe_policy","native_policy_generation.py":"policy_generation","native_procd_budget.py":"procd_budget","native_profile_cache.py":"profile_cache","native_protocol_guard.py":"protocol_matrix","native_protocol_matrix.py":"protocol_matrix","native_schedule_client.py":"schedule_client","native_schedule_traffic.py":"schedule_traffic","native_scope_matrix.py":"scope_matrix","native_set_expiry_precision.py":"set_expiry_precision","native_setup.py":"setup","native_shadow_stock.py":"shadow_stock","native_socks_udp_control.py":"excluded","native_standard_install.py":"standard_install","native_steady_state.py":"steady_state","native_tls_policy.py":"tls_policy","native_topology.py":"topology","native_udp_retry.py":"udp_retry","heartbeat_network_fixture.py":"heartbeat_api","i18n_test.js":"catalog","interval_echo.c":"interval_renew","interval_kernel_lab.py":"interval_steady","native016_heartbeat.py":"native016_heartbeat","native016_pending.py":"native016_pending","native016_vm.py":"native016_vm","net_loopback.py":"net","orphan_fixture.sh":"vm_off_lock015","package_context_parent.c":"unit","passwall-log-legacy.json":"corpus","postinst_setup_retry_test.py":"postinst","setup_ui_test.js":"js","ui_test.js":"js","vm_boot_guard.py":"powerguard","vm_off_lock015.py":"vm_off_lock015","native_residual.sh":"residual","native_browser_explicit_languages.js":"nativelang","native_browser_foreign_transaction.js":"nativetx","native_browser_languages.js":"nativelang","native_browser_rollback.js":"nativetx","native_browser_save_only.js":"nativetx","native_browser_stable_capture.js":"nativelang"}
cover['native_socket_test.c']='port-parser'
cover['native_events_test.c']='event-parser'
cover['native_set_expiry_precision.py']='product_precision'
s=w/'src/tests';sh=read(o/'gnu17-set.json')['files'];partial=os.getenv('INTERIM')=='1'
assert set(cover)=={f.name for f in s.iterdir() if f.is_file()}and len(cover)==121
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
assert sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
assert all(any(b['message']==a and b['kind']==v for b in read(s/'passwall_log_corpus.json')['cases'])for a,v in read(s/'passwall-log-legacy.json').items())
led={r['job']:r for r in csvs('campaign-ledger')}
confirmed={r['initial_job']:r['verified_job']for r in csvs('campaign-coverage')if r['confirmed']=='True'}
for x,y in confirmed.items():
 a=led[y]
 assert a['success']=='True' and (a['retry_for']==x if x!=y else not a['retry_for'])
extra={k:k for k,r in led.items() if r['success']=='True'and r['category']=='additional' and r['test']=='steady_state'}
confirmed.update(extra)
idx=collections.defaultdict(list);bygroup=collections.defaultdict(list)
for x,y in sorted(confirmed.items()):
 r=led[y];idx[r['test']].append(y);bygroup[x.split('/')[0]].append(y)
component=csvs('component-results')
assert {(v['firmware'],v['suite'])for v in component}==set(itertools.product(['ow24','ow25'],['auxiliary','units','more-ucode','lock']))
bv=read(dest/'build-validation.json')
assert bv['postinst_cases']==9 and len(bv['browser_units'])==4
for key in ('ow24','ow25'):
 assert 'PASS translation coverage'in log(o/'unit',key+'-luci') and 'PASS cleanup'in log(w/'logs','resid-'+key+'-v14')
for name,word in [('event-targets17','PASS 60 client'),('port-targets17','PASS 393216 socket')]:
 a=log(w/'logs',name).splitlines()
 assert len(a)==10 and all(word in v for v in a)
details=[];pending=[];planned=collections.defaultdict(set)
for p in (o/'campaigns').glob('*/progress.json'):
 for r in read(p):
  if 'source_job'not in r:planned[r['args'][1]].add(p.parent.name)
for q in ['shortPackets','longPair','extended']:planned['steady_state'].add(q)
helpers=set('heartbeat_network_fixture.py native_client_stability_window.py interval_echo.c native_packet_capture.py native_early_boot.py native_client_fixture.py native_log_recovery_setup.py package_context_parent.c'.split())
adapters=set('native016_heartbeat.py native016_pending.py native016_vm.py vm_off_lock015.py orphan_fixture.sh vm_boot_guard.py'.split())
browsers=csvs('browser-cases')
assert all(row['passed']=='True'for row in browsers)
for name,k in sorted(cover.items()):
 fn=s/name;dg=sha(fn);ref=[];kind='test';scope='scenario'
 assert dg==sh['tests/'+name]
 if name in helpers:kind='helper'
 if name in adapters:kind='legacy adapter'
 if k=='excluded':
  assert name=='native_socks_udp_control.py'
  kind='excluded';scope='Xray SOCKS UDP'
 elif k in ('unit','corpus'):
  ref=sorted(set(t['run']for t in component))
  if name not in helpers:kind='data'if name.endswith('.json')else 'module'
  scope='component suites'
  if name.endswith('_test.lua') and name!='heartbeat_log_test.lua':
   matches=[v for v in csvs('target-lua')if v['script']==name]
   assert len(matches)==10 and all(v['script_sha256']==dg for v in matches)
   ref+=['target-lua.csv']
 elif k in ('port-parser','event-parser'):
  ref=['event-targets17.log' if k=='event-parser'else 'port-targets17.log']
  scope='10 native builds';kind='module'
 elif k in ('catalog','net','postinst','js'):
  ref=['build-validation.json'];scope='build and host suites'
  if k=='net':
   assert (w/'net-v17/tests'/name).read_bytes()==fn.read_bytes()
   ref.append('release-network-summary.json')
 elif k in ('nativelang','nativetx'):
  scope='LuCI scenario'
  ref=sorted(set(v['browser_run']for v in browsers if v['group']==k))
  if not partial:assert len(ref)==6
 elif k=='residual':
  ref=['resid-ow24-v14.log','resid-ow25-v14.log'];scope='disabled cleanup tests'
 else:
  types=[k]
  if name=='native_set_expiry_precision.py':types.append('control_precision')
  if name=='native_heartbeat_targeted_retest.py':types+=['precise_api','precise_web','precise_diagnostics']
  if name=='native_client_fixture.py':types+=['wire_trojan']
  if name=='native_fast_watch_fault.py':types+=['official_recover','official_watch']
  if name=='native_schedule_client.py':types+=['schedule_api','schedule_outage']
  if name=='native_tls_policy.py':types+=['tls_max']
  if name=='vm_boot_guard.py':types+=['cold_boot','fast_watch_fault','active_uninstall','legacy_lifecycle']
  if name=='native_client_guard.py':types+=['client_pair']
  for t in types:
   if not idx[t]:pending.append((name,t,'pending'if planned[t]else 'absent'))
   ref.extend(idx[t])
  if name in adapters:scope='isolated VM adapters'
  if name in helpers:scope='supporting test case'
  if name=='native_shadow_stock.py':scope='upstream behavior control'
 if kind!='excluded' and not ref and not any(p[0]==name for p in pending):pending.append((name,k,'pending'))
 details.append(dict(file='tests/'+name,sha256=dg,kind=kind,scenario=k,method=scope,reference_count=len(ref),evidence=' '.join(sorted(set(ref)))))
print('catalog',len(details),'with references',sum(bool(v['reference_count'])for v in details),'excluded',sum(v['kind']=='excluded'for v in details),'remaining',len(pending),'unmapped',[v[:2]for v in pending if v[2]=='absent'])
if not partial:
 assert not pending and len(details)==121 and len([r for r in details if r['kind']=='excluded'])==1 and len([r for r in details if r['reference_count']])==120
 assert len(csvs('campaign-coverage'))==572 and all(r['confirmed']=='True' for r in csvs('campaign-coverage'))
 table('test-coverage',details)
 save('test-inventory',dict(source_files=121,mapped=120,excluded=['tests/native_socks_udp_control.py'],roles=dict(collections.Counter(v['kind']for v in details)),scope='Maps repository test files, including supporting modules, data, and legacy adapters, to their covering suites or scenarios. Runners can execute VM-specific adapters. This count is not a count of independent invocations.'))
