if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
src=P('bin/delayReview18.py').read_text()
# Separate unsuccessful observations from assertion sets for qualifying runs.
# A failed attempt never contributes to coverage. An exact later pass is required.
q="    else:raise AssertionError((d.name,gates,phase,wait,first['phase'],code['error'][:154]))"
assert src.count(q)==1
replace="""    elif action=='live' and live and gates[2]==1 and first['holding'] and first['phase']=='sensitive':
     assert first.get('notice')=='permit_expired' and states[0]['up']-unlock['up']>2 and first['probe_after']>unlock['up']
     reason='failed live test. One-second remainder at release, next sample more than two seconds later, permit expiry recorded'
    elif action=='live' and live and not first['holding']and after[2]is None:
     assert post['up']-post['fast']['updated_uptime']>4 and 'four protected flows pass after delayed publication'in code['error']
     reason='failed live test. No service element after a subsequent observation gap'
    elif action=='healthy' and phase=='recovering' and gates[0]is None and gates[2]is None and first['holding'] and first['phase']=='delay':
     assert wait=='path' and after[2]is None
     reason='failed setup condition. Path verification already pending before the scheduled release'
    elif action in ('live','five')and live and phase=='healthy'and stale and hb['lease_write']['result']=='cancelled':
     assert first['phase']=='delay' and first['holding'] and after[2]is None
     assert hb['committed_lease']['checked_uptime']<hb['checked_uptime']and hb.get('gate_expires_uptime')is None
     reason='failed continuity. Last write cancelled, only an older receipt existed. Recovery delay applied'
"""+q
src=src.replace(q,replace)
item="(fw,'five')for fw in ['ow24','ow25','is24']"
assert src.count(item)==1
src=src.replace(item,"(fw,'five')for fw in ['ow24','ow25','is24','is25','im24','im25']")
criterion="assert valid==expect and observed=={'fast_missing','heartbeat','interval'},(expect-valid,observed)"
assert src.count(criterion)==1
src=src.replace(criterion,"""scope=read(dest/'gap-reason-coverage.json')
assert valid==expect and observed=={'fast_missing'}and sorted(observed)==scope['actual_release'],(expect-valid,observed)
assert set(scope['actual_previous'])=={'fast_missing','heartbeat','interval'}and scope['release_conditions']==len(valid)==30 and scope['replay_checks']==684 and scope['checks_on_release_inputs']==360
assert scope['watcher_sha256']==sha(w/'src/package/root/usr/lib/proxy-guard/fast-watch.uc')
assert scope['module_sha256']==sha(w/'src/package/root/usr/lib/proxy-guard/fast-state.uc')
""")
q="  assert m['powered_off'] and m['stopped']"
assert src.count(q)==1
src=src.replace(q,"""  if stage=='final' and not m.get('powered_off'):
   assert code['ok'] and m['ok'] and m['test_rc']==0 and m['status']==0 and m['stopped']
   continue
"""+q)
exec(compile(src,'bin/delayReview18.py','exec'))
