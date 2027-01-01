#!/usr/bin/env python3
"""Recover from durable setup checkpoints across a real isolated guest reset."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib, json, os, re, sys, time
from pathlib import Path
from native_heartbeat_api import run, state, wait

OUT=Path('/mnt/pg-evidence')
SETUP=Path('/etc/proxy-guard/setup')
CONFIG=Path('/etc/config/proxy_guard')
BOOT=Path('/proc/sys/kernel/random/boot_id')
assert OUT.is_mount() and Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
def checksum(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def good(condition,description):
    assert condition,description
    print('PASS '+description,flush=True)
def read_json(path):return json.loads(path.read_text())

def before():
    phase=os.environ['PG_TEST_BOOT_PHASE']
    assert phase in ('awaiting_user','confirmed_decision','interrupted_rollback','unreadable_journal')
    previous=checksum(CONFIG)
    saved=SETUP/'pending.json'
    sid=json.loads(run('ubus','-S','call','session','login','{"username":"root","password":""}'))['ubus_rpc_session']
    run('ubus','-S','call','uci','set',json.dumps({'ubus_rpc_session':sid,'config':'proxy_guard','section':'main',
        'values':{'enabled':'1','mode':'monitor','setup_complete':'1','passwall_watch':'0','api_enabled':'0'}}))
    args=json.dumps({'ubus_rpc_session':sid,'confirm_flow':True})
    response=json.loads(run('ubus','-S','call','proxy_guard','apply',args))
    good(response.get('confirmation_required'),'native LuCI RPC begins a monitored trial with a durable journal')
    def verifying():
        data=json.loads(run('ubus','-S','call','proxy_guard','setup_info',args))
        return (data.get('transaction') or {}).get('phase')=='confirming'
    wait(verifying,55)
    candidate=checksum(CONFIG)
    good(candidate!=previous and read_json(saved)['phase']=='confirming','router has applied trial and is waiting for user confirmation')
    # Establish the exact on-disk write boundary while the monitor is
    # stopped. The controller performs an actual isolated VM reset.
    run('/etc/init.d/proxy-guard-setup','stop')
    payload=read_json(saved)
    if phase=='confirmed_decision':
        payload['phase']='committing'
        saved.write_text(json.dumps(payload))
    elif phase=='interrupted_rollback':
        payload.update(phase='rollback_pending',rollback_reason='user_cancelled')
        saved.write_text(json.dumps(payload))
        CONFIG.write_text(payload['previous'])
    elif phase=='unreadable_journal':
        saved.write_text('{truncated')
    result={'checkpoint':phase,'initial_boot':BOOT.read_text().strip(),'previous':previous,'candidate':candidate,
            'transaction_id':payload['id']}
    (OUT/'boot-checkpoint.json').write_text(json.dumps(result,indent=2))
    os.sync()
    (OUT/'reboot-required').write_text('1\n')
    os.sync()

def after():
    context=read_json(OUT/'boot-checkpoint.json')
    boot=BOOT.read_text().strip()
    good(boot!=context['initial_boot'],'copy-on-write guest actually rebooted with a new boot ID')
    keep=context['checkpoint']=='confirmed_decision'
    outcome={
        'awaiting_user': 'restart_before_confirmation',
        'confirmed_decision': 'user_confirmed',
        'interrupted_rollback': 'user_cancelled',
        'unreadable_journal': 'transaction_state_invalid',
    }[context['checkpoint']]
    transaction_id='recovery' if context['checkpoint']=='unreadable_journal' else context['transaction_id']
    result_path=Path('/var/run/proxy-guard/setup-result.json')
    def recovered():
        if (SETUP/'pending.json').exists():
            return None
        try:
            result=read_json(result_path)
        except FileNotFoundError:
            return None
        if result.get('id')!=transaction_id:
            return None
        assert result.get('ok') is keep and result.get('reason')==outcome,result
        assert result.get('phase')==('confirmed' if keep else 'rolled_back'),result
        return result
    # The reset can expose restored durable bytes before the boot monitor's
    # volatile completion receipt is observable. Require both for this boot.
    recovery=wait(recovered,55)
    status=state()
    target=context['candidate' if keep else 'previous']
    good(checksum(CONFIG)==target and checksum(SETUP/'confirmed')==target,'setup recovered the exact expected committed bytes')
    good(status['enforcement']=='off' and status['enabled'] is keep,'committed monitor or recovered factory off state matches the journal outcome')
    good(not (SETUP/'trial-expected').exists() and not (SETUP/'trial-previous').exists(),'trial checkpoints are cleaned after native recovery')
    reports={'ok':True,'boot':boot,'checkpoint':context,'setup':recovery,
             'enforcement':status['enforcement']}
    (OUT/'boot-recovery.json').write_text(json.dumps(reports,indent=2))

if __name__=='__main__':
    if sys.argv[1:]==['--after']:
        after()
    else:
        before()
