"""Verify clock revocation and subsequent recovery under normal concurrent fw4 readers."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import fcntl
import json
import os
from pathlib import Path
import signal
import time


def exercise(apply, until, streams, run, wait, check, clock, runtime):
    assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
    assert not run('ip','route','show','default').strip() and not run('ip','-6','route','show','default').strip()
    out=Path('/mnt/pg-evidence/clock-recovery-order.jsonl')
    active_clock=runtime/'clock-epoch'
    def epoch():
        return active_clock.read_text() if active_clock.exists() else 'initial'
    def value(name):
        p=runtime/name
        return json.loads(p.read_text()) if p.exists() else {}
    def gates():
        data=json.loads(run('nft','-j','list','set','inet','proxy_guard','healthy_ifaces'))
        return next(v['set'].get('elem',[]) for v in data['nftables'] if 'set' in v)
    def snapshot(label):
        status=value('status.json');proof=status.get('evidence') or {};intent=value('health-intent.json')
        row={'label':label,'uptime':time.monotonic(),'epoch':epoch(),'probe':status.get('last_probe_id'),
             'probe_ok':status.get('last_probe_ok'),'probe_started':status.get('probe_started'),'phase':status.get('phase'),
             'proof':{key:proof.get(key) for key in ('clock','probe','started','completed','expires','native_session')},
             'intent':{key:intent.get(key) for key in ('clock','probe','expires','allow')},
             'lease_result':value('health-result.json'),'kernel':gates()}
        with out.open('a') as stream:stream.write(json.dumps(row)+'\n')
        return row
    def recover(s):
        return s.get('enforcement')=='allowing'
    def gate():
        return json.loads(run('ucode','/usr/lib/proxy-guard/extension-lock.uc','health_gate'))
    def acquire(file):
        def attempt():
            try:fcntl.flock(file,fcntl.LOCK_EX|fcntl.LOCK_NB);return True
            except BlockingIOError:return False
        wait(attempt,10)

    apply({'check_mode':'web','interval':'5','timeout':'2','passwall_watch':'0','schedule_enabled':'1',
           'schedule_utc_offset':'+00:00','schedule_repeat':'daily',
           'schedule_start':time.strftime('%H:%M:%S',time.gmtime(time.time()+3600)),
           'schedule_end':time.strftime('%H:%M:%S',time.gmtime(time.time()+3900))})
    until(recover,'real SOCKS HTTPS and initial kernel permission',60)
    streams(True,'both address families and transports forward before the clock step')
    original_wall=time.time();original_up=time.monotonic()
    baseline_mode=False
    try:
        for trial in ('ordering','restart','expiry'):
            restart=trial=='restart'
            with open('/var/run/fw4.lock','a') as fw,open('/var/lock/proxy-guard.lock','a') as worker:
                fcntl.flock(fw,fcntl.LOCK_SH)
                initial=snapshot('baseline-'+trial);old_epoch=epoch()
                if trial!='ordering':
                    check(not old_epoch.startswith('pending:') and initial['proof']['clock']==old_epoch,
                          'reader accepts the ordinary untagged epoch on the next round')
                clock(time.time()+30)
                published=wait(lambda: v if (v:=epoch())!=old_epoch else None,16)
                distinct=published.removeprefix('pending:')
                def qualified():
                    state=value('status.json');proof=state.get('evidence') or {};receipt=value('health-result.json')
                    return (proof.get('clock')==distinct and proof.get('probe')==receipt.get('probe')
                            and proof.get('probe')>initial['probe'] and state.get('last_probe_ok') is True
                            and receipt.get('result') in ('applied','clock_pending'))
                wait(qualified,52)
                acquire(worker)
                row=snapshot('qualified-before-cleanup');receipt=row['lease_result']
                check(row['proof']['clock']==distinct and row['probe_ok'] and receipt.get('probe')==row['proof']['probe'],
                      'new epoch has a completed, independently identified successful probe')
                pending=receipt['result']=='clock_pending'
                check(bool(row['kernel']) is not pending,'kernel permission matches pre-cleanup commit result')
                streams(not pending,'check real protected traffic before the delayed cleanup')
                if restart:
                    previous=int((runtime/'fast_watch.pid').read_text())
                    assert b'/usr/lib/proxy-guard/fast-watch.uc' in Path('/proc',str(previous),'cmdline').read_bytes()
                    os.kill(previous,signal.SIGKILL)
                    wait(lambda:(runtime/'fast_watch.pid').exists() and int((runtime/'fast_watch.pid').read_text())!=previous,16)
                    restarted_at=time.monotonic()
                    check(epoch()==published,'new watchdog retains the pending epoch while the shared lock is held')
                remaining=row['proof']['expires']-time.monotonic()
                check(remaining>4,'successful probe has a live original deadline before cleanup')
                if trial=='expiry':
                    time.sleep(max(0,row['proof']['expires']-time.monotonic()+1))
                    check(gate().get('result')=='expired' and not gates(),'an expired waiting proof stays closed')
                fcntl.flock(fw,fcntl.LOCK_UN)
                wait(lambda: not gates() and epoch()==distinct,8)
                cleared=snapshot('revocation-committed')
                streams(False,'revocation is effective before permission is restored')
                if trial=='expiry':
                    check(gate().get('result')=='expired' and not gates(),'a drained epoch never revives an expired proof')
                elif restart:
                    result=gate();after=snapshot('restarted-watchdog-rejects-proof')
                    check(pending and result.get('result')=='cancelled' and not after['kernel']
                          and after['intent']==row['intent'] and after['proof']==row['proof'],
                          'watchdog replacement invalidates the pending grant even before its expiry')
                    streams(False,'no held grant can reopen a new process session')
                elif pending:
                    result=gate();after=snapshot('same-proof-retry')
                    check(result.get('result')=='applied' and result.get('expires_uptime')==row['proof']['expires']
                          and after['kernel'] and after['intent']==row['intent'],
                          'same pending proof can commit only after revocation and cannot extend its original expiry')
                    streams(True,'real traffic resumes after ordered retry')
                else:
                    check(cleared['uptime']<row['proof']['expires'],'still-valid new permit was withdrawn by stale cleanup')
                    baseline_mode=True
            until(lambda s:recover(s) and bool(gates()),'ordinary detector resumes healthy forwarding',65)
            if restart:
                fresh=snapshot('fresh-proof-after-watchdog-restart')
                proof=fresh['proof']
                check(row['proof']['native_session'] and proof['native_session'] and
                      proof['native_session']!=row['proof']['native_session'] and proof['clock']==distinct and
                      proof['started']>=int(restarted_at) and proof['probe']==fresh['probe'] and
                      fresh['probe_ok'] and fresh['kernel'] and fresh['lease_result'].get('result')=='applied',
                      'only a newly started probe in the replacement session restores real permission')
            streams(True,'ordinary forwarding recovers on the live detector path')
            if baseline_mode:break
    finally:
        clock(original_wall+(time.monotonic()-original_up))
    check(not baseline_mode,'revocation always precedes the new permit, including after watchdog restart')
