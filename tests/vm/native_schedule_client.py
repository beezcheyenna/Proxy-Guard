#!/usr/bin/env python3
"""Scheduled transitions with an actual PassWall client and data traffic."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json, os, subprocess, time
from pathlib import Path
from native_heartbeat_api import call, confirm_change, run, state, uci, uuid_value, wait
from native_log_gap import data

OUT=Path('/mnt/pg-evidence')
assert OUT.is_mount() and Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
checks=[]
def ok(value,label):
    assert value,label
    checks.append(label);print('PASS '+label,flush=True)
def select_state(predicate,label,limit):
    with (OUT/'schedule-states.jsonl').open('a') as out:
        def attempt():
            row=state()
            out.write(json.dumps({'case':label,'wall':time.time(),'uptime':time.monotonic(),'status':row})+'\n')
            out.flush()
            return row if predicate(row) else False
        found=wait(attempt,limit)
    ok(True,label)
    return found
def fault(enabled):
    args=['ip','netns','exec','pgwan','nft']
    if enabled:
        definition='table inet pg_fixture_outage { chain input {type filter hook input priority -300; policy accept; tcp dport 443 drop;}\n}\n'
        subprocess.run(args+['-f','-'],input=definition,text=True,capture_output=True,check=True)
    else:
        run(*args,'delete','table','inet','pg_fixture_outage',check=False)
def main():
    path=Path(__file__).with_name('native_log_recovery_setup.py')
    prepared=subprocess.run(['python3','-B',str(path),'passwall',str(OUT/'schedule-setup')],timeout=165)
    assert prepared.returncode==0,(OUT/'schedule-setup'/'complete.json').read_text()
    select_state(lambda s:s['enforcement']=='allowing' and s.get('fast_watch',{}).get('phase')=='normal',
                 'real PassWall begins in ordinary forwarding after the configured recovery delay',145)
    base=int(time.time())
    start=base+120
    end=start+53
    format_clock=lambda value:time.strftime('%H:%M:%S',time.gmtime(value))
    options={'schedule_enabled':'1','schedule_start':format_clock(start),'schedule_end':format_clock(end),
             'schedule_utc_offset':'+00:00','schedule_repeat':'daily'}
    overlap=os.getenv('PG_TEST_SCHEDULE_API')=='1'
    if overlap:
        options.update(api_enabled='1',api_default_seconds='90',api_max_seconds='100')
    uci(options)
    confirm_change()
    select_state(lambda s:s['enforcement']=='allowing' and s.get('fast_watch',{}).get('phase')=='normal',
                 'normal traffic verified before the newly applied schedule',110)
    data(True, 'before_schedule')
    select_state(lambda s:s.get('schedule',{}).get('active') and s['enforcement']=='blocked',
                 'actual scheduled start independently closes protected traffic',125)
    data(False, 'schedule_active')
    if os.getenv('PG_TEST_SCHEDULE_OUTAGE')=='1':
        while time.time()<end-12:time.sleep(.2)
        fault(True)
        select_state(lambda s:time.time()>=end and s['enforcement']=='blocked',
                     'a newly lost SOCKS path keeps the real gate closed across schedule end',42)
        data(False, 'fault_across_schedule_end')
        fault(False)
        select_state(lambda s:s['enforcement']=='allowing' and s.get('last_probe_ok'),
                     'new successful third-party HTTPS evidence reopens after the fault clears',90)
        data(True, 'probe_after_fault')
    else:
        select_state(lambda s:s.get('schedule',{}).get('active') and s.get('last_probe_ok') and s.get('last_probe_at',0)>end-32,
                     'third-party HTTPS checks actually complete before the end while traffic remains blocked',65)
        if overlap:
            token=wait(uuid_value,20)
            request='schedule-end-independent'
            held=call(token,'request_block',{'seconds':90,'request_id':request})
            ok(held.get('ok') and held.get('effective'),'authenticated API block is active across the automatic window end')
            release=select_state(lambda s:time.time()>=end and 'api' in s.get('block_reasons',[]) and
                                 not s.get('schedule',{}).get('active') and s.get('fast_watch',{}).get('phase')=='sensitive',
                                 'planned observation starts while the timed API block remains independently effective',40)
            ok(release['enforcement']=='blocked','combined kernel status still shows the API interruption')
            data(False, 'api_hold_after_schedule')
            events=Path('/var/run/proxy-guard/fast-events.jsonl')
            def scheduled_events():
                matching=[row for line in events.read_text().splitlines()
                          if (row:=json.loads(line)).get('event')=='fast_schedule_sensitive']
                return matching or False
            matching=wait(scheduled_events,18)
            (OUT/'schedule-end-events.json').write_text(json.dumps(matching,ensure_ascii=False,indent=2)+'\n')
            ok(matching[-1]['message']=='定时断网结束，开始加强监测',
               'schedule transition records observation while the separate API gate still holds')
            answer=call(token,'cancel_block',{'request_id':request})
            ok(answer.get('ok') and answer.get('cancelled'),'the caller withdraws the same active request')
            select_state(lambda s:s['enforcement']=='allowing','fresh real traffic is permitted after the final gate is lifted',32)
            data(True, 'after_api_cancel')
            return
        release=select_state(lambda s:time.time()>=end and s['enforcement']=='allowing' and
                             s.get('fast_watch',{}).get('phase')=='sensitive' and not s['fast_watch'].get('holding'),
                             'fresh scheduled evidence releases directly into sensitive observation',
                             max(30,end-time.time()+28))
        ok(release['sampled_at']-end<10,'release adds no configured 15-second fault delay')
        data(True, 'scheduled_release')

if __name__=='__main__':
    try:
        main()
    finally:
        fault(False)
        (OUT/'schedule-client-checks.json').write_text(json.dumps(checks,indent=2))
