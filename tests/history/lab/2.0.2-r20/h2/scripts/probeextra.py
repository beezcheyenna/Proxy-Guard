# Separate, disposable guest. Confirm warm cache, independent ports,
# negative expiry and short budgets using the installed package.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import statistics
from contextlib import contextmanager
live=Path('/var/run/proxy-guard')
@contextmanager
def service(kind):
    with Relay(('127.0.0.1',0),Handler) as s:
        s.case=kind
        s.wire,s.lookups,s.errors,s.requests=[],[],[],[]
        auth=live/('socks-h2qa-'+str(s.server_address[1])+'.json')
        auth.write_text('{"username":"ech-user","password":"testonly"}')
        auth.chmod(0o600)
        s.thread = threading.Thread(target=s.serve_forever,args=(.02,),daemon=True)
        s.thread.start()
        try:yield s
        finally:
            s.shutdown()
            s.thread.join()
            auth.unlink()
            assert not s.errors,s.errors

with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/'client.lua'
    path.write_text(client.replace('local out={}',"c._socks_auth_file='/var/run/proxy-guard/socks-h2qa-'..arg[2]..'.json'"))
    env=dict(os.environ,CURL_CA_BUNDLE=str(root/'ca.crt'))
    def check(s,mode,expected,ms=2800):
        t=time.monotonic()
        r=subprocess.run([lua,str(path),mode,str(s.server_address[1]),str(ms),'https://web-one.test/check'],
                         env=env,timeout=6,capture_output=True,text=True)
        elapsed=round((time.monotonic()-t)*1000,2)
        assert r.returncode==0,(mode,r.returncode,r.stderr[-220:])
        row=r.stdout.split()
        assert row==expected,(mode,row,expected,s.errors)
        assert not s.errors and elapsed<ms+300,(mode,s.errors,elapsed)
        return elapsed
    good=['0','204','accepted','-']
    miss=['0','204','unavailable','-']
    outputs={'basic':['0','200','accepted','ok'],'diagnostic':['0','200','accepted','ok'],
             'web':good,'ip':['0','200','accepted','match','primary']}
    modes=list(outputs)
    times={k:[] for k in modes}
    with service('normal') as a,service('negative') as b:
        for j in range(30):
            for mode in modes:
                times[mode].append(check(a,mode,outputs[mode]))
            if j==0:check(b,'web',miss)
            time.sleep(.35)
        assert sorted(a.lookups)==sorted([origin,web,ip]),a.lookups
        assert len(a.requests)==123 and len(a.wire)==123 and all(r[2]=='HTTP/2' for r in a.requests)
        assert sum(w[2] for w in a.wire)==120
        assert len(b.lookups)==1
        b.case='normal'
        check(b,'web',good)
        assert b.lookups==[web,web]
        check(a,'web',good)
        assert len(a.lookups)==3
        print('PASS authenticated H2 120/120 ECH across four modes, 3 DoH; same name on another port isolated, expired negative retried')
        print('duration_ms cold median_warm max_warm including local Lua and fixture processes')
        for k,series in times.items():
            print(k,series[0],round(statistics.median(series[1:]),2),max(series[1:]))
    with service('negative') as s:
        check(s,'web',miss)
        s.case='normal'
        check(s,'web',miss)
        assert len(s.lookups)==1
        time.sleep(10.25)
        check(s,'web',good)
        assert len(s.lookups)==2
        print('PASS missing configuration reused before 10 s and refreshed after expiration')
    with service('normal') as s:
        check(s,'web',miss,270)
        assert not s.lookups
        check(s,'web',good)
        assert s.lookups==[web]
        print('PASS query skipped below 100 ms discovery budget; no cached false negative')
    files=list(live.glob('https-ech-v2-*'))
    assert 1<=len(files)<=64
    for p in files:
        assert p.stat().st_mode&0o777==0o600
        assert not any(x in p.read_bytes() for x in (b'ech-user',b'testonly',b'fixture123',b'web-one.test',b'exit.test',b'hb.pghb.app',b'https://'))
    print('PASS cache permissions, bounded entries and no plaintext names, credentials, URLs or nonce',len(files))
