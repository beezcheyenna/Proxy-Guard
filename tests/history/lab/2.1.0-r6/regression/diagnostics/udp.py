if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('vm/life/test.py').read_text()
s=s.replace(" stage=c.ram/'kit';stage.mkdir()", """ c.path.rename(Q.parent/'diagnostics/runs'/c.path.name);c.path=Q.parent/'diagnostics/runs'/c.path.name
 c.info['ipk']=record['sha256']
 stage=c.ram/'kit';stage.mkdir()""")
s=s.replace(" # A cold-case proxy", """ shutil.copy2(kitroot/'diagnostics/loopback-observed.py',tests/'net_loopback.py')
 # A cold-case proxy""")
s=s[:s.index(" step('ech'")]+s[s.index(" step('loopback'"):]
s=s[:s.index(" step('regression'")]+s[s.index(" step('finish'"):]
compile(s,'udp-observed','exec')
P('vm/life/udp-observed.py').write_text(s)
a=P('src/tests/net_loopback.py').read_text()
# Preserve all UDP code and assertions in the original eight-case loop.
start=a.rindex('    lua(',0,a.index('assert(udp.available())',a.index('def run(')))
tail=a.index("    for mode in ('retry-stall'",start)
loop=a[start:tail].replace('    local attempts=',"    print('OBSERVE', name, r.code, tostring(r.timed_out), r.milliseconds, r.attempts, stats.associations)\n    local attempts=")
h=a[:a.index('    lua(',a.index('def run('))]+loop+a[a.index("if __name__ == '__main__':"):]
h=h.replace('            run(tmp, server)',"""            failed=0
            for i in range(12):
                print('ROUND',i,flush=True)
                server.udp_seen.clear()
                try:run(tmp,server)
                except (AssertionError,subprocess.CalledProcessError) as exc:
                    failed+=1
                    print('FAILED',i,repr(exc),flush=True)
            assert not failed,failed""")
compile(h,'udp-lab','exec');assert 'r.milliseconds<1250' in h
P('diagnostics/loopback-observed.py').write_text(h)
