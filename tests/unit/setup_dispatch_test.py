"""Exercise the independent watcher with temporary files and a local stand-in for init."""
from pathlib import Path
import subprocess
import tempfile
import time

source=Path(__file__).resolve().parents[2]/'package/root/usr/lib/proxy-guard/setup-watch.uc'

def wait_for(predicate):
    for _ in range(100):
        if predicate():
            return
        time.sleep(.05)
    raise RuntimeError('watcher did not finish the requested operation')

with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root=Path(tmp)
    script=root/'watch.uc'
    request=root/'setup-apply-request'
    running=root/'setup-apply-request.running'
    calls=root/'calls'
    calls.touch()
    init=root/'apply'
    init.write_text("""#!/bin/sh
echo "$2" >> calls
case "$2" in
    busy) test -e retried || { touch retried; exit 75; } ;;
    terminal) exit 1 ;;
    persist) exit 75 ;;
    slow) sleep 0.6 ;;
esac
""")
    init.chmod(0o700)
    text=source.read_text()
    for old,new in [('/etc/proxy-guard/setup/',tmp+'/'),('/etc/config/proxy_guard',tmp+'/config'),
                    ('/var/run/proxy-guard/',tmp+'/'),('/etc/init.d/proxy-guard',str(init)),
                    ('/usr/lib/proxy-guard/setup-watch.uc',str(script)),
                    ('/usr/lib/proxy-guard/setup-lock.uc',tmp+'/unused.uc')]:
        text=text.replace(old,new)
    script.write_text(text.replace('sleep(3000)','sleep(100)'))
    def start():
        return subprocess.Popen(['ucode',str(script)],cwd=root)
    def stop(proc):
        proc.terminate()
        proc.wait(timeout=3)
    running.write_text('resume\n')
    watcher=start()
    try:
        wait_for(lambda: calls.read_text()=='resume\n' and not running.exists())
        for generation in ['busy','terminal','persist','bad input','slow']:
            temp=root/'write'
            temp.write_text(generation+'\n')
            temp.replace(request)
            if generation=='slow':
                wait_for(lambda: 'slow' in calls.read_text())
                stop(watcher)
                watcher=start()
                request.write_text('latest\n')
            wait_for(lambda: not request.exists() and not running.exists())
        expected=['resume','busy','busy','terminal','persist','persist','persist','slow','latest']
        if calls.read_text().splitlines()!=expected:
            raise RuntimeError(calls.read_text())
        print('PASS interrupted handoff, bounded retry, terminal error, malformed request, watcher restart and new save')
    finally:
        stop(watcher)
