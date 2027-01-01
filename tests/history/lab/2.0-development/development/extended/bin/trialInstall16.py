if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import gzip,base64
w=P(os.environ['W'])
fw,held,index=sys.argv[1:]
assert fw in FW and held in ('natural','hold','committed','unreadable','rollback','busy') and index.isdigit()
image=media(fw)
g=Guest(fw,'trial-'+held+'-'+index,PREP/(fw+'-guard.qcow2'),image,cpu=2,mem=1152,bucket='pending-reinstall')
g.rec.update(held=held,index=index,controller_sha256=sha(P(__file__)),current_media=sha(image[0]))
prog=w/'src/tests/native_package_replacement.py'
g.rec['tester_sha256']=sha(prog)
try:
 g.boot();g.inventory();mounts(g,"mount -t tmpfs -o size=4m tmpfs /mnt/pg-evidence")
 g.do("echo '"+sha(prog)+"  /mnt/pg-test/tests/native_package_replacement.py'|sha256sum -c -",'input.log')
 status,res=g.cmd("cd /mnt/pg-test/tests && python3 -Bu native_package_replacement.py --pending-reinstall "+held,310)
 (g.ev/'result.log').write_text(res+'\n')
 print(res[-900:])
 g.rec.update(test_rc=status)
 g.do('cat /mnt/pg-evidence/trial-installer.txt 2>/dev/null || true','installer.log')
 g.do('logread |tail -n145;dmesg |tail -n12','system.log')
 assert not status
 r,=[json.loads(t[7:])for t in res.splitlines()if t.startswith('RECORD ')]
 g.rec['record']=r
 assert r['matches']and r['rc']==0
 g.rec.update(ok=True)
finally:g.stop()
assert g.rec['powered_off']and not g.rec['status']
run('qemu-img','check','-q',g.disk)
print(g.id,'OK')
