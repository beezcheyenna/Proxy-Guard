if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import gzip,base64
fw,tag=sys.argv[1:]
assert fw in FW and re.fullmatch(r'[a-z0-9]+',tag)
old=P(os.environ['PRIOR'])/'opt/deliver17/src/package/root/usr/lib/proxy-guard/core.lua'
assert sha(old)=='642ae90d4cc42dc94eaa988c74e43fdf01478cf773319c3955d80d2a6549ab14'
assert sha(O/'gnu17-set/SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
g=Guest(fw,'rates'+tag,PREP/(fw+'-guard.qcow2'),media(fw),cpu=2,mem=768,bucket='dispatch')
img=evidence(g)
g.rec.update(test='assess-rule-order',processor_set=sorted(os.sched_getaffinity(0)),manifest_sha=sha(O/'gnu17-set/SHA256SUMS'),inputs={})
assert '-nic' in g.args and 'none'==g.args[g.args.index('-nic')+1] and g.args[g.args.index('-netdev')+1]=='stream,id=private,server=on,addr.type=unix,addr.path=lan.sock'
try:
 phase(g,'boot');g.boot();g.inventory()
 mounts(g,'mount -t ext4 /dev/vdd /mnt/pg-evidence')
 g.do('set -e; test -f /etc/pgvm-fixture; test -f /.proxy-guard-test-root; test -z "$(ip netns list)"; python3 -B /mnt/pg-test/check.py','verified-before.txt')
 for dest,src in [('base.lua',old),('gen.lua',P('opt/route28/check.lua')),('test.py',P('opt/route28/trial-dispatch.py'))]:
  b=base64.b64encode(gzip.compress(src.read_bytes())).decode()
  g.rec['inputs'][dest]=sha(src)
  g.do('set -e;cd /mnt/pg-evidence;echo '+b+' | base64 -d|gzip -d >'+dest+';echo "'+sha(src)+'  '+dest+'"|sha256sum -c -',dest+'.receipt')
 step(g,'route','python3 -Bu /mnt/pg-evidence/test.py',650)
 g.do('set -e; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; python3 -B /mnt/pg-test/check.py;sync','verified-after.txt')
 g.rec['ok']=True
except Exception as e:
 g.rec['ok']=False;g.rec['error']=str(e);traceback.print_exc()
finally:
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['status']==0 and g.rec['powered_off'] and g.rec['stopped']
run('qemu-img','check','-q',g.disk)
phase(g,'verified');print(g.id,'OK')
