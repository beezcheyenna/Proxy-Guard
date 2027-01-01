"""Explicit KVM / TCG comparison with isolated copies of one cold start image."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
from benchvm import BenchGuest
B=O/'path-bench'
SRC='ow24-cold_prepare-pwx-web-sample-2aeaa9'
def newguest(name,base,accel):
 assert accel in ('kvm','tcg')
 disks=media('ow24')+[(D/'clients/client-stage-ow24.raw').resolve()]
 until=time.monotonic()+900
 while True:
  try:
   g=BenchGuest('ow24','path-'+name,base,disks,cpu=4,mem=2048,bucket='path-bench');break
  except RuntimeError as e:
   if time.monotonic()>until or 'slots busy' not in str(e):raise
   time.sleep(7)
 g.accel=accel
 g.args[g.args.index('-cpu')+1]='Nehalem'
 g.args[g.args.index('-machine')+1]='pc,accel='+accel+',smm=off'
 g.rec.update(accel=accel,controller=os.getpid())
 return g
def prepare(size):
 base=V/'run'/SRC/'overlay.qcow2'
 assert json.loads((O/'runs'/SRC/'manifest.json').read_text())['powered_off']
 g=newguest('seed-'+size,base,'kvm')
 g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={V}/base/scale.raw'])
 try:
  g.boot()
  g.do('set -e; mkdir -p /mnt/scale; mount -t ext4 -o ro /dev/vde /mnt/scale; sh /mnt/scale/prepare.sh '+size,'prepared.txt',100)
  g.do("set -e; test -f /etc/pgvm-fixture; echo before; uci -q get passwall.@global_forwarding[0].use_nft || echo absent; opkg status luci-app-passwall | grep -E '^(Package|Version):'; uci set passwall.@global_forwarding[0].use_nft=1; uci commit passwall; echo after; uci get passwall.@global_forwarding[0].use_nft; sha256sum /etc/config/passwall /etc/config/proxy_guard; sync",'mode.txt')
  g.rec['ok']=True
 finally:g.stop()
 check(g.rec.get('powered_off'),'unclean seed')
 g.disk.chmod(0o400)
 run('qemu-img','check','-q',g.disk)
 save(B/(size+'-seed.json'),{'path':str(g.disk),'sha256':sha(g.disk),'id':g.id})
 return g.disk
def stats(g):
 ev=g.ev/'evidence'
 rows=[json.loads(s)for s in (ev/'pg-scale.jsonl').read_text().splitlines()if s.strip()]
 ready=next(r['t']for r in rows if r['pw'])
 peer=next(r['t']for r in rows if r['backend'])
 ok=next(r['t']for r in rows if r['ok'] and r['phase']=='healthy')
 changes={k:sum(int(r[k]!=last[k]) for last,r in zip(rows,rows[1:]) if ready<r['t']<peer)for k in ['scope','sets']}
 assert ready<=peer<=ok and ev.joinpath('passwall.log').read_text().count('运行完成')==1
 assert 'one.test:443' in (ev/'pg-early-boot/backend.log').read_text()
 return dict(id=g.id,accel=g.accel,size=g.rec['size'],base=g.rec['base'],ready=ready,backend=peer,healthy=ok,first_request_s=round(peer-ready,3),healthy_s=round(ok-ready,3),observed_changes=changes)
def bench(size,accel,base):
 seed=json.loads((B/(size+'-seed.json')).read_text())
 check(str(base)==seed['path'] and sha(base)==seed['sha256'],'seed changed')
 g=newguest(size+'-'+accel,base,accel)
 g.rec.update(size=size,seed_hash=seed['sha256'])
 img=evidence(g)
 try:
  g.boot()
  g.do('set -e; test -f /etc/pgvm-fixture; for n in $(seq 1 130); do if test -f /tmp/pg-early-boot/ready.json && ip -n pgwan addr show pgwan1 | grep -q 10.88.0.2; then cat /proc/uptime; exit 0; fi; sleep 1; done; exit 7','wait-fixture.txt',215)
  g.do('set -e; test -e /etc/pgvm-fixture; test -e /.proxy-guard-test-root; mkdir -p /mnt/pg-evidence; mount -t ext4 /dev/vde /mnt/pg-evidence; uname -r; cat /proc/uptime; sha256sum /usr/share/passwall/rules/chnroute* /etc/config/passwall /etc/config/proxy_guard; uci get proxy_guard.main.check_mode; uci get passwall.@global_forwarding[0].use_nft; ip route show default; ip -6 route show default; ip netns list; ip -n pgwan addr show dev pgwan1; test -z "$(ip route show default|grep -v pgwan0)" ','baseline.txt',70)
  g.do('for i in $(seq 1 230); do [ ! -e /tmp/pg-scale.done ] || break; sleep 3; done; cat /proc/uptime; cat /tmp/pg-scale.log; test -f /tmp/pg-scale.done','finish.txt',865)
  g.do('set -e; uci get passwall.@global_forwarding[0].use_nft; nft list tables; cat /proc/uptime; uci get proxy_guard.main.enabled; sha256sum /etc/config/passwall /etc/config/proxy_guard; nft -t list table inet proxy_guard_path >/dev/null','path-verified.txt',60)
  g.rec['ok']=True
 except BaseException as e:g.rec.update(error=str(e));traceback.print_exc()
 finally:
  try:capture(g)
  except BaseException as e:g.rec.update(capture_error=str(e))
  g.stop();export(g,img)
  if g.rec['ok'] and g.rec.get('powered_off'):
   try:
    result=stats(g);save(g.ev/'summary.json',result);print(result,flush=True)
   except Exception as e:g.rec.update(ok=False,error=str(e));traceback.print_exc()
  save(g.ev/'manifest.json',g.rec)
 return bool(g.rec['ok']and g.rec.get('powered_off'))
def main():
 lock=(B/'compare.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 progress=dict(pid=os.getpid(),done=False,results={})
 for size in ('full','tiny'):
  f=B/(size+'-seed.json')
  if f.exists():base=P(json.loads(f.read_text())['path'])
  else:base=prepare(size)
  print('prepared',base,flush=True)
 for accel,size in [('kvm','full'),('kvm','tiny'),('tcg','full'),('tcg','tiny')]:
  key=accel+'-'+size
  base=P(json.loads((B/(size+'-seed.json')).read_text())['path'])
  progress.update(current=key)
  save(B/'progress.json',progress)
  success=bench(size,accel,base)
  progress['results'][key]=success
  save(B/'progress.json',progress)
 progress.update(current=None,done=True);save(B/'progress.json',progress)
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 main()
