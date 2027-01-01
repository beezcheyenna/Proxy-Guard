"""Two isolated virtual machines. Unix L2 streams, no host network attachment."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import *
def run_pair(c,g):
 peer=Machine(c,'peer',base('ow24'),[g.drives[0],LABSRC/'media/peer.raw'],True)
 peer.boot()
 peer.do('set -e; test -z "$(ip -4 route show default)"; test ! -e /etc/config/proxy_guard; mkdir -p /mnt/qa /mnt/out /mnt/service; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/service; mount /dev/vdd /mnt/out; cd /mnt/qa; sha256sum -c sha256sums; command -v python3; ip -br link','peer-ready.txt')
 def execute(machine,action,sec=310):
  cmd='python3 -Bu /mnt/qa/guest/duetcase.py '+' '.join([c.fw,c.client,action,*c.args])+' >/mnt/out/'+action+'.log 2>&1; r=$?; tail -c 360 /mnt/out/'+action+'.log; exit $r'
  s=machine.do(cmd,action+'.txt',sec)
  log(c.path.name,action,'completed')
  return s
 execute(peer,'external')
 execute(g,'lanwan')
 execute(peer,'plain')
 execute(g,'connect')
 execute(peer,'service')
 execute(g,'activate')
 execute(peer,'healthy')
 mode=c.args[0]
 if mode=='swap':
  execute(peer,'startwatch')
  execute(g,'change',510)
  execute(peer,'endwatch')
  execute(peer,'resumed')
  execute(g,'after')
  return
 if mode=='trial':execute(g,'pending')
 if mode!='trial':execute(peer,'disconnect')
 execute(peer,'startwatch')
 old=g.do('cat /proc/sys/kernel/random/boot_id','bootid.txt')
 g.do('sync; test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root','pre-reboot.txt')
 g.sock.sendall(b'reboot\r')
 deadline=time.monotonic()+110;data=b''
 while time.monotonic()<deadline:
  data=(data+g.read(1))[-62000:]
  if b'Linux version ' in data:break
 else:raise TimeoutError('no kernel restart')
 g.wait_ready()
 new=g.do('cat /proc/sys/kernel/random/boot_id','bootid-next.txt')
 assert old!=new and len(new)>=36
 g.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount /dev/vdg /mnt/out; cd /mnt/qa; sha256sum -c sha256sums; ip -br a; cat /proc/uptime','reboot-mount.txt')
 if mode=='trial':
  execute(g,'trialresult',245)
  execute(peer,'endwatch')
 else:
  execute(g,'disrupted',200)
  execute(peer,'blocked')
  execute(peer,'reconnect')
  execute(g,'restored',255)
  execute(peer,'endwatch')
 execute(peer,'resumed')
 execute(g,'after')

