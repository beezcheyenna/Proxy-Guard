if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
def main(driver,fw='ow25'):
 assert fw in FW
 g=Guest(fw,'saveui',PREP/(fw+'-guard.qcow2'),media(fw),cpu=2,mem=1280,bucket='ui')
 g.peer=True
 v=V/'browser'
 b=Guest('browser','saveui',v/'ubuntu-browser.qcow2',[v/'browser.raw',v/'browser-runtime.raw',P(driver)],cpu=3,mem=2800,bucket='ui')
 b.peer=True;b.args[b.args.index('-netdev')+1]='stream,id=private,server=off,addr.type=unix,addr.path='+str(g.w/'lan.sock')
 b.args[b.args.index('-device')+1]='virtio-net-pci,netdev=private,mac=02:00:5e:02:00:65,romfile='
 b.rec.update(router=g.id);g.rec.update(browser=b.id)
 img=evidence(b)
 try:
  g.boot();mounts(g)
  g.do('set -e; sh /mnt/pg-test/verify.sh; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload','prepare.log',70)
  b.boot()
  g.do('set -e; ip addr show dev br-lan; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; curl -sSI --max-time 7 http://10.77.0.1/cgi-bin/luci/','local.log')
  b.do('set -e; mkdir -p /mnt/ui-export /mnt/ui-driver; mount -o ro /dev/vdd /mnt/ui-driver; mount /dev/vde /mnt/ui-export; uname -a; ip -br a','identity.txt')
  r,s=b.cmd('sh /mnt/ui-driver/start.sh; r=$?; tail -c 1800 /mnt/ui-export/browser.log; sync; exit $r',540);print(s);b.rec['result']=r
  if r==0:
   g.do('set -e; test "$(uci get proxy_guard.main.enabled)" = 0; test "$(uci get proxy_guard.main.debug)" = 1; uci get proxy_guard.main.debug; echo SAVED','committed.txt')
   b.rec['independent_commit_verified']=True
  b.rec['ok']=g.rec['ok']=r==0
 finally:
  b.stop();g.stop();export(b,img)
 return b.rec['ok']
if __name__=='__main__':sys.exit(0 if main(*sys.argv[1:]) else 1)
