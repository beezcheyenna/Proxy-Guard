if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from armhost import *
w=P(os.environ['W'])
assert w==P.cwd() and O==w/'artifacts/v14' and V==w/'vm/v14'
ver,ff,stage=sys.argv[1:]
assert ver in ('24','25') and ff in ('g','a53','a72','a76')and re.fullmatch('[a-z]+',stage)
fw='arm'+ver
root=w/'vm/base';base=root/(fw+'.raw')
source=w/'build/arm-liveB14'
info=json.loads((source/'sources.json').read_bytes())['releases'][ver+'-'+ff]
media=root/info['filename']
assert sha(media)==info['sha256'] and sha(source/(ver+'-'+ff)/'checksums')==info['checks']
os.environ['ARMCPU']='cortex-a53' if ff=='g'else 'cortex-'+ff
g=Guest(fw,'arm-live-'+stage+'-'+ff,base,[media],bucket='arm-live')
g.rec.update(sha256=sha(media),base_sha256=sha(base),info=info,iteration=stage,case=ff,script_sha256=sha(w/'opt/proto/arm-liveB14.sh'),controller_sha256=sha(P(__file__)))
try:
 g.boot()
 g.do('set -e;uname -a;cat /etc/openwrt_release;ls /sys/class/net;test -z "$(ip route show default)";test -z "$(ip -6 route show default)";mkdir -p /mnt/pg;mount -t ext4 -o ro /dev/vdb /mnt/pg;df -h /;cat /proc/uptime','identity.log',120)
 rc,out=g.cmd('sh /mnt/pg/install.sh >/tmp/pg-guard-arm 2>&1; rc=$?;tail -n 420 /tmp/pg-guard-arm;exit $rc',1450)
 (g.ev/'install.log').write_text(out+'\n')
 g.rec['test_rc']=rc
 g.rec['install_sha256']=sha(g.ev/'install.log')
 print('\n'.join(v[:110]for v in out.splitlines() if v.startswith(('PASS','STEP','FAIL','ERROR')))[-1150:])
 log=g.do('logread|tail -n 240;dmesg|tail -n 20','system.log',85)
 assert not re.search(r'segfault|uncaught exception|general protection fault|unhandled.*fault|invoked oom-killer|kernel panic|stack traceback:',log,re.I)
 assert rc==0,('upgrade',rc)
 gates=re.findall(r'(?m)^GATE_WINDOW (\d+) (\d+) (\d+) (\d+) (\d+) ([\d.]+) ([\d.]+)$',out)
 assert len(gates)==1
 n,k,a,b,z,seconds,gap=gates[0]
 assert n==k and int(n)>=8 and (a,b,z)==('0','0','0')
 assert 'PASS removed '+info['arch']in out and 'PASS clean removal with active policy'in out
 assert out.count('PASS allowing matches nftables')==3 and out.count('PASS blocked matches nftables')==4
 assert 'PASS automatic restoration after upgrade'in out and 'PASS healthy reinstall then second outage'in out
 assert 'PASS verified failure of both local TLS targets after upgrade'in out
 g.rec.update(samples=int(n),elapsed_s=float(seconds),largest_interval_s=float(gap),ok=True)
finally:
 g.stop()
check(g.rec['powered_off'] and g.rec['status']==0,'unclean shutdown')
run('qemu-img','check','-q',g.disk)
print(g.id,'OK')
