if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import inspect,contextlib,io
from trace_socks import audit
assert os.environ['tag']=='v7'
fw='ow24'
base=P(os.environ['VROOT'])/'prepared'/'ow24-deps.qcow2'
g=Guest(fw,'absent-pwx',base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='ports')
g.rec.update(test='absent',workload='no-install',transport='socks',combo='pwx',base_sha256=sha(base))
img=evidence(g)
addon=D/'feeds'/'addon-ow24.raw';data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
test_absent='set -e; test -f /etc/pgvm-fixture && test -f /.proxy-guard-test-root; opkg list-installed | cut -d " " -f1 > /tmp/all-names; if grep -iE "proxy[_-]guard" /tmp/all-names;then exit 71;fi;for p in /usr/libexec/proxy-guard-core /etc/init.d/proxy-guard /etc/config/proxy_guard /usr/lib/proxy-guard /var/run/proxy-guard; do test ! -e "$p"; done; nft list ruleset > /tmp/check-pg-rules; if grep -iE "proxy[_-]guard|healthy_ifaces|healthy_times" /tmp/check-pg-rules; then exit 72;fi; cat /etc/openwrt_version; sha256sum native_schedule_traffic.py;echo PASS-ABSENT'
try:
 phase(g,'boot');g.boot();init(g)
 step(g,'initial',test_absent,45)
 step(g,'packet-tools','set -e; mkdir -p /mnt/addon; mount -o ro -t ext4 /dev/vdf /mnt/addon; sh /mnt/addon/install.sh',140)
 client_fixture=inspect.getsource(perform)
 source=client_fixture[client_fixture.index("   old=\"'pgwan'"):client_fixture.index(' if test not in NOCLIENT:client_install')]
 exec('if True:\n'+source)
 client_install(g,'pwx')
 step(g,'bridge','set -e; opkg list-installed | grep -E "passwall|xray"; ip netns exec pglan ip route;ip netns exec pgwan ip route;pidof xray; sleep 24',70)
 step(g,'before',test_absent)
 commands="ip netns exec pgwan python3 -Bu -c "+shlex.quote("exec("+repr("import collections,time,json,os\nfrom pathlib import Path\nassert Path('/etc/pgvm-fixture').exists()and Path('/.proxy-guard-test-root').exists()\np=Path('/mnt/pg-evidence/binds.jsonl')\ndef owned():\n a=set()\n for f in Path('/proc').glob('[0-9]*/cmdline'):\n  try:\n   name=f.read_bytes()\n   if b'backend.json'not in name or b'xray'not in name:continue\n   for fd in (f.parent/'fd').iterdir():\n    try:\n     k=os.readlink(fd)\n     if k.startswith('socket:['):a.add(k[8:-1])\n    except Exception:pass\n  except Exception:continue\n return a\nwith p.open('w',buffering=1)as out:\n while True:\n  a=collections.defaultdict(list);t=time.time()\n  for f in ('udp','udp6'):\n   for l in Path('/proc/net/'+f).read_text().splitlines()[1:]:\n    v=l.split()\n    if not v[2].endswith(':0000'):continue\n    host,port=v[1].rsplit(':',1);a[(host,int(port,16))].append(v[9])\n  d={str(k[1]):v for k,v in a.items()if len(v)>1}\n  ids=owned()if d else set()\n  out.write(json.dumps(dict(t=t,end=time.time(),sockets=len(a),duplicate=d,all_owned=all(i in ids for v in d.values()for i in v)))+'\\n')\n  time.sleep(.3)")+")")+" > /mnt/pg-evidence/bind.log 2>&1 & sensor=$!"
 code=r'''set -e
out=/mnt/pg-evidence
__sensor__
tcpdump -n -i pgwan0 -B 8192 -s 168 -w "$out/proxy.pcap" 'udp and host 10.88.0.2' 2>"$out/proxy-trace.log" & a=$!
tcpdump -n -i br-lan -B 4096 -s 192 -w "$out/lan-wire.pcap" 'port 23456' 2>"$out/lan-wire-capture.txt" & b=$!
ip netns exec pgwan tcpdump -n -i any -B 4096 -s 192 -w "$out/peer-wire.pcap" 'port 23456' 2>"$out/peer-wire-capture.txt" & c=$!
sleep 1
kill -0 $a $b $c $sensor
PG_TEST_TRAFFIC_PACE=1 ip netns exec pglan python3 -B native_schedule_traffic.py send 65 > "$out/raw.json"
sleep 1
kill -INT $a $b $c
wait $a; wait $b; wait $c
kill $sensor; wait $sensor || true
sync
cat "$out"/*wire-capture.txt "$out/proxy-trace.log"'''
 code=code.replace('__sensor__',commands)
 step(g,'test','sh -c '+shlex.quote(' ; '.join(code.replace(' & ',' & ').splitlines())),200)
 step(g,'after',test_absent)
 g.rec['ok']=True
except BaseException as exc:
 g.rec.update(error=str(exc),failure_phase=g.rec['phase']);traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as exc:g.rec.update(capture_error=str(exc))
 g.stop()
 try:export(g,img)
 except BaseException as exc:g.rec.update(export_error=str(exc))
 g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec['ok'],flush=True)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0 and 'capture_error'not in g.rec and 'export_error'not in g.rec
ev=g.ev/'evidence'
for path in ['initial','before','after']:
 assert 'PASS-ABSENT'in (ev/(path+'.log')).read_text()
for path in ['lan-wire-capture.txt','peer-wire-capture.txt','proxy-trace.log']:
 assert '\n0 packets dropped by kernel' in (ev/path).read_text()
assert sha(P('src/tests/native_schedule_traffic.py'))in (ev/'after.log').read_text()
raw=json.loads((ev/'raw.json').read_text());assert len(raw)==8
assert all(r['samples']>60 and r['observed_source']==r['expected_source']for r in raw),raw
with contextlib.redirect_stdout(io.StringIO()):a=audit(ev)
print('analysis',a,'samples',sum(r['samples']for r in raw),'failures',sum(r['failures']for r in raw))
save(g.ev/'verified.json',dict(run=g.id,base='ow24-deps',base_sha256=sha(base),workload_sha256=sha(P('src/tests/native_schedule_traffic.py')),manifest_sha256=sha(g.ev/'manifest.json'),trace=a,streams=raw,checksums={k:sha(ev/k)for k in ['initial.log','before.log','after.log','bridge.log','raw.json','lan-wire.pcap','peer-wire.pcap','proxy.pcap','lan-wire-capture.txt','peer-wire-capture.txt','proxy-trace.log']}))
