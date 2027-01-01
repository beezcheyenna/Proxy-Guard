if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import re
p=Path('program/runner.py')
s=p.read_text().replace("2.0.0-r4",Path.cwd().name).replace("CAND=Q/'candidate'","CAND=Q/'kits'").replace('range(8,-1,-1)','range(1,-1,-1)').replace("112 if self.web else 96","112 if self.web else 384")
s=s.replace("args=['qemu-system-x86_64','-name','qa4-'", "args=['qemu-system-x86_64','-name','pgpair-'+self.case.info['lane']+'-'")
s=s.replace('self.proc=sp.Popen(args,','self.proc=sp.Popen(["taskset","-c",self.case.info["cpus"]]+args,')
i=s.index('  package=next(CAND.'); j=s.index('  (work/',i)
s=s[:i]+'''  expected={p.split('/')[-1]:h for h,p in (x.split() for x in (Q/'inventory/ipk.sha256').read_text().splitlines())}
  package=CAND/self.info['pkg']
  assert fw=='is24' and self.client=='pwxr' and self.scene=='house'
  assert sha(package)==expected[package.name]
  shutil.copy2(package,work/package.name)
  (work/'version').write_text(self.info['profile']+'\\\\n')
  self.info['kit']={str(p.relative_to(work)):sha(p) for p in work.rglob('*') if p.is_file()};self.info['runner']=sha(P(__file__))
  self.info['source_media']={'deps':str(disk),'client':str(LAB/'media'/('clients-'+typ+'.raw'))}
  assert self.info['kit'][package.name]==expected[package.name]
'''+s[j:]
s=s.replace("  machine.do('sh /mnt/qa/guest/init.sh",'''  machine.do('dmesg >/mnt/out/kernel-start.log; logread >/mnt/out/syslog-start.log; logread -f </dev/null >>/mnt/out/syslog-all.log 2>&1 & echo $! >/tmp/pair-logpid; sleep 1; kill -0 $(cat /tmp/pair-logpid)','capture-start.txt')
  machine.do('sh /mnt/qa/guest/init.sh''')
s=s[:s.index(' def run(self):')]
p.write_text(s)
p=Path('program/guest/init.sh')
s=p.read_text()
s='\n'.join(("grep -Fx \"luci-app-proxy-guard - $(cat /mnt/qa/version)\" /mnt/out/packages-after" if l.startswith("grep -E '^luci-app-proxy-guard") else l) for l in s.splitlines())+'\n'
p.write_text(s)
for filename in ['wire.py','activity.py']:
 p=Path('program/guest')/filename
 s=p.read_text().replace('100 if (D/', '220 if (D/')
 p.write_text(s)
p=Path('program/guest/suite.py')
s=p.read_text()
s=s.replace("write('kernel',start=t,delta=t-prev,ifaces=ifaces,drops=drops[:18],size=len(text))","write('kernel',start=t,delta=t-prev,ifaces=ifaces,drops=drops,size=len(text),leases=[l.strip()for l in text.splitlines() if 'expires' in l or 'timeout 'in l],rc_read=bool(text))")
s=s.replace("    s=rpc()\n    write('status',","    s=rpc()\n    write('rpc-full',value=s)\n    write('status',")
s=s.replace("and n<18000:",":").replace("and (sampled<44000 or tab in ('passwall','passwall2')):",":")
s=s.replace("  if 'waves'in options:", "  if 'paired' in options:\n   paired();return\n  if 'waves'in options:")
s=s.replace("   expected,panel,app=setup()\n   if scene not in ('calibrate','ui-live'):exercise()\n  finally:diagnostics()","   expected,panel,app=setup()\n   if scene not in ('calibrate','ui-live'):exercise()\n  finally:diagnostics()")
p.write_text(s)
