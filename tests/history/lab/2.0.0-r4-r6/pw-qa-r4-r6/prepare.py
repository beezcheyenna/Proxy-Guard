if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,hashlib,sys,os,json,ast
q=P.cwd()
assert q.name=='2.0.0-r4-r6'
original=q/'original'
hashes={'r4':'73331761b3610ad83e6044ba17fc8fa7084701ecce1b0302a058cda241f475ac','r6':'80d3da1ef5384c1f9d3cd38fe96c0206dd9ca4d1611e61c3c1823c494fa559e1'}
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rep(text,old,new):
 if old not in text:raise Exception(old)
 return text.replace(old,new)
for v,h in hashes.items():
 d=q/'bundles'/v
 assert digest(d/'SHA256SUMS')==h
 items={line.split()[1]:line.split()[0]for line in(d/'SHA256SUMS').read_text().splitlines()}
 assert len(items)==12 and len(list(d.iterdir()))==13
 for name,sha in items.items():assert sha==digest(d/name)
 (q/'checks'/(v+'.json')).write_text(json.dumps(dict(sha=h,items=items),indent=2))
def make(name,ext=''):
 root=q/'scripts'/name
 root.mkdir()
 for f in ['runner.py','duet.py','ui_run.py']:shutil.copy2(original/f,root/f)
 for folder in ['guest','ui']:shutil.copytree(original/folder,root/folder)
 if ext:
  p=original/'extras'/ext
  for f in p.rglob('*'):
   rel=f.relative_to(p)
   if f.is_file() and (rel.parts[0]in('guest','ui')or rel.name in ('duet.py','ui_run.py')):shutil.copy2(f,root/rel)
 shutil.copy2(q/'vmguard.py',root/'vmguard.py')
 shutil.copy2(q/'meter.py',root/'guest/meter.py')
 p=root/'runner.py'
 s=p.read_text().replace('2.0.0-r4',q.name).replace("'qa4-'","'pw46-'")
 s=rep(s,"CAND=Q/'candidate'","import vmguard\nVER=os.environ['BUILD46']\nassert VER in ('r4','r6')\nCAND=Q/'bundles'/VER")
 s=rep(s,'range(10,-1,-1)','range(1,-1,-1)')
 s=rep(s,'self.proc=sp.Popen(args,','self.proc=vmguard.launch(args,')
 s=rep(s,"self.rec.update(exit=","vmguard.note('exited',pid=self.proc.pid,rc=self.proc.returncode)\n  self.rec.update(exit=")
 s=rep(s,"token=secrets.token_hex(4)","token=secrets.token_hex(4)")
 s=rep(s,"self.info={'fw':fw,", "self.info={'pair':os.environ['PAIR46'],'variant':VER,'script':str(SRC.relative_to(Q)),'fw':fw,")
 s=rep(s,"self.info['profile']='2.0.0-4'","self.info['profile']='2.0.0-'+VER[1]\n  (work/'version').write_text(VER[1]+'\\n')")
 s=rep(s,"expected=json.loads((Q/'inventory/target.json').read_text())['approved']","manifest=json.loads((Q/'checks'/(VER+'.json')).read_text());expected=manifest['items']")
 s=rep(s,"=="+repr(hashes['r4']),"==manifest['sha']=="+repr(hashes)+"[VER]")
 s=rep(s,"self.info['installed']=time.time()",'''self.info['installed']=time.time()
  installed=gline=machine.do("grep '^luci-app-proxy-guard' /mnt/out/packages-after; sha256sum /mnt/qa/luci-app-proxy-guard*","verify.txt")
  assert target in gline and re.search(r'2\\.0\\.0-r?'+VER[1]+r'(\\s|$)',installed)
  self.info['installed_line']=installed.splitlines()[0]''')
 p.write_text(s)
 p=root/'guest/init.sh';s=p.read_text()
 s=rep(s,'cd /mnt/qa\nif command','cd /mnt/qa\nv=$(cat /mnt/qa/version);case "$v" in 4|6) :;; *) exit 41;; esac\nif command')
 s=rep(s,'-r4_x86_64.apk','-r"${v}"_x86_64.apk')
 s=rep(s,"grep -E '^luci-app-proxy-guard( - |-)(2\\.0\\.0-r?4)'",'''grep -E "^luci-app-proxy-guard( - |-)(2\\.0\\.0-r?$v)([[:space:]]|$)"''')
 p.write_text(s)
 p=root/'guest/suite.py';s=p.read_text()
 s=rep(s,"from netlab import *","from netlab import *\nimport meter")
 s=rep(s,'for f in [poll,changes,statefiles,record_events]', 'for f in [poll,changes,statefiles,record_events,meter.sample]')
 s=rep(s,"write('kernel',start=t,",r"""write('kernel',start=t,expires={k:v.split('elements =')[-1].strip()[:184] for k,v in re.findall(r'set (\w+_ifaces) \{([^}]+)',text) if 'elements ='in v},""")
 s=rep(s,'failure_progress count started_at','passwall_elements_since success_count recovery_progress probation_at schedule_prearmed schedule_recheck schedule_release successes failures failure_progress count started_at')
 s=s.replace('n<18000','(n<40000 or "psw_gfw" in line or "psw_black" in line or "_ifaces" in line)')
 s=s.replace("sampled<44000","sampled<85000")
 p.write_text(s)
 for p in root.rglob('*.py'):ast.parse(p.read_text())
 print(name,ext,len(list(root.rglob('*'))))
if __name__=='__main__':
 for item in sys.argv[1:]:make(*item.split('='))

