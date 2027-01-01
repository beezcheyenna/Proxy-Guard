if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import ast,shutil
k=P('scripts/arm64');k.mkdir()
shutil.copy2('scripts/base/runner.py',k/'engine.py')
g=P('vmguard.py').read_text().replace("'qemu-system-x86_64'","'qemu-system-aarch64'").replace("len(devs) in [1,2]","len(devs)==0 and not any('net-pci' in a or 'user,' in a for a in args)")
ast.parse(g);(k/'vmguard.py').write_text(g)
s=P('original/armrunner.py').read_text().replace('from runner import *','from engine import *')
s=s.replace("self.name=name;self.path=Q/'arm'/name;self.path.mkdir(parents=True)","self.name='qa7-'+name;self.path=Q/'runs'/name/self.fw;self.path.mkdir(parents=True)")
s=s.replace("def record(self):save(self.path/'arm.json',self.rec)",'''def record(self):
  save(self.path/'arm.json',self.rec)
  case=dict(variant='r7',fw=self.fw,client='none',scenario='arm-check',args=[self.chip],script='scripts/arm64',runner=sha(P(__file__)),code=os.environ['GROUP7'],profile='2.0.0-7',started=self.rec['started'],result=self.rec['result']if 'finished'in self.rec else 'in-progress')
  case[self.fw]=self.rec
  if 'finished'in self.rec:case['finished']=self.rec['finished']
  save(self.path.parent/'case.json',case)''')
s=s.replace("Q/'inventory/target.json'","Q/'checks/r7.json'").replace("['approved']","['items']")
s=s.replace('assert sha(package)==target',"""assert sha(package)==target
  assert sha(CAND/'SHA256SUMS')=='fdedf70c53787e75cdbe5f1bede3fed0d1a8404b44a5828557b51ec3bf546521'""")
s=s.replace('self.proc=sp.Popen(args,','self.proc=vmguard.launch(args,')

key="  s=json.loads(self.do("
s=s.replace(key,"""  installed=self.do("set -e; "+("opkg list-installed"if v=='24'else"apk --no-network list --installed")+" | grep '^luci-app-proxy-guard';cd /mnt/pg;sha256sum luci-app-proxy-guard*","verify.txt",100)
  assert target in installed and re.search(r'2\\.0\\.0-r?7(?:\\s|$)',installed)
  self.rec['installed_line']=installed.splitlines()[0]
  s=json.loads(self.do(""")
s=s.replace("('mode','phase','version','enabled','enforcement','firewall_present')","('mode','phase','version','enabled','enforcement','firewall_present','package_release')")
s=s.replace("assert s['version']=='2.0.0'", "assert s.get('package_release')==7 and s['version']=='2.0.0'")
i=s.index("  self.do(('opkg remove");j=s.index("  self.rec['result']='executed'",i)
s=s[:i]+"""  now=json.loads(self.do('ubus -S -t 50 call proxy_guard status','restarted.json',80))
  assert now.get('package_release')==7 and now.get('enabled')==False and now.get('enforcement')=='off'
  for port in ('0','1','65535','65536'):
   draft={'mode':'monitor','enabled':'1','interfaces':['br-lan'],'sources4':['192.0.2.0/24'],'sources6':['fd77:88::/64'],'socks_port':port,'targets':['https://one.test/|204','https://two.test/|204']}
   data=json.dumps({'draft':json.dumps(draft,separators=(',',':'))},separators=(',',':'))
   answer=json.loads(self.do("ubus -S -t 46 call proxy_guard preflight '"+data+"'","check-"+port+".json",85))
   assert answer.get('ok')==(port in ('1','65535')),answer.get('error')
"""+s[j:]
s=s[:s.index("if __name__=='__main__':")]+"""if __name__=='__main__':
 assert sys.argv[3]=='arm-check'
 raise SystemExit(0 if run(sys.argv[1][3:],sys.argv[4])=='executed' else 3)
"""
ast.parse(s);(k/'runner.py').write_text(s)

