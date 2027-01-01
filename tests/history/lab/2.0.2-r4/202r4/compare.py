if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,sys,shutil,json,csv
Q=P("checks")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def obj(p):return json.loads(p.read_text())
def rows(p):return [json.loads(l) for l in p.read_text().splitlines()]
def table(p,header,body):
 with (Q/p).open("w") as f:
  w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(header.split());w.writerows(body)
def cp(p,d):
 d.mkdir(parents=True,exist_ok=True);shutil.copy2(p,d/p.name)
def check_net(v,fw):
 assert v['result']=='executed' and v[fw]['exit']==0 and v[fw]['boot']
 cmd=v[fw]['command'];assert cmd[cmd.index('-nic')+1]=='none'
 devs=[cmd[i+1] for i,c in enumerate(cmd) if c=='-netdev'];assert len(devs)==1 and 'addr.type=unix' in devs[0]
def payload(root):return obj(root/'kit/files.json')['luci-app-proxy-guard']['files']
def key(n):
 if n in ('reject_official_p384','reject_diagnostic_p384'):return n.replace('reject','fallback')
 return n
def hello(it):return it["client_hellos"][0] if it["client_hellos"] else {'shares':[],'groups':[]}
def one(d):
 ok=d['result'].get('ok','-')
 n=d['established']
 return [d['case'],d['server_attempts'],len(d['client_hellos']),','.join(map(str,hello(d)['shares'])),n[0][0] if n else '-',(n[0][1] or '-') if n else '-',d['result']['rc'],d['result']['code'],ok]
def third(n):return n.startswith('ordinary_') or n in ['reject_ordinary11','tls12_timeout']
def specs(root,fw):return obj(root/'out'/(fw[2:]+'-x86_64')/'result.json')
outputs={}; runrecords=[]; passed=[]
for case in sorted(P('vm/runs').glob('*/case.json')):
 v=obj(case);fw=v['fw'];rv=v['variant'][-2:]
 if v['scenario']!='negotiate':continue
 e=case.parent/fw/'evidence'
 if v['result']!='executed':
  if v['result']=='in-progress':continue
  dd=Q/'first'/case.parent.name
  cp(case,dd);cp(case.parent/'media.sha256',dd)
  for f in e.glob('*'):
   if f.is_file():cp(f,dd)
  print('initial',rv,fw,v['tests']);continue
 check_net(v,fw)
 assert v['verified'] and len(v['tests'])==(5 if fw=='ow24' else 6) and not any(v['tests'].values())
 root=P('baseline') if rv=='r3' else P('.')
 spec=specs(root,fw); install=obj(e/'install.json')
 pkg=(root/'out/24-x86_64'/spec['filename']) if fw=='ow24' else next((root/'kit').glob('*.apk'))
 assert install['files']==105 and install['release']==int(rv[1:]) and not install['enabled']
 assert install['package_sha256']==sha(pkg) and install['native']==spec['module_sha256']
 checks=case.parent/'media.sha256'
 for s in checks.read_text().splitlines():
  h,path=s.split()
  if path.startswith('source/tests/'):assert sha(root/'src'/path[7:])==h
 d=Q/rv/fw
 cp(case,d);cp(case.parent/fw/'clean.txt',d);cp(checks,d)
 for f in e.glob('*'):
  if f.is_file():cp(f,d)
 tests=rows(e/'tls-results.jsonl')
 assert len(tests)==(20 if fw=='ow24' else 36)
 assert all('PASS '+t['case']+':' in (e/'tls.log').read_text() for t in tests)
 cases={key(t['case']):t for t in tests}
 assert len(cases)==len(tests)
 outputs[rv,fw]=cases
 summary=[rv,fw,install['package'],install['files'],len(cases),sum(third(n)for n in cases),round(v['finished']-v['started'],1),pkg.name,sha(pkg),install['native'],case.parent.name]
 runrecords.append(summary); print('PASS',*summary[:7])
 for name,x in cases.items():
  if name=='expired_recheck':
   assert x['server_attempts']==0 and not x['client_hellos'];continue
  assert x['server_attempts']==1 and len(x['probe_trace']['transfers'])==1
  assert bool(x['probe_trace']['transfers'][0].get('official'))!=third(name)
  assert sum(event['event']=='socks_accept' for event in x['wire'])==1
  if not third(name):assert all(t[0]=='TLSv1.3' for t in x['established'])
  if rv=='r4':assert hello(x)==hello(cases['ordinary_x25519']),name
 for name in ('reject_official_tls12','reject_diagnostic_tls12','reject_no_common_group','reject_official11','reject_ordinary11'):
  t=cases[name]; assert t['result']['rc']==35 and not t['requests'] and not t['established']
 for mode in ('official','diagnostic'):
  assert len(cases['fallback_'+mode+'_x25519']['client_hellos'])==(2 if rv=='r3' else 1)
  assert cases['fallback_'+mode+'_p384']['result']['rc']==(35 if rv=='r3' else 0)
 if fw=='ow25':
  for name in ('official13','diagnostic13','highest_common','ordinary_default'):
   assert cases[name]['established']==[['TLSv1.3','X25519MLKEM768']]
table('summary.tsv','版本 平台 包版本 安装文件数 TLS用例数 第三方用例数 虚拟机运行秒数 安装包 安装包SHA256 模块SHA256 运行目录',sorted(runrecords))
if len(outputs)!=4:sys.exit(2)
for fw in ('ow24','ow25'):
 a,b=outputs['r3',fw],outputs['r4',fw]
 assert set(a)==set(b)
 for n,x in a.items():
  y=b[n]
  if third(n):
   for k in ['client_hellos','established','server_group','server_attempts','requests']:assert x[k]==y[k],(n,k)
   assert one(x)==one(y)
  elif n not in ('fallback_official_p384','fallback_diagnostic_p384'):
   assert one(x)[4:]==one(y)[4:],(n,one(x),one(y))
  passed.append([fw,'第三方' if third(n) else '官方',*one(x),*one(y)])
h='用例 连接数 ClientHello数 首包密钥份额 TLS 协商组 curl HTTP ok'
table('comparison.tsv','平台 类型 '+' '.join(v+'_'+k for v in ('r3','r4')for k in h.split()),passed)
print('PASS paired cases',len(passed),'including',sum(x[1]=='第三方' for x in passed),'third-party')
print('default',hello(outputs['r4','ow25']['official13']))
a,b=payload(P('baseline')),payload(P('.'));assert a.keys()==b.keys()
diffs=[(k,a[k],b[k]) for k in sorted(a) if a[k]!=b[k]]
table('apk-diff.tsv','路径 r3_SHA256 r4_SHA256',diffs)
print('changed files',[x[0] for x in diffs])
for name in ('24-x86_64','25-x86_64','25-aarch64_generic'):
 p=P('out')/name;v=obj(p/'result.json')
 assert sha(p/v['filename'])==v['sha256'] and sha(p/'native/proxy_guard_native.so')==v['module_sha256']
 for f in ('result.json','elf.txt'):cp(p/f,Q/'build'/name)
 cp(P('logs')/('qa-'+name+'.log'), Q/'build'/name)
for name in ('docs.log','unittests.log','apk-test.log','apk-verify.log'):cp(P('logs')/name,Q/'build')
for root,ver in [(P('.'),'r4'),(P('baseline'),'r3')]:
 for name in ('files.json','SHA256SUMS'):cp(root/'kit'/name,Q/ver/'kit')

