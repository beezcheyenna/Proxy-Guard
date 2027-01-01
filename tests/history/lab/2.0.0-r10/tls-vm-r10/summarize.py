if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,hashlib,shutil,re,csv,sys
from pathlib import Path as P
from collections import Counter
def read(f):return json.loads(P(f).read_text())
def write(f,d):P(f).write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n')
def sha(f):return hashlib.sha256(P(f).read_bytes()).hexdigest()
def table(path,cols,rows):
 with open(path,'w') as f:
  w=csv.writer(f,delimiter='\t')
  w.writerow(cols)
  for row in rows:w.writerow(row)
def cp(f,relative=None):
 f=P(f)
 if not f.exists():return
 dest=deliver/(relative or f)
 dest.parent.mkdir(exist_ok=True,parents=True)
 shutil.copyfile(f,dest)
def import_report(f):
 # These are internal summaries. Raw serial / request logs stay on the VM host.
 path=P(f)
 if not path.exists():return
 dst=deliver/path;dst.parent.mkdir(exist_ok=True,parents=True)
 s=re.sub(r'\[([^\]]+)\]\((?!https?://)([^)]+)\)',lambda m:m[1]+'（`'+m[2]+'`）',path.read_text())
 dst.write_text(s+'\n\n详细记录保存在 Ubuntu 测试主机目录 `'+str(path.resolve().parent)+'`。\n')
deliver=P('evidence');deliver.mkdir(exist_ok=True)
origin=read('checks/origin.json')
mods={r['target']:r['native_sha256'] for r in origin}
assets={r['target']:r['sha256_vm'] for r in origin}
assert len(origin)==10
for f in ['checks/origin.json','checks/r10.json','candidate/SHA256SUMS','life/summary.json','life/summary.tsv','ui/summary.json','ui/baseline.json','ui/api-summary.json','ui/交叉检查.tsv','ui/API回显.tsv','arm/results.tsv','arm/upgrades.json','net/内核许可.csv','net/持续TCP.csv']:
 cp(f)
for f in ['ui/报告.md','net/报告.md','arm/报告.md','net/对照.md']:import_report(f)
rows=read('life/summary.json')
tls=[];matched=[];records=[]
for r in rows:
 c=P('runs')/r['id']
 result=read(c/'case.json')
 g=c/r['fw'];e=g/'evidence'
 if (e/'untouched.json').exists():cp(e/'untouched.json',P('life')/(c.name+'-vendor.json'))
 if not r['ok']:continue
 t=r['fw'][-2:]+'-x86_64'
 assert assets[t]==r['target']
 if r['reboot']:assert (g/'pre-boot.txt').read_text().strip()!=(g/'post-boot.txt').read_text().strip()
 if r['case'].startswith('fresh'):
  tests=[json.loads(x) for x in (e/'tls-results.jsonl').read_text().splitlines()]
  assert len(tests)==19
  for test in tests:
   v=test['result']
   tls.append((r['fw'],r['release'],test['case'],v.get('code'),v.get('rc'),v.get('ok'),v.get('nonce_verified'),v.get('reason'),v.get('request_ms')))
  assert mods[t] in (e/'restored.log').read_text()
  for fn in ['fresh.log','modules.log','restored.log']:
   cp(e/fn,'life/'+r['fw']+'-'+fn)
 if r['case'] in ['r8','r9','same','legacy']:
  logs=[(e/f).read_text() for f in ('upgrade.log','after.log')]
  assert all(mods[t] in data for data in logs)
  records.append([r['fw'],r['release'],r['case'],r.get('byte_identical'),r.get('uci_identical'),r['reboot'],r.get('same_default',''),r['target'],mods[t],r['id']])
 if (e/'boot-recovery.json').is_file():
  data=read(e/'boot-recovery.json')
  matched.append([r['fw'],r['case'],data['setup']['phase'],data['setup']['reason'],data['enforcement'],r['id']])
table(deliver/'life/TLS.tsv',['系统','版本','检查项','HTTP','curl','成功响应','随机数验证','原因','请求时间毫秒'],tls)
table(deliver/'life/升级.tsv',['系统','版本','原包','文件字节相同','UCI一致','已重启','同版本默认行为','新包SHA256','原生模块SHA256','证据'],records)
table(deliver/'life/异常恢复.tsv',['系统','场景','最终阶段','原因','保护状态','证据'],matched)
ui=read('ui/summary.json')
for u in ui:
 t=u['fw'][-2:]+'-x86_64'
 assert u['complete'] and u['module']==mods[t] and u['hash']==assets[t]
print('fresh',len(tls)//19,'upgrade',len(records),'checkpoints',len(matched),'UI',sum(u['matches'] for u in ui))
print('Successful reboots',sum(bool(r['reboot']) and r['ok'] for r in rows))
print('exits',Counter((r['fw'],r['case']) for r in rows if r['ok']))
