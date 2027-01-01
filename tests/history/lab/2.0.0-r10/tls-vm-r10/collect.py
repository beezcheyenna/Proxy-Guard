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
 s=re.sub(r'\[([^\]]+)\]\((?!https?://)([^)]+)\)',lambda m:m[0] if (deliver/path.parent/m[2]).is_file() else m[1]+'（`'+m[2]+'`）',path.read_text())
 dst.write_text(s+'\n\n详细记录保存在 Ubuntu 测试主机目录 `'+str(path.resolve().parent)+'`。\n')
deliver=P('evidence');deliver.mkdir(exist_ok=True)
origin=read('checks/origin.json')
mods={r['target']:r['native_sha256'] for r in origin}
assets={r['target']:r['sha256_vm'] for r in origin}
assert len(origin)==10
for f in ['checks/origin.json','checks/r10.json','candidate/SHA256SUMS','life/summary.json','life/summary.tsv','ui/summary.json','ui/baseline.json','ui/api-summary.json','ui/交叉检查.tsv','ui/API回显.tsv','arm/results.tsv','arm/upgrades.json','net/内核许可.csv','net/持续TCP.csv']:
 cp(f)
for f in ['ui/sequence.tsv','ui/工具栏实测.tsv','arm/target-upgrades.json','arm/logs/tls.tsv','arm/logs/configs.tsv','arm/logs/ports.tsv','arm/logs/lifecycle.tsv','net/结果.json','net/coverage.json','net/timing.json','net/reload.json','net/paths.json','net/permit.json','net/compare.json',*P('net').glob('*.csv')]:cp(f)
for f in ['net/原r10/hash.log','net/pair/分段.json','net/pair/断言.csv','net/pair/核对.csv']:cp(f)
for f in ['net/pair/重载复核.md','ui/报告.md','net/报告.md','arm/报告.md','net/对照.md']:import_report(f)
rows=read('life/summary.json')
tls=[];matched=[];records=[]
for r in rows:
 c=P('runs')/r['id']
 result=read(c/'case.json')
 g=c/r['fw'];e=g/'evidence'
 if (e/'untouched.json').exists():cp(e/'untouched.json',P('life')/(c.name+'-vendor.json'))
 if not r['ok']:
  if r['fw']=='is24' and r['case']=='r8':cp(e/'upgrade.log','life/'+c.name+'-upgrade.log')
  continue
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
  for k in ['upgrade','after']:cp(e/(k+'.log'),'life/'+r['fw']+'-'+r['case']+'-'+k+'.log')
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
def tsv(f):return list(csv.DictReader(P(f).open(),delimiter='\t'))
arm_f=tsv('arm/results.tsv')
assert len(arm_f)==8
for r in arm_f:assert r['result']=='executed' and r['sha256']==assets[('24' if r['format']=='ipk' else '25')+'-'+r['arch']]
assert all(r['uci_bytes_preserved'] and r['removed'] and r['reboot'] and r['after_hash']==assets[r['firmware']+'-aarch64_generic'] for r in read('arm/upgrades.json'))
for r in read('arm/target-upgrades.json'):
 t=r['firmware']+'-'+r['arch']
 assert r['new_native']==mods[t] and r['new']==assets[t]
assert len(tsv('arm/logs/ports.tsv'))==64 and all((r['ok']=='True')==(int(r['port'])in(1,65535)) for r in tsv('arm/logs/ports.tsv'))
assert len(tsv('arm/logs/configs.tsv'))==8 and all(r['matched']=='True' for r in tsv('arm/logs/configs.tsv'))
assert len(tsv('arm/logs/tls.tsv'))==12 and all((r['rc'],r['http'])==(('60','0')if r['test']=='mismatch' else('0','200')) for r in tsv('arm/logs/tls.tsv'))
print('ARM fresh/upgrade 8 each, ports 64, TLS 12')
print('UI',len(ui),sum(u['matches'] for u in ui))
for f in P('runs').glob('*-is24-none-inspect-*/is24/evidence/observed.log'):cp(f,'life/'+f.parents[2].name+'-observed.log')

for f in P('runs').glob('*-is24-none-r8test-*/is24/evidence/observed.log'):cp(f,'life/'+f.parents[2].name+'-observed.log')
for kind in ['pending-natural','uninstall']:
 for f in P('runs').glob('*-none-life-'+kind+'-*/ow*/evidence/'+('pending.log' if kind=='pending-natural' else 'remove-active.log')):cp(f,'life/'+f.parents[1].name+'-'+kind+'.log')
for f in P('runs').glob('*-is24-none-inspect-*/is24/evidence/original.json'):
 cfg=read(f)
 p=f.parent/'observed.log'
 if not p.is_file():continue
 data=[json.loads(l[6:])for l in p.read_text().splitlines() if l.startswith('CHECK ')]
 row=dict(id=f.parents[2].name,initial_config_sha256=cfg['old'],original_module=cfg['prev_sha'],upgrade_start_sha256=data[0]['paths']['proxy_guard'] if data else None,final_sha256=data[-1]['paths']['proxy_guard'] if data else None)
 write(deliver/'life'/(row['id']+'-config.json'),row)
netcheck=read('net/结果.json')
assert (netcheck['executed'],netcheck['passed'],netcheck['checks'],netcheck['audit_passed'],netcheck['audit'])==(18,322,322,294,296)
for f in ['net/逐项断言.csv','net/逐项核对.csv','net/pair/断言.csv','net/pair/核对.csv']:
 r=list(csv.reader(P(f).open(encoding='utf-8-sig')))
 print(f,len(r)-1,r[0],Counter(line[r[0].index('符合')] if '符合' in r[0] else line[-1] for line in r[1:]).most_common(3))

