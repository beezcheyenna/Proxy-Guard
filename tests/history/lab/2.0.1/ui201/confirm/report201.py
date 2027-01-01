if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib,collections,re
def rd(f):return json.loads(P(f).read_text())
def lines(f):return [json.loads(v)for v in P(f).read_text().splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
m=rd('confirm/results.json')
out=P('confirm')
t=(out/'入口核查.tsv').open('w',encoding='utf-8-sig')
w=csv.writer(t,delimiter='\t')
w.writerow('组 语言 宽度 启用 第三方 目标数 含官方目标 校验提示 直接按钮数 原始页返回链接 可见操作 先测试再诊断引导 官方RPC结果 实际SOCKS端口 表单SOCKS端口 配置未保存 截图'.split())
ret=[];checks=collections.Counter()
for key,d in m.items():
 r=P(d['root']);b=r/'browser/evidence'
 ev=lines(b/'ui.jsonl')
 data={e['id']:e for e in ev}
 for arg in d['targets']:
  lang=arg.split('-')[0];width=int(arg.rsplit('_',1)[1])
  e={k.split('.',1)[1]:x for k,x in data.items() if k.startswith(lang+'.')}
  allgood=lambda x:all(e.get(test,{}).get('result')=='match' for test in x.split())
  entry=e.get('raw.only-path',{}).get('value',{})
  info=e.get('official.port',{}).get('detail',{})
  wn=e.get('raw.only',{}).get('detail',[])
  cls=e.get('clear.confirm',{}).get('detail',{})
  row=[key,lang,width,entry.get('enabled'),entry.get('web'),entry.get('targets'),entry.get('replacement'),(wn or [''])[0],entry.get('button'),entry.get('links'),entry.get('actions'),allgood('unsaved.officialLabel.text'),info.get('passed'),info.get('socks'),e.get('unsaved.result',{}).get('detail',{}).get('form'),d['unchanged'] and allgood('raw.noApply'),b/(lang+'-only.png')]
  if 'raw.only' in e:w.writerow(row)
  outcome=dict(UUID=allgood('uuid.ready uuid.cancel uuid.confirm uuid.reload'),clear=allgood('clear.cancel clear.confirm clear.label clear.reload'),official=allgood('official.port official.visible official.success'),port=allgood('original.result unsaved.result original.unchanged unsaved.unchanged probe.noApply'),files=allgood('report.download raw.file'),raw=allgood('raw.only raw.public raw.provider raw.switch raw.maximum raw.wrong raw.syntax raw.large'),guide=(entry.get('button')==0 and entry.get('back')==1 and allgood('raw.only unsaved.officialLabel.text')),back=allgood('raw.backToOfficial.text raw.backToForm.text'))
  if key=='confirm-c':outcome={k:outcome[k] for k in ['official','port']}
  checks.update(outcome)
  ret.append((key,lang,width,cls,outcome))
  if key=='confirm-a' and lang=='zh':zh=b
  print(key,lang,width,outcome)
print('total',len(ret),checks)
print('zh',zh)
print('A first',ret[0][3])
print('B first',next((z[3]for z in ret if z[0]=='confirm-b'),None))
print('warnings',[(k,len(d['observations']))for k,d in m.items()])
print('counts',sum(d['matches']for d in m.values()),sum(d['reviews']for d in m.values()),sum(d['shots']for d in m.values()))
print('layout cases',len(list(csv.DictReader(open('confirm/layouts.tsv',encoding='utf-8-sig'),delimiter='\t'))))

