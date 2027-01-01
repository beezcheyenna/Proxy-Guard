if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import csv,hashlib,json,collections,re,unicodedata
a=P('analysis')
old=P((_lab_root + '/projects/2.0.1'))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(old/'source.sha256')=='33c4b80347d2144991b1ffbaf08e9b639afc52d24771dbc9f2c9e1c4b7da246e'
baseline={x[66:]:x[:64] for x in (old/'source.sha256').read_text().splitlines()}
def normalize(x):return ' '.join(unicodedata.normalize('NFC',x).split())
def vocab(root,l):
 n='package/i18n/'+('zh-cn' if l=='zh' else l)+'.po'
 path=root/'src'/n
 if root==old:assert sha(path)==baseline[n]
 return {json.loads(k):normalize(json.loads(v)or json.loads(k))for k,v in re.findall(r'^msgid (".*")\nmsgstr (".*")$',path.read_text(),re.M)if k!='""'}
langs='zh en fa ja ru'.split()
current={l:vocab(P('.'),l)for l in langs}
oldwords={l:set(vocab(old,l).values())-set(current[l].values())for l in langs}
english=set(current['en'].values())
def out(n,h):
 f=(a/(n+'.tsv')).open('w',encoding='utf-8-sig',newline='');w=csv.writer(f,delimiter='\t');w.writerow(h.split());return w.writerow
summary=out('界面用词','组 固件 语言 页面 截图 文本行 标签带for 未绑定数 潜在溢出 占位符 旧译候选 英文候选')
label=out('标签指向','组 语言 页面 ID 标签 原生关联 对应ID')
outside=out('控件边界','组 语言 页面 类型 class 文字 容器宽 内容宽 容器高 内容高')
find=out('文案候选','组 语言 页面 类型 内容')
js=out('脚本响应','组 语言 路径 响应码 SHA256 吻合')
tabs=out('标签与操作项','组 语言 位置 期望 页面 一致')
E=collections.Counter();T=collections.Counter();missing=collections.Counter();F=collections.Counter();unresolved=collections.Counter()
s1=['General settings','Protection scope','Connection checks','Scheduled Internet blocking','Failure protection and recovery','Plugin health, logs and recovery','Local control API']
s2=['Run setup wizard','Raw UCI configuration','Reload last confirmed settings','Restore defaults and set up again','Check current settings','Test proxy settings in this form','View sanitized diagnostic report']
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());group=m['code'];fw=m['fw']
 if not group.startswith('pkg-grid-') or m['result']!='executed':continue
 path=p.parent/'browser/evidence'
 events=[json.loads(s)for s in (path/'ui.jsonl').read_text().splitlines()]
 for e in events:
  k=e['id'];v=e.get('value');code=k.split('.',1)[-1];l=code.split('-')[0]
  if k.startswith('served.'):
   lng,file=code.split('.',1)
   js([group,lng,file,*v,e.get('result')]);T['served']+=1;T['matched']+=e.get('result')=='match'
  if k.startswith('language.'):
   for typ,want,vals in [('tab',s1,[x[2]for x in v[0]if x[1]]),('tools',s2,v[1][:7])]:
    for i,source in enumerate(want):
     msg=current[l][source];val=normalize(vals[i]) if i<len(vals)else''
     tabs([group,l,typ+str(i),msg,val,msg==val]);T['bindings']+=1;T['binding mismatch']+=msg!=val
     if msg!=val:missing[l,typ,msg[:50],val[:50]]+=1
  if not k.startswith('wording.'):continue
  T['pages']+=1
  rows=[normalize(t)for t in v['text'].splitlines()if t.strip()]
  texts=set(rows)
  for f in v['fields']:texts.update(normalize(t)for _,t in f[3] if t)
  legacy={t for t in texts & oldwords[l] if len(t)>=5}
  untranslated={t for t in texts&english-set(current[l].values())if len(t)>=7 and ' 'in t}if l!='en'else set()
  for typ,items in [('旧词',legacy),('英文',untranslated),('占位符',v['slots'])]:
   for t in items:find([group,l,code,typ,t]);F[l,typ,t[:70]]+=1
  for t in v['edge']:outside([group,l,code,*t]);E[l,t[0],t[1][:36]]+=1
  bad=0
  for link,title,ok,exists in v['labels']:
   label([group,l,code,link,title,ok,exists]);T['labels']+=1
   if not ok:bad+=1;unresolved[link,exists]+=1
  summary([group,fw,l,code,path/(code+'.png'),len(rows),len(v['labels']),bad,len(v['edge']),len(v['slots']),len(legacy),len(untranslated)])
print(dict(T))
for title,c in [('outside',E),('copy',F),('mismatch',missing),('unbound',unresolved)]:print(title,sum(c.values()),len(c),c.most_common(4))

