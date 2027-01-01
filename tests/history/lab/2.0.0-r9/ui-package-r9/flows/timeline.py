"""Compact view of a VM-only UCI transaction, token fields explicitly excluded."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,time,pathlib,hashlib,re
Q=pathlib.Path
with Q('flows/sequence.tsv').open('w') as out:
 def put(*vals):print(*vals,sep='\t',file=out)
 put('组','来源','Unix时间(ms)','事件','内容')
 for s in json.loads(Q('flows/index.json').read_text()):
  case=Q('runs')/s['case'];data=json.loads((case/'case.json').read_text()); seq=[]
  if not s.get('before'):continue
  tl=case/data['fw']/'evidence/timeline'
  prev=''
  if (tl/'revisions').is_file():
   for row in (tl/'revisions').read_text().splitlines():
    up,t,sha=row.split()
    if sha==prev:continue
    prev=sha
    snapshot=tl/(up+'.uci')
    def keys(path):
     return dict(re.findall(r"option (enabled|setup_complete|mode|socks_port|proxy_client|setup_complete) '([^']*)'",path.read_text()))
    seq.append((int(t)*1000,'路由','配置变动或初始样本',{'sha':sha,'values':keys(snapshot)if snapshot.exists() else {}}))
  B=case/'browser/evidence';prev={}
  for file,kind in [('clicks.jsonl','点击'),('rpc.jsonl','RPC')]:
   if not (B/file).is_file():continue
   for l in (B/file).read_text().splitlines():
    x=json.loads(l)
    if kind=='点击':seq.append((x['at'],kind,x.get('key',''),x.get('xy')))
    else:
     k=x['svc']+'.'+x['fn'];m={a:b for a,b in x.items() if a not in ('svc','fn','at') and (b or a=='rc')};trial=m.get('trial',{})
     norm={a:b for a,b in m.items() if a!='trial'}
     if trial:norm['trial']={a:b for a,b in trial.items() if a not in ('remaining','remaining_ms')}
     if prev.get(k)==norm and x['fn'] in ('status','setup_info','logs','api_credentials','changes'):continue
     prev[k]=norm;seq.append((x['at'],kind,k,m))
  for t,k,n,v in sorted(seq,key=lambda x:x[0]):
   put(s['id'],k,t,n.replace('\n',' '),json.dumps(v,ensure_ascii=False))
