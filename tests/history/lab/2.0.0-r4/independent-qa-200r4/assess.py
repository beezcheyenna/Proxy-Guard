if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,re,time,sys,collections,hashlib
def obj(path):
 if path.is_file():
  return json.loads(path.read_text())
 return {}
def lines(path):
 if path.is_file():
  return [json.loads(z) for z in path.read_text().splitlines()if z.startswith('{') and z.endswith('}')]
 return []
def collect():
 data=[]
 info={}
 for p in P('records').glob('*/[0-9]*.log'):
  f=p.read_text(errors='replace')
  k=re.search(' boot ([-a-z0-9_]+) ',f)
  if k:info[k[1]]=(p.parent.name,p.name[:3])
 for p in sorted(P('runs').glob('*/case.json')):
  a=obj(p);r=p.parent;t=r.name;name,index=info.get(t,('unsorted',t[5:11]))
  d=r/a['fw']/'evidence';b=r/'browser'/'evidence'
  this=dict(run=t,group=name,index=index,fw=a['fw'],client=a['client'],scene=a['scenario'],args=a.get('args',[]),program=a.get('runner',''),profile=a.get('profile')or '2.0.0-4',outcome=a['result'])
  tasks=lines(d/'checks.jsonl')+lines(r/'peer'/'evidence'/'checks.jsonl');ui=lines(b/'ui.jsonl')
  failed=[e['key'] for e in tasks if e['result']=='review']
  failed.extend(e['id']for e in ui if e.get('result')=='review' or e['id']=='driver-error')
  actions=[e for e in ui if 'result'in e]
  this.update(checks=len(tasks),ui=len(actions),deviations=failed,review=len(failed),start=a.get(a['fw'],{}).get('started',a.get('started',0)),finish=a.get('finished'),errors=len(lines(d/'observe-err.jsonl')))
  data.append(this)
 return data
def summary(data):
 group={}
 for x in data:group.setdefault(x['group'],[]).append(x)
 active=[];reviews=[]
 for n,rows in sorted(group.items()):
  if len(sys.argv)>1 and n not in sys.argv:continue
  p=obj(P('records')/n/'plan.json')
  ends=[x for x in rows if x['outcome']!='in-progress']
  bad=[x for x in ends if x['outcome']=='incomplete'or x['review']]
  for i in bad:
   reviews.append(n+'/'+i['index']+' '+i['scene']+' '+('incomplete 'if i['outcome']=='incomplete' else '')+','.join(i['deviations'][:6]))
  print('%s %d/%d, %d review'%(n,len(ends),len(p)or len(rows),len(bad)))
  active+=[n+'/'+r['index']+' ['+r['fw']+' '+r['client']+' '+r['scene']+' %ds]'%(time.time()-r['start'])for r in rows if r['outcome']=='in-progress']
 print('ACTIVE',' '.join(active))
 print('\n'.join(reviews))
if __name__=='__main__':summary(collect())
