if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from more import *
from certify import certify
from verify_isolation import verify
def task(x):return [x['fw'],x['client'],x['scene'],*x['args']]
def inventory(a,ready=False):
 idx={key(x):x for x in a}
 mapping=obj(P('inventory/mapping.json'));inverse={v:k for k,v in mapping.items()}
 original=obj(P('inventory/original.json'))
 assert len(mapping)==len(original)==len(inverse)==180
 consumed=set()
 plan={}
 for f in sorted(P('records').glob('*/plan.json')):
  name=f.parent.name
  tasks=obj(f)
  for j,s in enumerate(tasks):plan[name+'/'+str(j).zfill(3)]=s
  if ready:
   receipts=lines(f.parent/'receipts.jsonl')
   assert sorted(z['task']for z in receipts)==sorted(tasks),name
 if ready:assert set(plan)==set(idx),[set(plan)-set(idx),set(idx)-set(plan)]
 rows=[];covered=[];uncovered=[];retakes=[]
 for old,v in original.items():
  k=inverse[old];r=idx.get(k)
  if r:assert task(r)==v['task'],k
  finished=bool(r and r['outcome']=='executed')
  if finished:match=k
  else:
   match=next((w for w,t in plan.items() if w not in mapping and t==v['task'] and w not in consumed and w in idx and idx[w]['outcome']=='executed'),'')
  if match:consumed.add(match);covered.append(old)
  else:uncovered.append(k)
  if match and match!=k:retakes.append([k,match])
  rows.append([old,' '.join(v['task']),k,r['outcome']if r else '未启动',match,idx[match]['run'] if match else '',','.join(idx[match]['deviations'])if match else ''])
 sheet('coverage.csv',['上轮编号','本轮任务参数','首轮编号','首轮执行状态','已完成的对应轮次','证据目录','脚本差异'],rows)
 spec=dict(original=len(original),covered=len(covered),ui=sum(original[v]['task'][2].startswith('ui-') for v in covered),retakes=retakes,missing=uncovered,total_plan=len(plan))
 dump(out/'scope.json',spec)
 files=0
 listing=[]
 for x in a:
  if x['outcome']=='in-progress':continue
  k=key(x);p,d,b=row(x);header=obj(p/'case.json')
  assert k in plan and plan[k]==task(x),k
  frozen=P('records')/x['group']/'program'
  if header.get('runner'):assert digest(frozen/'runner.py')==header['runner'],k
  for n,h in header.get('kit',{}).items():
   target=frozen/n if n.startswith(('guest/','ui/'))else root/'candidate'/n
   assert digest(target)==h,(k,n)
   files+=1
  installed=next((r for r in (d/'packages-after').read_text().splitlines()if r.startswith('luci-app-proxy-guard')),'')if (d/'packages-after').exists()else ''
  if x['outcome']=='executed':
   assert re.search(r'2\.0\.0-r?4(?:\s|$)',installed), (k,installed)
  listing.append([k,x['run'],header.get('runner'),len(header.get('kit',{})),installed,x['outcome'],x['checked_package']])
 sheet('builds.csv',['编号','目录','程序校验','测试介质文件数','实际包标识','状态','目标包一致'],listing)
 return spec,files
def prep(ready=False):
 a,m,s,b=registry();spec,n=inventory(a,ready)
 print('attempts',len(a),'outcomes',Counter(x['outcome']for x in a),'arm',sum(r['success']for r in b),'sets',len(m),'checked files',n,'scenarios',spec['covered'],'ui',spec['ui'])
 print('uncovered',spec['missing'][:9],'repeats',len(spec['retakes']))
 iso=verify()
 if ready:
  assert len(m)==42 and all(z[-1]==0 for z in iso)
  assert not any(d.is_dir()for d in P('staging').iterdir())
  print('cycle',certify()['matching'])
  assert not spec['missing']
 streams=save_streams(a)
 tx,tu,pairs=record_extra([x for x in a if x['outcome']=='executed'])
 pw,t,h=details(a)
 (out/'pw.md').write_text(t+'\n\n'+h+'\n')
 print('streams',len(streams),'pw tests',len(pw),'QEMU processes',len(iso),'duets',len(pairs),'exit',len(tu))
if __name__=='__main__':prep('--ready' in sys.argv)
