if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def evaluate():
 out=[];unexpected=[]
 for r in data(P('report/results.json')):
  if r['result']=='in-progress' or not r.get('kernel_interval'):continue
  i=r['code'];_,c,d,b=load(i)
  rec=list(lines(d/'kernel.jsonl'))
  g=[(a['t'],b['t'],b.get('delta'))for a,b in zip(rec,rec[1:])]
  stamps=list(lines(d/'milestones.jsonl'))
  exceptions=[]
  for a,b,delta in g:
   if c['scenario']=='bootpair' and delta is not None and delta<.001 and (b-a>2.5 or b<a):
    exceptions.append((a,b,delta))
    continue
   if b-a<=2.5:continue
   init=next((m for m in stamps if m['step']=='end' and a<m['t']<b),{})
   track=next((m for m in stamps if m['step']=='ui-open' and a<m['t']<b),{})
   if c['scenario']=='ui-board' and init and track and init['t']<track['t'] and delta<.1:
    exceptions.append((a,b,delta))
  peak=max([b-a for a,b,q in g if (a,b,q)not in exceptions] or [0.0])
  if peak>2.5 or r.get('delay',0)>.9 or r.get('errors'):unexpected.append(i)
  out.append([i,c['scenario'],r['kernel_interval'],len(exceptions),round(peak,3),r.get('delay'),simple(r.get('errors')),simple(exceptions)])
 sheet('intervals.csv','编号 场景 全文件最大秒 独立采集段间隔数 段内最大秒 任务调度最大间隔 采集器异常 两段间边界',out)
 print(len(out),'multiple-sessions',[(row[0],row[4])for row in out if row[3]],'attention',unexpected)
if __name__=='__main__':evaluate()

