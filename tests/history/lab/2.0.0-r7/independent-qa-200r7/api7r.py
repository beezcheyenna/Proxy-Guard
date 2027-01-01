if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def report7(code):
 _,c,d,b=load(code)
 marks=list(lines(d/'markers7.jsonl'))
 if not marks:
  print(code,'no samples',read(d/'markers7.log')[-190:]);return
 if any(not p['exists']for p in marks):print(code,'unobserved',sum(not p['exists']for p in marks))
 start=marks[0]['start'];old=None;gaps=[];hold=[]
 for j,m in enumerate(marks):
  if j:gaps.append(m['start']-marks[j-1]['start'])
  if old!=m['present']:
   if m['present']:hold.append([m['t'],m['t']])
   old=m['present']
  if old:hold[-1][1]=m['start']
 print(code,'samples',len(marks),'max gap',round(max(gaps),4))
 arrivals=list(lines(d/'arrivals.jsonl'));sent=list(lines(d/'sent.jsonl'))
 records=[]
 for j,(x,y)in enumerate(hold):
  safe=[p for t in sent for p in t['probes']if p['t0']>=x and p['t1']<=y]
  actual=[h for h in arrivals if x<h['t']<y and h['tag'].startswith(('QA2-keep','QA2-run'))]
  cross=[p for t in sent for p in t['probes']if p['t0']<y and p['t1']>y and p['echo']]
  records.append([code,j+1,round(x,4),round(y,4),round(y-x,3),len(safe),sum(p['echo']for p in safe),len(actual),len(cross)])
  print(records[-1])
  if cross:print([(z['tag'],round(z['t0'],3),round(z.get('connected',0),3),round(z['t1'],3),z.get('retrans'))for z in cross][:5])
 sheet('api-guard.csv','编号 区间 首次见阻断秒 最后见阻断秒 可证长度秒 完整区间内探测 回包 接收端抵达 跨结束边界成功数',records)
if __name__=='__main__':
 if 'P021' in files:report7('P021')

