if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,collections,re
import status
result=[['firmware','sample','viewport','class','background','text','contrast','heading','rows','clipped','overflow']]
def lum(t):
 m=[int(c)/255 for c in re.findall('[0-9]+',t)]
 assert len(m)==3
 return sum((x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4)*w for x,w in zip(m,[.2126,.7152,.0722]))
def contrast(a,b):return round((max(lum(a),lum(b))+.05)/(min(lum(a),lum(b))+.05),2)
for fw in ['is24','ow24']:
 status.fw=fw
 data=status.layouts('states',fw);ev=status.records('states',fw)
 labels={x['id'][8:]:x['value'] for x in ev if x['id'].startswith('content.')}
 assert len(labels)==20 and len(data)==60
 for name,v in data.items():
  sample,w=name.split('-')
  d=labels[sample]
  assert int(w)==v['screen'][0] and not v['bad'] and not v['overflow']
  status.check_status(v)
  assert v['state'].endswith(d['state'])
  assert len(d['rows'])==len(v['rows']) and all(len(x)>1 for x in d['rows'])
  a,b=v['panel']['bg'],v['panel']['color']
  result.append([fw,sample,w,d['state'],a,b,contrast(a,b),d['title'],len(v['rows']),len(v['bad']),v['overflow']])
 for case in ['allow','clear']:
  assert labels[case]['title']=='外网访问已放行' and '当前运行状态 代理正常' in labels[case]['rows']
  assert len(labels[case]['rows'])==13
 assert labels['multi']['state']=='warning' and len(labels['multi']['rows'])==18
 for key,sub in [('api','API 限时断网'),('timed','定时'),('exit','192.0.2.1'),('multi','2001:db8'),('busy','防火墙正忙'),('retry','20 秒'),('restart','3/3')]:
  assert sub in ' '.join(labels[key]['rows']),(key,labels[key]['rows'])
 print(fw,collections.Counter((d[3],d[6]) for d in result[1:] if d[0]==fw))
with P('checks/状态复验.tsv').open('w') as f:csv.writer(f,delimiter='\t',lineterminator='\n').writerows(result)
