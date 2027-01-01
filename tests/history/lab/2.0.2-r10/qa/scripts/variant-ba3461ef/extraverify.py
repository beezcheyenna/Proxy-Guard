if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,hashlib,collections,re
root=P('output/extra');runs=P('evidence/additional/runs')
configs=[]
def records(p):return [json.loads(s)for s in p.read_text().splitlines()if s]
for fw in ['is24','ow24']:
 path=root/'langs'/fw
 case,=list(runs.glob('*-'+fw+'-*/case.json'))
 info=json.loads(case.read_bytes())
 assert info.get('verified') and info['result']=='executed'
 for machine in [fw,'browser']:
  vm=info[machine];argv=vm['command'];assert vm['exit']==0 and '-nodefaults'in argv and argv[argv.index('-nic')+1]=='none' and argv.count('-netdev')==1 and 'addr.type=unix' in argv[argv.index('-netdev')+1]
 assert 'Version: 2.0.2-10'in (case.parent/fw/'install.txt').read_text()
 log=records(path/'ui.jsonl')
 assert not re.search('[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',(path/'ui.jsonl').read_text())
 err=[r['id'] for r in log if r.get('result')=='review' or r['id'].startswith(('error.','exception','miss.','driver-error'))]
 print(fw,'errors',err[:10]);assert not err
 assert any(e['id']=='complete'and e['value'] for e in log)
 widths={320,360,375,412,465,560,561,600,601,720,768,820,1024,1280}
 gm=records(path/'geometry.jsonl')
 print(fw,'geom',len(gm),'unique',len({r['id'] for r in gm}),'clipped candidates',sum(e['id'].startswith('choice-overflow')for e in log))
 assert {str(e['lang']).split('-')[0]for e in gm}=={'en','ru','zh','ja','fa'}
 assert {e['screen'][0]for e in gm}==widths
 assert len({e['id']for e in gm})==len(gm)==490
 cp=[(e['id'],e['value']) for e in log if e['id'].startswith('copy-test')]
 for key,v in cp:
  a,b=v['before'],v['after']
  assert a['fieldEmpty'] and b['fieldEmpty'] and not any(vv for vv in (a['copyEnabled'],a['replaceEnabled'],b['copyEnabled'],b['replaceEnabled'],v['copies']))
  assert a['hint'] and ' · ' in a['hint'] and a['hint']==b['hint']
  assert a['notifications']==b['notifications']
  configs.append([fw,key,int(a['fieldEmpty']),int(a['copyEnabled']),int(a['replaceEnabled']),int(a['hint']!=b['hint']),b['notifications']-a['notifications'],v['copies']])
 print(fw,'copy tests',len(cp),'summary',collections.Counter(tuple(x[2:])for x in configs if x[0]==fw))
with open('checks/api-copy.tsv','w')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow('fw id empty copyEnabled replaceEnabled statusChanged notificationsAdded copyEvents'.split());w.writerows(configs)
assert len(configs)==20
