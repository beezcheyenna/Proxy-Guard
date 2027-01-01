if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,hashlib,sys,collections as C
R=P(os.environ['R'])
q=json.loads((R/'evidence.json').read_text())
runs=[x for x in q['runs'].values()if x['stage']=='c6']
def selected(key):return [a for a in runs if key in a]
errors=[]
def check(yes,detail):
 if not yes:errors.append(detail)
for fw in ('ow24','ow25'):
 a=q['checks']['c6-'+fw]
 check(a['count']==20 and not a['failed'],fw+' units')
print('client tests',[(a['fw'],a['combo']if'combo'in a else a.get('client'),a['integration'])for a in selected('integration')])
check(len(selected('integration'))==4 and all(s['integration']for s in selected('integration')),'client tests')
for a in selected('wire'):
 w=a['wire']
 check(w['before_probe']['n'] and w['before_probe']['passed']==w['direct']==0 and w['first_ok'] and w['first_ok']>=min(w['health']),a['id']+' wire')
 check(w['before_allow']['passed']==0,a['id']+' early restoration')
 if 'h04-restart' in a['id']:
  print('restart',a['id'],a['cursors'],w['stop'])
  check(not a['cursors']['rebased']and not a['cursors']['errors'] and 'complete' in a['cursors']['kinds'] and not a['last_cursor']['pending'],a['id']+' cursor')
  check(w.get('restart') and w['stop']['phase']=='blocked',a['id']+' did not restart')
  for name in ['immediate-stop','client-stopped','unavailable','still-unavailable']:
   check(sum(a['forwarding'][name].values())==0,a['id']+' '+name)
  check(sum(a['forwarding']['client-started'].values())==4,a['id']+' restart paths')
print('continuous wake cases',len(selected('wire')),'sent before health',sum(a['wire']['before_probe']['n']for a in selected('wire')),'direct',sum(a['wire']['direct'] for a in selected('wire')))
check(len(selected('wire'))==8,'continuous wakeups')
print('repeated wake cases',[(a['id'],[round(c['elapsed'],2)for c in a['cycles']])for a in selected('cycles')])
check(len(selected('cycles'))==2 and all(len(a['cycles'])==2 for a in selected('cycles')),'repeated wakeups')
for a in selected('probes'):
 f=a['forwarding'];details=a['state_checks']
 check(all(sum(f[k].values())==4 for k in ['single-loss','second-round','verified']) and sum(f['continuous-loss'].values())==0,'wireless DNS checks '+a['id'])
 check(details['continuous'][0]=='blocked' and details['continuous'][1]['timed_out'] and details['continuous'][1]['attempts']==2,a['id']+' outage')
 print('udp',a['id'],[(k,v['code'],v['attempts'],v['milliseconds'])for k,v in a['probes'].items()])
check(len(selected('probes'))==2,'UDP probes')
for a in selected('samples'):
 x=a['samples'];p=a['ports'];t=p['gates']
 def count(when):return sum(y['packets']for l in t[when][1].values()for y in l)
 print('load',a['id'],p['samples'],p['lost'],x['total'],x['trips'],x['held'],x['limit_errors'],count('after')-count('before'))
 check(x['held']==0 and x['limit_errors']==0 and count('after')==count('before') and len(x['trips'])==1,a['id']+' load check')
 check(p['samples']==3120 and not x['duplicated'],a['id']+' duplicate')
check(len(selected('samples'))==2,'pressure')
for a in q['guests']:
 if a['path'].startswith('c6/'):
  check(a['ok'] and a['kvm'] and a['stopped'] and a['powered_off'] and a['status']==0,'incomplete '+a['id'])
 if a.get('kvm'):check(a['stopped'] and a['powered_off'] and a['status']==0,'shutdown '+a['id'])
print('c6 coverage',C.Counter(a['fw'] for a in q['guests'] if a['path'].startswith('c6/')))
print('previous negative results',[(a['id'],a.get('error'))for a in q['guests']if a['path'].startswith('c5/') and not a['ok']])
for fw in ('ow24','ow25'):
 for k,n in (('h04-restart',2),('h04-notify',1),('h04-wire',1),('h04-cycle',1),('udp-guard',1)):
  check(len([a for a in runs if a['id'].startswith(fw+'-'+k+'-')])==n,fw+' coverage '+k)
print('kvm:',sum(bool(a['kvm'])for a in q['guests']),'issues:',errors)
if errors:sys.exit(1)

