if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os
u=P(os.environ['B'])/'ui'
def read(f):return json.loads(f.read_text())
result={'ui':{}}
for name,pick in [('r04',['r04']),('r05',['r05']),('fields',['r11','r17']),('formfix',['r13','r14']),('portssplit',['r12']),('portsoriginal',['r14','r12']),('drafts',['r15']),('draftmore',['r15']),('delayburst',['r16'])]:
 matches=sorted(u.glob('browser-'+name+'-*/evidence/ui.json'))
 if not matches:continue
 f=matches[-1]
 b=read(f.parent.parent/'manifest.json')
 r=read(u/b['router']/'manifest.json')
 for node in (b,r):
  assert node.get('stopped') and node.get('powered_off') and node.get('kvm',{}).get('enabled') and node.get('overlay_checked') and node['status']==0, node['id']
 d=read(f);rows=d.get('cases',d.get('scenarios'))
 for t in rows:
  k=t['name']
  if k[:3] not in pick:continue
  if not t['ok']:print('case failed',k);continue
  v=t.get('observed',{})
  if k.startswith('r12'):assert v['shown']==v['saved']=='12345' and v.get('effective',v.get('actual'))==12345 and v.get('used',v.get('manualTest'))==12345
  if k.startswith('r12-different'):assert v['probe']==v['worker']==(v['valid']=='manual')
  if k.startswith('r13'):
   a,b=v['committed']
   assert v['review']==['Enabled' if flag else 'Disabled' for flag in [a=='1',a==b=='1']]
  if k.startswith('r14'):assert 'undefined' not in v['review'] and (v['review']=='Disabled')==(k in ('r14-original','r14-empty'))
  if k.startswith('r15') and 'before'in v:
   assert v['after']==v['before']
   if v.get('editing') and not v.get('staged'):assert v['dirtyAfter']
   if 'stayedInWizard' in v:assert v['stayedInWizard']
  if k=='r15-wizard-apply':assert (v['trialMethod'],v['trialDebug'])==('web','1')
  if k.startswith('r16'):assert v['warning'] and not v['repaint'] and v['recovered']
  if k.startswith('r17'):assert v==[['off',False,True],['all',True,False],['specific',False,False]]
  result['ui'][k]={'run':f.parts[-3],'observations':v}

print('UI distinct verified',len(result['ui']))
extra=[]
for f in sorted(u.glob('browser-*/evidence/ui.json')):
 v=read(f);s=read(f.parent.parent/'manifest.json')
 data=v.get('cases',v.get('scenarios'))
 extra.append(dict(id=s['id'],router=s['router'],completed=s['ok'],total=len(data),failed=[t['name']for t in data if not t['ok']],passed=[t['name']for t in data if t['ok']]))
result['runs']=extra
P('artifacts/ui-observations.json').write_text(json.dumps(result,ensure_ascii=False,indent=1))
