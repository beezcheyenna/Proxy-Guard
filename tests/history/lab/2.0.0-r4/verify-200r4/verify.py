# Run against exported guest data after poweroff. Never infer verdict from process exit alone.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,sys,glob,re
from assess import *
def rows(path):
 d=path.parent
 plan=json.load((path/'plan.json').open())
 for receipt in lines(path,'receipts'):
  log=(path/receipt['log']).read_text()
  r=re.search('boot (1219-[^ ]+) ',log)
  if not r:continue
  folder=d.parent/'runs'/r.group(1)
  if not (folder/'case.json').exists():continue
  meta=json.load((folder/'case.json').open())
  z=row(folder) or {'run':folder.name,'result':meta['result']}
  z.update(label=path.name,task=' '.join(receipt['task']),rc=receipt['rc'])
  z['checks_ok']=receipt['rc']==0 and z['result']=='executed' and not z.get('review')
  evidence=folder/meta['fw']/'evidence'; ui=list(lines(folder/'browser/evidence','ui'))
  if ui:
   i=next((i for i,e in enumerate(ui) if e['id'].startswith('land-')),0)
   z['postload_errors']=[k['id']for k in ui[i:] if k['id']in ('js-error','driver-error','http')or k.get('result')in ('mismatch','review')]
   marks={r['id']:r['value']for r in ui}
   z['checks_ok'] &= not z['postload_errors'] and marks.get('complete')==True
   case=meta['scenario']
   if case=='ui-ghost':
    raw='10:10:10' if 'schedule'in meta['args'] else '0'
    z['checks_ok'] &= marks.get('saved.value')==raw and marks.get('inactive.control')==False and marks.get('attempt.trial')==True
    if 'upgrade'in meta['args']:
     z['kept_r3']='r3-settings-preserved' in (evidence/'init.log').read_text()
     z['checks_ok'] &=z['kept_r3']
   if case in ('ui-bounds','ui-enable'):
    expected={'socks_port':'1070','udp_port':'53'}.get(meta['args'][0])
    z['validation']=[a[1] for k in ('save.feedback','apply.feedback')for a in marks.get(k,[])if 'error'in a[0]]
    content='between 1 and 65535' if expected else 'Schedule start and end times must differ'
    z['checks_ok'] &= all(any('error'in a[0] and content in a[1] for a in marks.get(k,[]))for k in ('save.feedback','apply.feedback')) and marks.get('after-reload')==expected
   if case=='ui-listports':
    z['port_cases']={k:v for k,v in marks.items() if k.startswith(('proxy_ports.','dns_ports.'))}
    z['checks_ok'] &= len(z['port_cases'])==10
   if case=='ui-wizard':
    z['checks_ok'] &= marks.get('wizard.port0.next')==False
   if case=='ui-board':
    z['checks_ok'] &= z.get('http_503',0)>0 and any('blocked Failed'in k or '阻断 失败'in k for k in z['panel']) and not any('No completed'in k or '尚无'in k for k in z['panel'])
   if case=='ui-flicker':
    z['checks_ok'] &= not any('blocked'in k or '阻断'in k for k in z['panel'])
  if meta['scenario']=='units':z['checks_ok'] &=bool(z.get('completed'))
  if 'holdsplit'in meta['args']:
   m={r['step']:r['t']for r in lines(evidence,'milestones')};z['hold_seconds']=round(m['held:end']-m['held:begin'],2)
   z['checks_ok'] &=z['gates'].get('uncommitted.verdict')=='blocked' and z['gates'].get('audited.verdict')=='allowing'
  elif meta['scenario'] in ('house','houseweb','ui-flicker'):
   if 'seconds'in z:
    z['checks_ok'] &= all(z[x][0]==0 and z[x][1]>100 for x in ('wan4','wan6','gateway4','gateway6')) and not z['absent'] and not z['noecho'] and z['groups']>70 and z['status'].get('blocked',0)==0 and z['leases'].get('revoked',0)==0 and z['reasons'].get('等待防火墙规则核验',0)==0 and sum(z['events'].values())>5 and not z['visits'].get('TimeoutError')
   else:z['checks_ok']=False
  yield z
if __name__=='__main__':
 for path in sorted(Path('records').glob('r4*')):
  if (path/'plan.json').exists() and (len(sys.argv)==1 or path.name in sys.argv[1:]):
   for z in rows(path):print(json.dumps(z,ensure_ascii=False))
