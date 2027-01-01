if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
original=P((_lab_root + '/projects/2.0.1/scripts/wizard-form/ui/check.cjs')).read_text().splitlines()
part=lambda n,m:'\n'.join(original[n-1:m])+'\n'
head=part(1,11)+"""
const catalog=require('./labels.json'), requests=[]
const normalize=text=>text.replace(/[\\u2066-\\u2069\\u200e\\u200f]/g,'').replace(/\\s+/g,' ').trim()
async function observe(){
 p.on('request',r=>{
  if(r.method()!=='POST'||!r.url().includes('ubus'))return
  const rows=x=>Array.isArray(x)?x:[x]
  for(const {params} of rows(r.postDataJSON())){
   const [,svc,method]=params||[]
   if(!['proxy_guard','uci'].includes(svc))continue
   const event={lang,svc,method}
   requests.push(event);fs.appendFileSync('rpc.jsonl',JSON.stringify(event)+'\\n')
  }
 })
}
"""
head+=part(36,75)+part(93,96)+part(102,126)+part(174,179)+part(327,327)
head=head[:head.index(" if(scene==='ui-board'")]+head[head.index(" p.on('dialog'"):]
head='\n'.join("  mark('wizard.dismiss',await wizard().isVisible(),false)" if "mark('wizard.dismiss'" in line else line for line in head.splitlines())+'\n'
prev=P((_lab_root + '/projects/2.0.1/wizard/preview.js')).read_text()
assert prev.strip().startswith('async function plannedPreview(k)')
prev=prev.replace("  mark(key+'.summary',rows)","""  const summary=normalize(rows[14][1])
  mark(key+'.summary',summary)
  mark(key+'.new',summary.includes(catalog[k].plan),true)
  mark(key+'.interval',['23:00:00','01:00:00','UTC+05:45'].every(t=>summary.includes(t)),true)
  mark(key+'.wrap',await wizard().locator('tr').nth(14).evaluate(tr=>tr.lastChild.scrollWidth<=tr.lastChild.clientWidth+1),true)""")
prev=prev.replace("rows[14][1].includes(modeText),true","summary.includes(modeText),false")
prev=prev.replace("  mark(key+'.summary',summary)", """  mark(key+'.summary',summary)
  mark(key+'.selection',[await wizard().locator('.pg-setup-footer button').count(),rows[0][1],rows[1][1]])
  mark(key+'.draft',await wizard().locator('.pg-setup-footer button').last().isVisible(),true)""")
prev=prev.replace("  await reportDialog(key+'-4',4)","")
prev=prev.replace(" await screen(k+'-plan-draft')","").replace(" mark(k+'.plan.active',await readState())","")
P('scripts/guide6/ui/check.cjs').write_text(head+prev+P('guide6/raw.cjs').read_text())
