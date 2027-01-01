if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
u=P('scripts/upgrade/ui')
v=P('scripts/verify/ui')
shutil.copy2(v/'check.cjs',u/'check.cjs')
s=(v/'measure.cjs').read_text().replace('1070','11171')
s=s.replace(" p.on('response',async response=>{",""" const mutations=[]
 p.on('request',request=>{
  if(request.method()!=='POST'||!request.url().includes('ubus'))return
  const q=request.postDataJSON()
  for (const x of Array.isArray(q)?q:[q]){
   const [,obj,method,args]=x.params||[]
   if(obj==='proxy_guard'&&method==='apply'||obj==='uci'&&args?.config==='proxy_guard'&&['set','delete','add','commit','apply'].includes(method)){
    const entry={stage,obj,method}
    mutations.push(entry)
    mark('mutation.request',entry)
   }
  }
 })
 p.on('response',async response=>{""")
s=s.replace("  await reload();mark('invalid.reload'", """  mark('invalid.requests',mutations.filter(x=>x.stage==='invalid').length,0)
  mark('writes.seen',mutations.filter(x=>x.method==='apply').length,2)
  stage='invalid-reload'
  await reload();mark('invalid.reload'""")
s=s.replace("mark('observer-error',e.name)","mark('observer-error',{error:e.name,tag,methods:[response.request().postDataJSON()].flat().map(x=>(x.params||[]).slice(1,3))})")
(u/'measure.cjs').write_text(s)

