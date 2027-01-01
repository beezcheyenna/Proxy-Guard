async function observe(){
 p.on('response',async r=>{
  if(r.request().method()!=='POST'||!r.url().includes('ubus'))return
  try{
   const rows=a=>Array.isArray(a)?a:[a], call=rows(r.request().postDataJSON()), body=rows(await r.json())
   for(const req of call){
    const [session,svc,fn,args]=req.params||[]
    if(!['proxy_guard','uci','service'].includes(svc))continue
    if(svc==='uci'&&args?.config!=='proxy_guard'&& !['changes','apply','confirm','rollback'].includes(fn))continue
    const res=body.find(b=>b.id===req.id), value=res?.result?.[1]||{}, allowed=['enabled','mode','check_mode','enforcement','version','ok','success','blocked','blocked_reason','error','seconds','socks_port','setup_completed','running','trial','remaining','applied','pending','changed','probe_ok']
    const reduced=obj=>Object.fromEntries(Object.entries(obj||{}).filter(([k,v])=>allowed.includes(k)&&['boolean','number','string'].includes(typeof v)))
    fs.appendFileSync('rpc.jsonl',JSON.stringify({at:Date.now(),svc,fn,rc:res?.result?.[0],x:reduced(value),config:reduced(value?.values?.main||value?.values||value?.config),input:reduced(args?.values||args?.config||args)})+'\n')
   }
  }catch(e){fs.appendFileSync('observe-error.log',String(e)+'\n')}
 })
 await p.exposeFunction('logClick',obj=>fs.appendFileSync('clicks.jsonl',JSON.stringify(obj)+'\n'))
 await p.addInitScript(()=>document.addEventListener('click',e=>{
  const v=e.target.closest('button,input,a,summary,.cbi-button,select,label')
  if(!v||!e.isTrusted||v.getAttribute('name')?.includes('luci_'))return
  const r=v.getBoundingClientRect(),t=(x,y)=>v.contains(document.elementFromPoint(x,y)),x=r.x+r.width/2,y=r.y+r.height/2
  window.logClick({at:Date.now(),where:[location.pathname,innerWidth,innerHeight],key:v.id||v.name||String(v.innerText||v.value).trim().slice(0,60),xy:[e.clientX,e.clientY],box:[r.left,r.top,r.width,r.height],hits:[t(x,y),t(r.left+2,y),t(r.right-2,y),t(x,r.top+2),t(x,r.bottom-2)],focus:v===document.activeElement,disabled:v.disabled})
 },true))
}
