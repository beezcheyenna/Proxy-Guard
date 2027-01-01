if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
 p.on('pageerror',err=>mark('phase.error',[new URL(p.url()).pathname,err.message.slice(0,150)]))
 p.on('response',async r=>{
  if(!r.url().includes('ubus')||r.request().method()!=='POST')return
  try{
   const path=new URL(p.url()).pathname,d=r.request().postDataJSON(),q=Array.isArray(d)?d:[d],ans=await r.json(),a=Array.isArray(ans)?ans:[ans]
   for(const x of q){
    const m=a.find(y=>y.id===x.id)
    if(!x.params||(!m?.error&&!['uci','proxy_guard'].includes(x.params[1])))continue
    const item={path,object:x.params[1],method:x.params[2],config:x.params[3]?.config,rc:m?.result?.[0],err:m?.error?.code}
    fs.appendFileSync('screen-rpc.jsonl',JSON.stringify(item)+'\n')
   }
  }catch{}
 })
