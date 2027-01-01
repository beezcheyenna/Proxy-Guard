async function run(){
 const copy=require('./copy.json')
 await openPage('zh-CN',768)
 if(await wizard().isVisible())await later()
 for(const [i,k]of ['auto','auto','fa','ru','ja','en','zh_cn','auto'].entries()){
  const language=['zh-CN','fa-IR','en-US','en-US','en-US','en-US','en-US','en-US'][i]
  const l=['zh','fa','fa','ru','ja','en','zh','en'][i]
  const id=i+'-'+k
  await ctx.setExtraHTTPHeaders({'Accept-Language':language+','+language.split('-')[0]})
  fs.writeFileSync('/tmp/qa-request',k+'\n')
  for(let t=0;t<280&&fs.existsSync('/tmp/qa-request');t++)await sleep(120)
  if(fs.existsSync('/tmp/qa-request'))throw Error('host not ready')
  const rsp=await p.reload({waitUntil:'domcontentloaded',timeout:32000})
  const hdr=await rsp.request().headerValue('accept-language')
  await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:30000})
  await sleep(1400)
  if(await wizard().isVisible())await later()
  const data=await p.evaluate(()=>({html:document.documentElement.lang,dir:getComputedStyle(document.querySelector('.pg-guard')).direction,title:document.title,
   labels:[...document.querySelectorAll('.cbi-tabmenu [data-tab] a')].map(a=>a.innerText.trim()),
   tools:[...document.querySelectorAll('.pg-tools-row .cbi-button')].map(a=>a.innerText.trim()),
   status:document.querySelector('#pg-access-state').innerText}))
  await p.screenshot({path:'configured-'+id+'.png',fullPage:true})
  mark('configured.'+id,[data.labels,data.dir],[copy[l].titles,l==='fa'?'rtl':'ltr'],{k,language,hdr,data})
 }
 mark('finished',true)
}
