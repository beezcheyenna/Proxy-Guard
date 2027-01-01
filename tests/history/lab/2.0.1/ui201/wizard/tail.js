if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');

;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  if(scene==='ui-live')await live()
  else if(finish==='locale')await locale()
  else if(finish==='failure'){await act('failure',failure);await act('monitor',committedMonitor)}
  else throw Error('unrecognized scenario')
  mark('complete',true)
 }catch(e){
  mark('driver-error',String(e).slice(0,480));console.error(e.stack?.slice(0,650));process.exitCode=2
  if(p){mark('at-error',await inspect().catch(()=>null));await screen('at-error').catch(()=>{})}
 }finally{await browser.close()}
})()

