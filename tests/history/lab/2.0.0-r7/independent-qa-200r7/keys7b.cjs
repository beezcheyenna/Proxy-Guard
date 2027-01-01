async function execute7(){
 await stableForm();const k=action
 await tab('scope')
 const source=()=>item(k).locator('input:not([type=hidden]):visible').last()
 const shape=()=>item(k).evaluate(el=>({list:[...el.querySelectorAll('.item')].map(it=>it.dataset.value||it.querySelector('input')?.value||it.innerText.trim()),hidden:[...el.querySelectorAll('input[type=hidden]')].map(e=>e.value),input:[...el.querySelectorAll('input:not([type=hidden])')].map(x=>x.value),invalid:!!el.querySelector('.cbi-input-invalid,:invalid')}))
 const contains=(obj,k)=>obj.list.includes(k)||obj.hidden.includes(k)
 mark('inputs',await shape())
 const fast=async(label,txt,useButton,valid)=>{
  const el=source()
  await el.click();await el.fill('')
  await el.evaluate(x=>{if(!window.q7keys){window.q7keys=[];for(let n of ['input','keydown','keyup','mousedown','click'])document.addEventListener(n,e=>window.q7keys.push([n,e.target.value||'',e.key||'',performance.now()]),true)}window.q7keys.length=0})
  if(txt.length>1)await el.pressSequentially(txt.slice(0,-1),{delay:38})
  let plus=item(k).locator('.add-item .cbi-button-add, .add-item .btn, .add-item button, .add-item [role=button], .add-item a').last()
  if(!await plus.isVisible())plus=el.locator('xpath=following-sibling::*[1]')
  const bbox=useButton?await plus.boundingBox():null
  await p.keyboard.down(txt.slice(-1))
  if(useButton){
   if(!bbox)throw Error('no button on '+k)
   await p.mouse.click(bbox.x+bbox.width/2,bbox.y+bbox.height/2)
  }else await p.keyboard.press('Enter')
  await p.keyboard.up(txt.slice(-1))
  const records=await p.evaluate(()=>window.q7keys)
  await sleep(600)
  const v=await shape(),last=records.filter(x=>x[0]==='input').at(-1),submit=records.find(x=>useButton?x[0]==='mousedown':x[0]==='keydown'&&x[2]==='Enter')
  mark('order.'+label,!!last&&!!submit&&last[3]<=submit[3]&&records.findLast(x=>x[0]==='keyup'&&x[2]===txt.slice(-1))?.[3]>=submit[3],true)
  mark('input.'+label,contains(v,txt),valid,{v,records,delay:(submit&&last)?submit[3]-last[3]:null})
  if(!valid)await screen(label)
  if(await source().inputValue()!==''){await source().fill('');await source().press('Tab');await sleep(360)}
 }
 for(const [name,text,plus,ok] of [['low','0',false,false],['high','65536',false,false],['minus','-1',false,false],['point','1.5',false,false],['plus-low','0',true,false],['plus-high','65536',true,false],['valid-min','1',false,true],['valid-max','65535',false,true]])await fast(name,text,plus,ok)
 await button('Save').click();await sleep(1700);mark('saved',await messages());await screen('saved')
 await dismissSaveProblem('stage');await applyButton();await sleep(2400);mark('applied',await messages())
 await screen('applied')
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:28000});await sleep(1800)
 if(await visibleSetup())await later();await tab('scope')
 const final=await shape();mark('reload',final)
 for(const k of ['0','65536','1.5','-1','1','65535'])mark('persist.'+k,contains(final,k),k==='1'||k==='65535')
 await screen('after')
}
