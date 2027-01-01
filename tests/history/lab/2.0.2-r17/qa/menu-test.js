if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
module.exports = async function checkMenu({p, split, touch, sleep, mark}) {
  async function menuColor(key,focusIndex){
   await sleep(230)
   const items=await split.locator('ul.dropdown > li').evaluateAll(list=>list.map(e=>{
    const style=getComputedStyle(e),shell=getComputedStyle(e.parentElement)
    const bg=style.backgroundColor==='rgba(0, 0, 0, 0)'?shell.backgroundColor:style.backgroundColor
    const lum=s=>s.match(/\d+/g).slice(0,3).map(v=>v/255).reduce((a,v,i)=>a+[.2126,.7152,.0722][i]*(v<=.04045?v/12.92:((v+.055)/1.055)**2.4),0)
    const a=lum(bg),b=lum(style.color)
    return {selected:e.hasAttribute('selected'),focus:e.classList.contains('focus'),hover:e.matches(':hover'),bg,fg:style.color,contrast:+((Math.max(a,b)+.05)/(Math.min(a,b)+.05)).toFixed(2),flat:style.backgroundImage==='none',clip:e.scrollWidth-e.clientWidth}
   }))
   mark('menu-color.'+key,items)
   mark('menu-readable.'+key,items.length===2&&items.every(a=>a.flat&&a.clip<=1&&a.contrast>=4.5),true)
   if(focusIndex>=0)mark('menu-target.'+key,items[focusIndex].focus,true)
   if(!touch&&key!=='open')await split.locator('ul.dropdown').screenshot({path:'apply-'+key+'-1440.png',animations:'disabled'})
  }
  await menuColor(touch?'touch':'open',-1)
  if(!touch){
   const items=split.locator('ul.dropdown > li')
   await items.nth(0).hover({timeout:4000})
   await menuColor('hover-selected',0)
   await items.nth(1).hover({timeout:4000})
   await menuColor('hover-other',1)
   await p.keyboard.press('ArrowUp')
   await menuColor('keyboard-selected',0)
   await p.keyboard.press('ArrowDown')
   await menuColor('keyboard-other',1)
  }

};
