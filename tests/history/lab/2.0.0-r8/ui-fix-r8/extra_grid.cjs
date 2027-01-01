async function checkRawFooter(){
 await openPage('ru-RU',320);await later()
 await p.locator('#pg-tools a').click()
 const editor=p.locator('#pg-raw-editor')
 await editor.waitFor({timeout:20000});await sleep(800)
 const text=await editor.inputValue()
 await editor.fill(text+'\n');await sleep(400)
 const read=async(key)=>{
  const state=await p.evaluate(()=>{
   const actions=[...document.querySelectorAll('#view .cbi-page-actions:not(.hidden) button')].filter(x=>x.offsetWidth)
   const cut=actions.filter(e=>e.scrollWidth>e.clientWidth||e.getBoundingClientRect().right>innerWidth+.01)
   return [innerWidth,document.documentElement.scrollWidth,actions.length,cut.map(e=>e.textContent),!!document.querySelector('[data-indicator=pg-raw-draft]')]
  })
  mark(key,state);await p.screenshot({path:key+'.png',fullPage:true})
 }
 await read('raw-draft')
 await p.locator('#view .pg-guard .cbi-page-actions button').nth(1).click()
 await p.locator('.modal .pg-dialog-actions button').first().waitFor({timeout:5000})
 await sleep(350);await p.screenshot({path:'raw-template.png'})
 await p.locator('.modal .pg-dialog-actions button').first().click()
 await sleep(550);mark('template.cancel',await editor.inputValue()===text+'\n',true)
 await editor.fill(text);await sleep(350)
 await read('raw-clear')
}
