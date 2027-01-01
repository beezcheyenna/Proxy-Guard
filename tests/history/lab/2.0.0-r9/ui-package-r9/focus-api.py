if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
dst=P('scripts/api')
shutil.copytree('scripts/grid',dst)
f=dst/'ui/check.cjs'
s=f.read_text();i=s.index('async function grid(){');j=s.index('async function checkRawFooter()',i)
s=s[:i]+"""async function grid(){
 await openPage('fa-IR',320);await later()
 await p.setViewportSize({width:1440,height:960});await sleep(520)
 for(const n of ['scope','general','connection','schedule','fast']){ await gotoTab(n);await sleep(420) }
 for(let i=1;i<=4;i++){
  await gotoTab('health');await sleep(600)
  await gotoTab('api')
  const state=()=>item('api_enabled').evaluate(e=>{
   const a=e.querySelector('input[type=checkbox]'),r=a.getBoundingClientRect(),s=getComputedStyle(a),t=e.closest('[data-tab]')
   return [t.dataset.tab,t.dataset.tabActive,s.visibility,r.height,r.width,a.checked]
  })
  mark('early.'+i,await state())
  await sleep(890)
  const z=await measure('settled-'+i)
  const a=await state()
  mark('settled.'+i,[z.active,z.dir,z.version,z.doc,a[0],a[1],a[2],a[3]>0,a[4]>0,z.controls.some(c=>c.key==='api_enabled')],['api','rtl','2.0.0 (r9)',[1440,1440],'api','true','visible',true,true,true],a)
 }
 const c=item('api_enabled').locator('input[type=checkbox]').first()
 const on=await c.isChecked()
 const txt=item('api_enabled').locator('label[for]').last()
 await txt.click({timeout:4000});await sleep(700);mark('changed',await c.isChecked(),!on)
 await txt.click({timeout:4000});await sleep(700);mark('restored',await c.isChecked(),on)
 mark('verdict',events.filter(x=>x.result==='review').map(x=>x.id),[])
}
"""+s[j:]
s=s.replace("const txt=item('api_enabled').locator('label[for]').last()","const txt=c")
f.write_text(s)
