if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,hashlib,json
d=P('scripts/grid')
shutil.copytree('scripts/base',d)
ui=d/'ui'
expected={str(k.relative_to('src/package/root/www')):hashlib.sha256(k.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()for k in P('src/package/root/www').rglob('*.js')}
assert len(expected)==4
(ui/'expected.json').write_text(json.dumps(expected))
f=ui/'check.cjs'
s=f.read_text()
assert "2.0.1 (r2)"in s
s=s.replace("   const lng=language.split('-')[0]", """   const lng=language.split('-')[0]
   const crypto=require('crypto')
   for(const [path,expected]of Object.entries(require('./expected.json'))){
    const rsp=await p.request.get(new URL('/'+path+'?qa=201ui-'+lng,root).href)
    const hash=crypto.createHash('sha256').update(await rsp.body()).digest('hex')
    mark('served.'+lng+'.'+path,[rsp.status(),hash],[200,expected])
   }""")
s=s.replace(" mark('geometry.'+label,result)",r""" const words=await p.evaluate(modal=>{
  const root=document.querySelector(modal?'.modal':'.pg-guard')
  const live=el=>el.getClientRects().length&&getComputedStyle(el).visibility==='visible'&&!el.closest('[data-tab-active=false]')
  const text=root?.innerText||''
  const scanned=[...root.querySelectorAll('label,.cbi-value-title,.cbi-value-description,.pg-https-notice,h1,h2,h3,button,.cbi-tabmenu a,.cbi-button,select,option:checked')].filter(live)
  const edge=scanned.filter(el=>{const r=el.getBoundingClientRect();return r.left<-.5||r.right>innerWidth+.5||el.clientWidth&&el.scrollWidth>el.clientWidth+1||el.clientHeight&&el.scrollHeight>el.clientHeight+1}).map(el=>[el.tagName,el.className,el.innerText.slice(0,90),el.clientWidth,el.scrollWidth,el.clientHeight,el.scrollHeight])
  const labels=[...root.querySelectorAll('label[for]')].filter(live).map(el=>[el.htmlFor,el.innerText.slice(0,70),!!el.control,!!document.getElementById(el.htmlFor)])
  const fields=[...root.querySelectorAll('select')].filter(live).map(el=>[el.id,el.value,el.selectedOptions[0]?.text,[...el.options].map(x=>[x.value,x.textContent])])
  return {text,edge,labels,fields,slots:text.match(/%(?:\d+\$)?[sdf]|\b(?:undefined|null|NaN)\b|\[object Object\]/g)||[]}
 },modal)
 mark('wording.'+label,words)
 mark('geometry.'+label,result)""")
assert 'served.'in s and 'wording.'in s
f.write_text(s)

