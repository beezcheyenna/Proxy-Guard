if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,shutil
u=P(os.environ['out'])/'ui';dst=u/'drafttime24';src=u/'extra3'
assert not dst.exists()and not (u/'clock-run24.py').exists()
def one(s,find,repl):
 assert s.count(find)==1,find
 return s.replace(find,repl)
launcher=one((u/'y-runner10.py').read_text(),"bucket='ui-cross'","bucket='draft-clock24'")
base=(src/'ui.cjs').read_text()
base=one(base,"for(const name of ['save_only','rollback','foreign_transaction']){","for(let i=1;i<=6;i++){\n const name='save_only';")
base=one(base,"await test(name.replaceAll('_','-'),async row=>{","await test('save-only-'+i,async row=>{")
base=one(base,'const r=await loader(name,{})(a.page);','const r=await loader(name,row)(a.page);')
save=(src/'native_browser_save_only.js').read_text()
save=one(save," const flag="," const origin=performance.now(),timeline=[],opened=new Map();\n const stamp=(kind,props={})=>timeline.push({ms:Math.round((performance.now()-origin)*10)/10,kind,...props});\n ROW.timing=timeline;\n const onRequest=r=>{\n   if(r.method()!=='POST')return;\n   let calls=[];\n   try{\n     const raw=JSON.parse(r.postData()||'null');\n     for(const t of Array.isArray(raw)?raw:[raw]){\n       const p=t?.params;if(!Array.isArray(p)||p[1]!=='uci'||!['get','set','delete','changes','add','apply','commit','revert'].includes(p[2]))continue;\n       calls.push(p[2]);\n     }\n   }catch{}\n   if(!calls.length)return;\n   opened.set(r,calls);stamp(\"router-rpc-start\",{calls});\n };\n page.on('request',onRequest);\n page.on('requestfinished',r=>{if(opened.has(r))stamp('router-rpc-complete',{calls:opened.get(r)})});\n page.on('requestfailed',r=>{if(opened.has(r))stamp('router-rpc-failed',{calls:opened.get(r)})});\n"+" const flag=")
save=one(save," await flag.check();"," stamp('first-state',{draft:pending.values.enabled,active:afterSave.enforcement});\n await flag.check();stamp('second-save-click');")
save=one(save," const restored=await"," stamp('read-request');\n const restored=await")
save=one(save," if(restored.values.enabled!=='1')throw Error('restoring the form draft failed');","""
 stamp('first-read',{draft:restored.values.enabled});
 ROW.firstReadRestored=restored.values.enabled==='1';
 await page.waitForTimeout(6500);
 const settled=await call('uci','get',{config:'proxy_guard',section:'main'}), current=await call('proxy_guard','status');
 stamp('settled',{draft:settled.values.enabled,active:current.enforcement});
 if(settled.values.enabled!=='1'||current.enforcement!=='allowing')throw Error('draft or live state differs after asynchronous save');
""")
assert save.count("stamp('second-save-click')")==1
dst.mkdir(mode=0o700)
for f in src.iterdir():
 assert f.is_file() and not f.is_symlink()
 if f.name=='ui.cjs':(dst/f.name).write_text(base)
 elif f.name=='native_browser_save_only.js':(dst/f.name).write_text(save)
 else:shutil.copy2(f,dst/f.name)
(u/'clock-run24.py').write_text(launcher)
print('separate timing check prepared')
