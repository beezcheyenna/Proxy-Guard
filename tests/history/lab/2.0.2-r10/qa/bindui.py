if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re
paths=[]
for s in ['ui','extra','narrow','guard']:
 d=P(s);paths+=list((d/'vm/life').glob('*.py'))+list(d.glob('*.*py'))+list(d.glob('run*'))+list(d.glob('*/check.cjs'))+list(d.glob('*/start.sh'))
paths+=[P('guard/guest/'+s+'.py')for s in ['blocked','live']]
for path in paths:
 if not path.is_file():continue
 s=path.read_text()
 s=s.replace('2.0.2-r9','__dir__').replace('r9','r10').replace('r8','r9').replace('__dir__','2.0.2-r10')
 s=s.replace('2.0.2-9','2.0.2-10').replace('2.0.2-8','2.0.2-9').replace('41e0fa02ca260f7799277398cbda44a3924d12d167120bf206eb025ba877ad77','5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b')
 if path.name in ['live.py','blocked.py']:
  s=re.sub(r'\b(install|fresh|verify)\(([89])\b',lambda m:m[1]+'('+str(int(m[2])+1),s).replace('ver==8','ver==9')
 if path==P('guard/check.py'):
  s=s.replace("['package_release']==9","['package_release']==10").replace("['package_release']==8","['package_release']==9").replace("for f in ['preinst','postinst','prerm','postrm']:assert (run/('r9.'+f)).read_bytes()==(run/('r10.'+f)).read_bytes()", "for f in ['preinst','postinst','prerm','postrm']:assert ((run/('r9.'+f)).read_bytes()==(run/('r10.'+f)).read_bytes())==(f in ('postinst','postrm'))")
 if path==P('extra/pilot/check.cjs'):
  s=s.replace("if(!before.fieldEmpty)","if(before.copyEnabled || !before.fieldEmpty)").replace("const after=await state()", "const after=await state()\n       if(after.copyEnabled || await p.evaluate(()=>window.copyCount)) throw Error('copy should be disabled')")
 path.write_text(s)

