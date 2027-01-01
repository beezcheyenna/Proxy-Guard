if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import hashlib,tarfile,json,difflib,re,copy,gzip
old=P((_lab_root + '/projects/2.0.0-r8'))
orig=old/'proxy-guard-source-2.0.0-r8-internal.tar.gz'
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
assert sha(orig)=='6e51bbee8437fd32ffdfd9b07efe4e7b5c9d6e10ea8e53e4c0fd9158709ab062'
s=P('src')
with tarfile.open('input.tar')as f:f.extractall(s,filter='data')
mac=json.loads(P('mac.json').read_text())
assert {str(f.relative_to(s)):sha(f)for f in s.rglob('*') if f.is_file()}==mac and len(mac)==389
with tarfile.open(orig)as t:info={m.name.partition('/')[2]:m for m in t}
assert set(mac)-info.keys()=={'tests/native_browser_layout.js'}
notes={'en':'This test build keeps hidden fields out of the tab order and wraps toolbar buttons when the available width is too narrow.',
'zh-CN':'本次测试版修复了按 Tab 键进入隐藏设置的问题，工具栏空间不足时按钮会自动换行。',
'ja':'このテスト版では、Tab キーで非表示の設定に移動する問題を修正しました。ツールバーの幅が足りない場合、ボタンは次の行に折り返されます。',
'ru':'В этой тестовой сборке клавиша Tab пропускает скрытые настройки. Если на панели инструментов не хватает места, кнопки переносятся на следующую строку.',
'fa':'در این نسخهٔ آزمایشی، کلید Tab از تنظیمات پنهان می‌گذرد. اگر نوار ابزار به اندازهٔ کافی جا نداشته باشد، دکمه‌ها به خط بعد می‌روند.'}
with open('checks/version.patch','w')as log:
 for k in sorted(mac):
  p=s/k
  if k not in ['package/Makefile','package/root/usr/lib/proxy-guard/core.lua'] and not k.endswith('.md'):continue
  raw=p.read_text()
  if k=='package/Makefile': new=raw.replace('PKG_RELEASE:=8','PKG_RELEASE:=10')
  elif k.endswith('core.lua'):new=raw.replace('M.PACKAGE_RELEASE = 8','M.PACKAGE_RELEASE = 10')
  elif p.name.startswith(('USAGE','README')):new=raw.replace('2.0.0-8','2.0.0-10').replace('2.0.0-r8','2.0.0-r10')
  elif p.name.startswith('CHANGELOG'):
   lang=next((l for l in notes if p.name.endswith('.'+l+'.md')),'en')
   assert '\n### r8\n' in raw
   new=raw.replace('\n### r8\n','\n### r10\n\n- '+notes[lang]+'\n\n### r8\n',1)
  else:continue
  if raw!=new:
   log.writelines(difflib.unified_diff(raw.splitlines(True),new.splitlines(True),'a/'+k,'b/'+k))
   p.write_text(new)
files={k:sha(s/k)for k in mac}
P('checks/staged.json').write_text(json.dumps(files,indent=2))
public=set(P('public.txt').read_text().splitlines())
assert len(public)==261 and public<=files.keys()
assert len([k for k in public if k.startswith('tests/')])==2
P('candidate').mkdir(exist_ok=True)
for names,path in [(public,'candidate/proxy-guard-source-2.0.0-r10.tar.gz'),(set(files),'proxy-guard-source-2.0.0-r10-internal.tar.gz')]:
 with open(path,'wb')as out,gzip.GzipFile(fileobj=out,mode='wb',filename='',mtime=1792108800)as z,tarfile.open(fileobj=z,mode='w',format=tarfile.GNU_FORMAT)as t:
  dirs={str(d)if d!=P('.')else '' for k in names for d in P(k).parents}
  for k in sorted(names|dirs):
   m=copy.copy(info[k]if k in info else info['tests/ui_test.js'])
   m.name='Proxy-Guard-2.0.0'+('/'+k if k else '')
   if k in dirs:assert m.isdir();t.addfile(m)
   else:
    assert m.isfile()
    m.size=(s/k).stat().st_size
    with (s/k).open('rb')as f:t.addfile(m,f)
 print(path,len(names),sha(P(path)))
print('staging',len([k for k in files if files[k]!=mac[k]]))
