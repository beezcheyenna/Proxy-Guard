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
import json,hashlib,csv,re
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
assert P.cwd().name=='2.0.1'
names={
 'en':('en','en','Services','Services'),
 'zh':('zh-CN','zh-cn','服务','服务规则'),
 'ja':('ja','ja','サービス','サービスルール'),
 'ru':('ru','ru','Службы','Правила служб'),
 'fa':('fa','fa','سرویس‌ها','قواعد سرویس')
}
out={}
changes={r['path']:r for r in csv.DictReader(P('changes.tsv').open(),delimiter='\t')}
for key,digest,folder in [
 ('baseline','33c4b80347d2144991b1ffbaf08e9b639afc52d24771dbc9f2c9e1c4b7da246e',P((_lab_root + '/projects/2.0.1'))),
 ('current','35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab',P.cwd())
]:
 mans=folder/'source.sha256'
 assert sha(mans)==digest
 files={s[66:]:s[:64]for s in mans.read_text().splitlines()}
 out[key]=r={'directory':folder.name,'manifest':digest,'files':{},'locale':{},'terms':{}}
 def lines(path):
  file=folder/'src'/path
  assert sha(file)==files[path],path
  if path in changes:assert sha(file)==changes[path][key]
  r['files'][path]=files[path]
  return file.read_text().splitlines()
 for loc,(dc,po,dt,pt) in names.items():
  file='package/i18n/'+po+'.po'
  a=lines(file)
  i=a.index('msgid "Services"')
  assert a.count('msgid "Services"')==1 and a[i+1]=='msgstr "'+pt+'"'
  r['locale'][loc]=v={'file':file,'po_line':i+1,'translation':pt,'doc_term':dt,'entries':{}}
  suffix='.'+dc if loc!='en' else ''
  paths=['docs/README.'+dc+'.md', 'docs/GUIDED-SETUP'+suffix+'.md','docs/USAGE'+suffix+'.md']
  if loc=='en':paths.insert(0,'README.md')
  for f in paths:
   marks=[i for i,s in enumerate(lines(f),1) if 'LuCI' in s and (dt+' → ' in s or dt+' ← ' in s)]
   assert len(marks)==1,(f,marks)
   v['entries'][f]=marks[0]
  img='docs/images/luci-overview'+('-'+loc if loc!='zh' else '')+'.png'
  assert sha(folder/'src'/img)==files[img]
  r['files'][img]=files[img]
  v['image']=img
 for path in ['messages.tsv','fa.json','ru.json']:
  path='package/i18n/'+path
  rec=[(i,s.strip())for i,s in enumerate(lines(path),1)if '\tServices\t' in s or '"Services":'in s]
  assert len(rec)==1
  r['terms'][path]=rec[0]
 menu='package/root/usr/share/luci/menu.d/luci-app-proxy-guard.json'
 routes=list(json.loads('\n'.join(lines(menu))))
 assert all(p.startswith('admin/services/proxy-guard')for p in routes)
 r['routes']=routes
a,b=out['baseline'],out['current']
for l in names:
 m=a['locale'][l];n=b['locale'][l]
 assert m['entries']==n['entries']and m['translation']==n['translation']
 assert a['files'][m['image']]==b['files'][n['image']]
assert all(row[1]==b['terms'][f][1]for f,row in a['terms'].items())
assert a['routes']==b['routes']
examples=out['runs']={}
for tail in ['eabf5168','b801fe8f']:
 run,=P('runs').glob('*'+tail)
 fw=run/'ow25'
 pkgs=fw/'evidence/packages-after'
 names_p=[s.split()[0]for s in pkgs.read_text().splitlines()if re.match('^(luci-(app-(passwall|proxy-guard|homeproxy|nikki)|base|theme-bootstrap|i18n-)|xray-core|sing-box)',s)]
 assert all(not s.startswith('luci-i18n-')for s in names_p)
 assert ('luci-app-passwall-26.12.13-r1'in names_p)==(tail=='b801fe8f')
 assert "DISTRIB_RELEASE='25.12.6'"in(fw/'base.txt').read_text()
 assert 'luci-app-proxy-guard-2.0.1-r2'in names_p
 img=run/'browser/evidence'
 examples[tail]={'run':str(run),'packages':names_p,'packages_after_sha256':sha(pkgs),'images':{l:sha(img/(l+'-1440-general.png' if tail=='eabf5168' else 'overview-'+l+'.png'))for l in names}}
print('verified',len(a['files']),len(b['files']),[(l,r['translation'],list(r['entries'].values()))for l,r in b['locale'].items()],list(examples))
P('docshots/menu.json').write_text(json.dumps(out,ensure_ascii=False,indent=1)+'\n')
