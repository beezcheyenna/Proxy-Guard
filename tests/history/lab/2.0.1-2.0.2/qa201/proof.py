if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from up import *
from analyse import sheet
def hashf(f):
 with f.open('rb')as v:return hashlib.file_digest(v,'sha256').hexdigest()
def read(f):return json.loads((D/f).read_bytes())
at=(D/'time').read_text().strip()
review={a[1]:a[0]for a in (s.split()for s in P('REVIEW-13.sha256').read_text().splitlines())}
items=read('pg');assert len(items['assets'])==len(review)==13
rel=[]
for a in items['assets']:
 n=a['name'];u=a['browser_download_url'];d=hashf(P('candidate')/n)
 assert a['digest']=='sha256:'+d and review[n]==d,(n,d)
 rel.append([n,a['size'],d,review[n],a['digest'],u])
sheet('delivery','文件 字节 实测SHA256 审核清单 GitHub摘要 发布地址',rel)
versions=[]
for k in ['pw','p2','oc','nk','xr','sb','mm','ui','hy','ss','naive','st']:
 r=read(k+'.json');versions.append([repos[k],r['tag_name'],r['published_at'],r['html_url'],at])
hp=read('hp-head')
versions.append(['immortalwrt/homeproxy',hp['sha'],hp['commit']['committer']['date'],hp['html_url'],at])
versions.append([_lab_os.environ['PG_PROJECT_REPO'],items['tag_name'],items['published_at'],items['html_url'],at])
sheet('versions','仓库 正式版或提交 发布UTC 上游 核对时间UTC',versions)
v=[]
for n,item in read('lock.json').items():
 h=hashf(D/n);assert h==item['sha256']
 v.append([n,item['version'],h,item['url']])
sheet('downloads','文件 版本 SHA256 来源',v)
media=[]
for typ in ['ipk','apk']:
 for ln in P('records/'+typ+'-clients.tsv').read_text().splitlines():
  n,f,sh,version=ln.split('\t')
  if n=='luci-app-homeproxy':
   entry=next(z for z in json.loads((P(os.environ['PROJ'])/'clients/supplement-lock.json').read_text()) if z['file'].endswith('.'+typ) and 'luci-app-homeproxy' in z['file'])
   assert entry['sha256']==sh and hp['sha'][:7]in version
  media.append([typ,n,f,version,sh])
sheet('clients','格式 软件包 文件 介质版本 SHA256',media)
print('OK',len(rel),len(versions),len(v),len(media))
firm=[]
for row in sorted(P('logs/download.log').read_text().splitlines()):
 k,u,d,ref=row.split(); f=D/u.split('/')[-1];assert hashf(f)==d and ref in ('None',d)
 p=(P('base')if k in ('ow25','is25') else P(os.environ['LEG'])/'vm/v14/base' if k=='im24' else P((_lab_root + '/vm/proxy-guard/base')))/(k+'.raw')
 cmd=sp.Popen(['gzip','-dc',f],stdout=sp.PIPE,stderr=sp.PIPE)
 digest=hashlib.file_digest(cmd.stdout,'sha256').hexdigest()
 err=cmd.stderr.read().decode(errors='replace').strip();rc=cmd.wait()
 assert rc==0 or (rc==2 and 'trailing garbage' in err)
 h=hashf(p)
 print(k,h==digest,rc,err[:120])
 firm.append([k,u,d,ref if ref!='None' else '无独立清单',digest,h,h==digest,err,str(p)])
sheet('firmware','系统 下载地址 压缩包SHA256 上游校验 解压SHA256 原始镜像SHA256 一致 解压备注 本地来源',firm)
