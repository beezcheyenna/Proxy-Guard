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
import hashlib,collections,json,csv,re,sys,os
s=P('src');docs=P('analysis');c=P('candidate')
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
read=lambda f:[json.loads(row)for row in f.read_text().splitlines()if row]
assert sha(c/'SHA256SUMS')=='861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d'
packages={n:h for h,n in [l.split('  ',1)for l in (c/'SHA256SUMS').read_text().splitlines()]}
assert all(sha(c/n)==h for n,h in packages.items())
assert json.loads(P('checks/staged.json').read_text())=={str(p.relative_to(s)):sha(p)for p in s.rglob('*')if p.is_file()}
res=P('package/root/www/luci-static/resources')
files={str(p.relative_to(s/res)):hashlib.sha256(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r10)')).hexdigest()for p in (s/res).rglob('*.js')}
assert len(files)==4
bs=collections.Counter()
def write(name,h):
 fh=(docs/name).open('w',encoding='utf-8-sig',newline='');w=csv.writer(fh)
 w.writerow(h.split());return w.writerow
inst=write('整包安装.csv','任务 固件 安装方式 安装包 SHA256 版本 初始阶段 JS逐文件一致数 证据')
alerts=write('浏览器观察.csv','组 事件 详情 事件前一项 下一项 原始记录')
buttons=write('操作抽查.csv','组 用例 结果 期望 断言 证据')
width=write('原生缩放.csv','组 宽度 缩放比例 DPR 视口宽 视口高 页面 文档宽 横滚 原图')
focus=write('键盘与保存.csv','组 Tab目标 方向键后检测方式 保存刷新 主动切换刷新 无效输入拒绝 隐藏非法端口后写入数 最终端口 最终检测方式 记录')
upgrade=write('升级.csv','组 原包 新包 配置字节一致 UCI导出一致 自定义端口 升级后RPC 正常载入4份JS 证据')
errs=collections.defaultdict(list)
cases=[]
for path in sorted([*P('runs').glob('*/case.json'),*P('arm/runs').glob('*/case.json')]):
 m=json.loads(path.read_text());r=path.parent;code=m['code'];fw=m['fw']
 if m['result']!='executed' or code=='reader' or code.startswith('bar8-'):continue
 f=r/fw
 up=code.startswith('upgrade-')
 v=(f/'verify.txt').read_text()
 names=[k for k,h in packages.items() if k.endswith(('.ipk','.apk')) and h in v]
 assert len(names)==1,(code,v[:110])
 n=names[0]
 version='2.0.0-r10' if n.endswith('.apk')else '2.0.0-10'
 assert version in v
 resources=(f/'resources.txt').read_text()
 for k,h in files.items():assert h+'  '+k in resources,(code,k)
 arm=fw.startswith('arm')
 if arm:status=json.loads((f/'restarted.json').read_text())
 else:
  assert n in m['kit'] and m['kit'][n]==packages[n] and m['kit']['proxy-guard-local.pem']==packages['proxy-guard-local.pem']
  assert not any(k.endswith('.js') and not k.startswith('ui/') or k.startswith('fix/')for k in m['kit'])
  assert 'patched_resources' not in m
  assert 'fresh' in (f/'base.txt').read_text()
  status=json.loads((f/'evidence/factory.json').read_text())
 assert (status['version'],status['package_release'],status['enabled'],status['phase'],status['enforcement'])==('2.0.0',10,False,'disabled','off'),code
 bs[n]+=1
 inst([code,fw,'r9 升级'if up else'新装',n,packages[n],version,status['phase'],len(files),f])
 if up:
  z=f/'evidence'
  old=next(x for x in m['kit'] if x.startswith('prior/'))
  raw=(z/'before-r10.sha256').read_text()==(z/'after-r10.sha256').read_text()
  same=(z/'modified-r9.uci').read_bytes()==(z/'after-r10.uci').read_bytes()
  assert same and "option socks_port '11171'"in (z/'after-r10.uci').read_text() and ('2.0.0-r9' if n.endswith('.apk') else '2.0.0-9') in (z/'packages-r9').read_text()
  assert m['kit'][old] in P((_lab_root + '/projects/2.0.0-r9/candidate/SHA256SUMS')).read_text()
  upgrade([code,old,n,raw,same,11171,status['package_release'],True,z])
 if not code.startswith(('pkg-','upgrade-')):continue
 cases.append(code)
 logfile=r/'browser/evidence/ui.jsonl'
 events=read(logfile);d={e['id']:e['value'] for e in events}
 assert d.get('complete'),code
 for i,e in enumerate(events):
  k=e['id'];a=e.get('value')
  if k in ['http','js-error','observer-error','driver-error'] or e.get('result')=='review':
   alerts([code,k,str((a,e.get('detail')))[:460],events[i-1]['id']if i else '',events[i+1]['id']if i+1<len(events)else'',logfile])
   if k in ['http','js-error'] and not (k=='http'and a==403 and e.get('detail')=='/cgi-bin/luci/'or k=='js-error'and 'uci/get failed with error -32002' in a):errs[code].append(k)
   if e.get('result')=='review' or k=='driver-error':errs[code].append(k)
  if k.startswith('geometry.zoom-'):
   token=k.split('-');ratio=d['zoom.readback.'+'-'.join(token[:3]).split('.')[1]]
   width([code,token[1],ratio,a['dpr'],*a['viewport'],token[3],a['doc'][1],a['maxX'],logfile.parent/(k[9:]+'.png')])
   if a['minX'] or a['maxX']or a['doc'][1]>a['viewport'][0]:errs[code].append(k+'-overflow')
  if k.startswith(('add.','remove.','range.','native.','raw-','template.','toolbar.','hidden-','public.','web.','invalid.','mobile.add','mobile.rem','log.click','edge.','feedback.','save.','reset.','plus.','delete.','explicit.','zoom.readback','verdict','tested.','offtab.')):
   buttons([code,k,str(a)[:440],str(e.get('expected',''))[:190],e.get('result',''),logfile])
 if code.startswith('pkg-grid-'):
  assert sum(k.startswith('geometry.') for k in d)==205
  assert sum(k.startswith('native.')for k in d)==5
  assert sum(k.startswith('notice-')for k in d)==75
  assert d['raw-draft']==[320,320,5,[],True] and d['raw-clear']==[320,320,5,[],False] and d['template.cancel']==True
 if up or code.startswith('pkg-verify-'):
  after=(f/'ui-after.txt').read_text()
  first=next((x for x in events if x['id']=='hidden-320.tab' and 'detail' in x),{})
  port=re.search("option socks_port '([0-9]+)'",after)
  mode=re.search("option check_mode '([a-z]+)'",after)
  focus([code,first.get('detail',{}).get('focus',''),str(d.get('hidden-320.arrow')),str(d.get('public.reload')),str(d.get('web.reload')),d.get('invalid.feedback'),d.get('invalid.mutations'),port[1]if port else'',mode[1]if mode else'',logfile])
  if not (port and port[1]=='1071' and mode and mode[1]=='web'):errs[code].append('final UCI')
  if not d.get('public.uci') or not d.get('web.uci') or d.get('invalid.mutations')!=0:errs[code].append('check stored values')
print('Installed',sum(bs.values()),'distinct',len(bs),'groups',len(cases),'findings',dict(errs))
P('analysis/installation.json').write_text(json.dumps({'count':bs,'reviews':errs,'resources':files,'ui':cases},indent=2))

