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

import html,json,csv,shutil
from pathlib import Path as P
old=P((_lab_root + '/records/2.0.0/r8/acceptance/2.0.0-r8'))
orig=P('修复前')
orig.mkdir(exist_ok=True)
def take(f):
 src=old/f
 dst=orig/src.name
 shutil.copyfile(src,dst)
 return dst
def run(name,image):
 rr=[]
 for p in sorted(P('runs').glob('*/case.json')):
  m=json.loads(p.read_text())
  shot=p.parent/'browser/evidence'/image
  if name in m['code'] and m['result']=='executed' and shot.is_file()and(p.parent/m['fw']/'ui-modes.txt').exists():rr.append(shot)
 if not rr:raise ValueError(name,image)
 return rr[-1]
def item(name,detail,pre,group,pic):
 both=[take(pre),run(group,pic)]
 boxes=''.join(f'<figure><figcaption>{caption}</figcaption><a href="{path}"><img loading="lazy" src="{path}" alt="{name} {caption}"></a></figure>' for path,caption in zip(both,['修复前 · 发行版','修复后 · 本地源码']))
 return f'<section><h2>{name}</h2><p>{detail}</p><div class="pair">{boxes}</div></section>'
page="""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proxy Guard · 界面修复对照</title>
<style>body{font:16px/1.62 -apple-system,BlinkMacSystemFont,sans-serif;color:#1e3347;background:#f3f6f9;margin:auto;padding:26px 4vw;max-width:900px}
header,section{margin:1.5rem 0}h1{font-size:clamp(25px,4vw,34px);letter-spacing:-.02em;margin:.3em 0}h2{font-size:21px;margin-bottom:6px}p{margin:.3em 0 1em}header small{letter-spacing:.13em;font-weight:700;color:#16695c}section{border-top:1px solid #cdd7dd;padding:10px 0}.pair{display:grid;grid-template-columns:1fr 1fr;gap:clamp(8px,2vw,24px)}figure{margin:0;min-width:0;background:white;box-shadow:0 1px 4px #2841561a;border-radius:8px;padding:8px}img{max-width:100%;display:block;margin:auto}figcaption{padding:9px;color:#526273;font-weight:600;font-size:14px}figure+figure figcaption,a{color:#12634f}nav{display:flex;gap:20px;flex-wrap:wrap}</style>
<header><small>PROXY GUARD / 2.0.0 r8</small><h1>界面修复前后对照</h1><p>取自隔离虚拟机的 LuCI 原始截图。右栏加载本次开发源码，图片可点开查看原始尺寸。页面滚动位置和日志时间可能不同。</p>
<nav><a href="UI实测矩阵.html">浏览复测矩阵</a><a href="修复记录.md">查看修复记录</a></nav></header>"""
for row in [
 ('保护范围与键盘焦点','iStoreOS 24 · 中文 · 320 px。对比 DNS 输入框之后的 Tab 焦点和列表的右边缘。','关键截图/键盘/hidden-320-tab.png','verify-is24','hidden-320-tab.png'),
 ('第三方 HTTPS 目标','iStoreOS 25 · 俄语 · 320 px。对比域名末尾的状态码与红色删除区。','关键截图/is25/banner-ru-320-targets.png','details-is25','banner-ru-320-targets.png'),
 ('未保存提示','iStoreOS 25 · 俄语 · 320 px。对比页首的草稿状态。','关键截图/is25/banner-ru-320-top.png','details-is25','banner-ru-320-top.png'),
 ('保存与重置','OpenWrt 25 · 俄语 · 320 px。对比底部两个操作的完整文字。','关键截图/ow25/ru-actions-320.png','buttons-ow25','ru-actions-320.png'),
 ('动态列表加号','OpenWrt 25 · 中文 · 320 px。对比加号和输入框的边缘。','关键截图/ow25/zh-320-scope-detail.png','grid-ow25','zh-320-scope-detail.png'),
 ('恢复默认','iStoreOS 25 · 中文 · 320 px。对比底部按钮高度和间隙。','关键截图/is25/dialog-zh-3.png','details-is25','dialog-zh-3.png'),
 ('确认保护设置','OpenWrt 25 · 英语 · 390 px。对比恢复和保留按钮的间距。','runs/ow25-pwxr-ui-current-case-d8c717/browser/evidence/pair-guard-390.png','ops-ow25','pair-guard-390.png')]:
 try:page+=item(*row)
 except ValueError as e:print('missing',e)
P('修复前后.html').write_text(page+'</html>')
