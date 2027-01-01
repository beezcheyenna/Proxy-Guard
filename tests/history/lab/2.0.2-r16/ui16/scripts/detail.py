if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,html
out=P('output')
f=['''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Proxy Guard r16 · 显示细节</title>
<style>
*{box-sizing:border-box}body{color:#233749;font:16px/1.6 -apple-system,BlinkMacSystemFont,sans-serif;max-width:1030px;padding:16px 22px 48px;margin:0 auto}header{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:8px 0 14px;border-bottom:1px solid #bfccd9}h1{font-size:26px;line-height:1.3;margin:20px 0 8px}h2{font-size:19px;margin:30px 0 6px;padding-top:16px;border-top:1px solid #bfccd9}p{margin:0 0 16px}a{color:#1158a5;text-underline-offset:3px}section{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 34px;align-items:start}figure{margin:0;min-width:0}figcaption{font-size:14px;margin:0 0 6px;color:#41586e}img{display:block;max-width:100%;margin:0;height:auto;outline:1px solid #e1e6ec}small{color:#526477}footer{border-top:1px solid #bfccd9;margin:32px 0;padding:16px 0} @media(max-width:700px){body{padding:12px 14px 32px}section{grid-template-columns:1fr}h1{font-size:22px}}
</style></head><body><header><strong>Proxy Guard　2.0.2-r16</strong><a href="界面截图.html">全部截图</a></header>
<h1>哪些文字还需要调整</h1>
<p>两套系统的中文引导按钮都能完整显示。较窄的屏幕上，部分工具按钮会把一个字挤到第二行，还有一些外语单词在中间断开。点图可查看原尺寸。</p>''']
def pair(title,note,items):
 f.append('<h2>'+html.escape(title)+'</h2><p>'+html.escape(note)+'</p><section>')
 for label,file in items:
  src='playwright/'+file+'.png'
  assert (out/src).is_file(),src
  f.append(f'<figure><figcaption>{label}</figcaption><a target="_blank" rel="noopener" href="{src}"><img src="{src}" alt="{label}"></a></figure>')
 f.append('</section>')
pair('配置与诊断 · 中文','390 像素宽时，“重新运行设置引导”最后的“导”单独换行。',[('iStoreOS · 390 px','words/is24/zh-tools-390'),('OpenWrt · 390 px','words/ow24/zh-tools-390'),('iStoreOS · 320 px','words/is24/zh-tools-320'),('OpenWrt · 360 px','words/ow24/zh-tools-360')])
pair('引导与工具 · 其他语言','英文和俄文单词会从中间断开。日文、波斯文在 320 像素宽时也有末行只剩一个字符的情况。',[('OpenWrt · 英文引导 · 390 px','words/ow24/en-step1-390'),('OpenWrt · 俄文引导 · 390 px','words/ow24/ru-step4-390'),('OpenWrt · 日文引导 · 320 px','words/ow24/ja-step1-320'),('OpenWrt · 波斯文引导 · 320 px','words/ow24/fa-step1-320'),('iStoreOS · 英文工具 · 390 px','words/is24/en-tools-390'),('iStoreOS · 俄文工具 · 360 px','words/is24/ru-tools-360')])
pair('保护预设方案 · 中文','选项之间有细分隔线。禁用的复选框保留灰色，输入框和按钮都能完整显示。',[('iStoreOS · 390 px','wizard/is24/is24-2-touch-390-dialog'),('OpenWrt · 390 px','wizard/ow24/ow24-2-touch-390-dialog')])
pair('保存菜单 · 中文','同一项在 iStoreOS 显示“强制应用”，在这台 OpenWrt 测试镜像仍显示 Apply unchecked。文字由 LuCI 提供。',[('iStoreOS · 菜单向上展开','forms/is24/zh-390-apply-menu'),('OpenWrt · 菜单向上展开','forms/ow24/zh-390-apply-menu')])
pair('常规状态 · 主题原色','iStoreOS 原有的亮青蓝色搭配白字，对比度约为 1.91∶1，文字偏淡。此处截图来自插件关闭时的正常页面。',[('iStoreOS · 390 px','pilot/is24/zh-390-status'),('OpenWrt · 390 px','pilot/ow24/zh-390-status')])
pair('阻断、异常与恢复 · 模拟响应','这里检查状态切换、长文本换行和临时行移除。S 编号仅标识测试样例。',[('iStoreOS · 多重阻断','states/is24/multi-320'),('OpenWrt · 多重阻断','states/ow24/multi-320'),('iStoreOS · 保护规则缺失','states/is24/firewall-390'),('OpenWrt · 保护规则缺失','states/ow24/firewall-390'),('iStoreOS · 恢复后','states/is24/clear-390'),('OpenWrt · 恢复后','states/ow24/clear-390')])
f.append('<footer><a href="界面截图.html">逐页查看截图</a>　<a href="../复测报告.md">查看复测报告</a>　<a href="../checks/文字折行.tsv">下载完整换行记录</a></footer></body></html>')
(out/'显示细节.html').write_text(''.join(f))
