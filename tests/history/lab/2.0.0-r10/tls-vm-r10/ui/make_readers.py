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
orig=P((_lab_root + '/projects/2.0.0-r10/flows'))
for tool in ('read.py','verify.py','results.py','timeline.py'):
 s=(orig/tool).read_text().replace("P('runs').glob('*/case.json')","P('runs').glob('*-ui-*/case.json')").replace("startswith('flows-')","startswith('tls-ui-')").replace("P('flows/","P('ui/").replace("Q('flows/","Q('ui/")
 if tool=='read.py':
  s=s[:s.index(' for p in [P(')] + """ p=P(c['script'])
 assert p.parent==P('scripts') and p.name.startswith('ui-') and digest(p/'runner.py')==c['runner'] and digest(p/'ui/check.cjs')==c['kit']['ui/check.cjs']
""" +s[s.index(" before=load("):]
 if tool=='results.py':
  s=s.replace(" emit('插件数据读取正常'", " if meta['scenario']!='ui-api':emit('插件数据读取正常'")
  s=s.replace(" emit('包版本、UI 版本和最终服务版本'", " if meta['scenario']!='ui-api':emit('包版本、UI 版本和最终服务版本'")
  s=s.replace(" elif meta['scenario']=='ui-current':", """ elif meta['scenario']=='ui-api':
  emit('API 由测试来宾生成并通过 UI 开启',ui.get('api.configured') is True and s['after']['ubus'].get('package_release')==10)
  for api_id,desired in [('start','allowing'),('held','blocked'),('secondstill','blocked'),('afterchange','blocked'),('released','allowing'),('timed','blocked'),('expired','allowing')]:
   emit('API '+api_id+' 状态与预期一致',ui.get('api.'+api_id+'.enforced')==desired)
 elif meta['scenario']=='ui-current':""")
 (P('ui')/tool).write_text(s)
