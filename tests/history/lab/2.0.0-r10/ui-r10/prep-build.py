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
src=P((_lab_root + '/projects/2.0.0-r9'))
s=(src/'stage.py').read_text()
i=s.index('notes={');j=s.index('with open(',i)
s=s[:i]+"""notes={'en':'This test build keeps hidden fields out of the tab order and wraps toolbar buttons when the available width is too narrow.',
'zh-CN':'本次测试版修复了按 Tab 键进入隐藏设置的问题，工具栏空间不足时按钮会自动换行。',
'ja':'このテスト版では、Tab キーで非表示の設定に移動する問題を修正しました。ツールバーの幅が足りない場合、ボタンは次の行に折り返されます。',
'ru':'В этой тестовой сборке клавиша Tab пропускает скрытые настройки. Если на панели инструментов не хватает места, кнопки переносятся на следующую строку.',
'fa':'در این نسخهٔ آزمایشی، کلید Tab از تنظیمات پنهان می‌گذرد. اگر نوار ابزار به اندازهٔ کافی جا نداشته باشد، دکمه‌ها به خط بعد می‌روند.'}
"""+s[j:]
s=s.replace('r9','r10').replace('2.0.0-9','2.0.0-10').replace('RELEASE:=9','RELEASE:=10').replace('RELEASE = 9','RELEASE = 10')
P('stage.py').write_text(s)
s=(src/'build.py').read_text().replace((_lab_root + '/projects/2.0.0-r8'),str(src)).replace('3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52','af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba').replace("b'2.0.0 (r9)'","b'2.0.0 (r10)'").replace('checks/r9.json','checks/r10.json')
s=s.replace("b'M.PACKAGE_RELEASE = 8',b'M.PACKAGE_RELEASE = 9'","b'M.PACKAGE_RELEASE = 9',b'M.PACKAGE_RELEASE = 10'").replace("['proxy_guard_setup.js','view/proxy-guard/overview.js','view/proxy-guard/raw.js']","['view/proxy-guard/overview.js']").replace('99 unchanged','101 unchanged').replace('4 changed UI/version','2 changed UI/version')
P('build.py').write_text(s)

