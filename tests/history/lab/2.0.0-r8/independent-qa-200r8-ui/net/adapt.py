if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import ast,sys
s=P('scripts/base/guest/suite.py').read_text()
src=P('net/transition.py.source').read_text()
obs=next(ast.literal_eval(t.value)for t in ast.parse(src).body if isinstance(t,ast.Assign)and t.targets[0].id=='obs').replace('transitions7','transitions')
obs=obs.replace("   gate('reloaded-stable','allowing',expected,60)","   gate('reloaded-stable','off' if 'guardoff' in options else 'allowing',expected,60)")
obs=obs.replace("   event('one-both')","""   flag('ip-primary-timeout')
   until(lambda:len(request_count('ip-primary-timeout','4.ident.me'))>=2,42,.25)
   flag('')
   gate('backup-alive','allowing',expected,20)
   normal('pre-both')
   event('one-both')""")
s=s.replace('def exercise():',obs+'def exercise():')
s=s.replace("""   run('/etc/init.d/firewall','reload');event('fw4-reload')
   gate('reloaded','allowing',expected,112)""","""   normal('client-stable')
   if 'guardoff' in options:
    apply({'enabled':0,'boot_guard':0})
    gate('off-control','off',expected,48)
   checktransition('reload')""")
s=s.replace(" if scene=='exitext':\n  guard(",""" if scene=='exitext' and 'observed' in options:
  guard(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2,**basic)
  gate('initial','allowing',expected,89);normal('ordinary')
  checktransition('both-timeout')
  return
 if scene=='exitext':
  guard(""")
s=s[:s.index("  event('remove')")]+"""  event('service-off-complete')
  return
"""+s[s.index(' raise ValueError(scene)'):]
s=s.replace("  snapshot('service-stop')","  snapshot('service-stop');event('service-stop',state=run('/etc/init.d/proxy-guard','status',strict=False))").replace("  apply({'enabled':0,'boot_guard':0});gate('off','off',expected)","  event('service-start',state=run('/etc/init.d/proxy-guard','status',strict=False))\n  apply({'enabled':0,'boot_guard':0});gate('off','off',expected)")
compile(s,'suite.py','exec')
P('scripts/net/guest/suite.py').write_text(s)
