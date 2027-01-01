if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
p=Path('bin/lab.py')
s=p.read_text().replace('import argparse,','import shlex,argparse,')
s=s.replace('  key=secrets.token_hex(6)\n  msg=',"""  key=secrets.token_hex(6)
  if len(cmd.encode())>380 or '\\n' in cmd:
   f='/tmp/pgcmd-'+key
   for i in range(0,len(cmd),175):
    chunk=cmd[i:i+175]
    if '\\n' in chunk:raise ValueError('newlines in serial commands')
    ret,_=self.cmd("printf '%s' "+shlex.quote(chunk)+(' >>' if i else ' >')+f,15)
    check(ret==0,'stage guest command')
   return self.cmd('sh '+f+'; r=$?; rm -f '+f+'; exit $r',timeout)
  msg=""")
p.write_text(s)
