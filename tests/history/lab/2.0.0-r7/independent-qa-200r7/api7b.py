if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/api7b');shutil.copytree('scripts/standardr',kit)
p=kit/'guest/traffic.py'
p.write_text(p.read_text()+"\nstart(['python3','-Bu','/mnt/qa/guest/markers7.py'],O/'markers7.log')\n")
p=kit/'guest/markers7.py'
s="""from netlab import *
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
assert not run('ip','-n','labwan','route','show','default')
t=clock()
while not (D/'stop').exists() and clock()-t<160:
 st=clock()
 text=run('nft','-nn','list','set','inet','proxy_guard','api_blocks',t=4,strict=False)
 write('markers7',start=st,present=('br-lan'in text),expires=text.split('expires ')[1].split(' ')[0] if 'expires 'in text else None,exists=('set api_blocks'in text))
 time.sleep(max(.025,.134-(clock()-st)))
"""
compile(s,'markers7.py','exec')
p.write_text(s)

