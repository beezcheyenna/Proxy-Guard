if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
event('api:wire',wall=time.time())
start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','212'],O/'sender.log')

start(['python3','-Bu','/mnt/qa/guest/markers7.py'],O/'markers7.log')
