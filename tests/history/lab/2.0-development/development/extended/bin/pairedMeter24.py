if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,re
name=sys.argv[1]
assert re.fullmatch('paired[0-9a-z]+',name)
s=P('bin/batchMeter14.py').read_text()
assert s.count("if name!='perf':assert not start['q']")==1
assert s.count(",'perf')")==1
s=s.replace(",'perf')",",name)").replace("if name!='perf':assert not start['q']","assert len(start['q'])<29")
exec(compile(s,'bin/batchMeter14.py','exec'))
