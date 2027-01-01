# Only after the parent confirms two additional guest slots are available.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys
assert len(sys.argv)>1 and all(x.split('-')[0] in {'01r','05','05r','06'} for x in sys.argv[1:])
s=P('flows/dispatch.py').read_text().replace('flows-exclusive.lock','flows-secondary.lock')
exec(compile(s,'lane2','exec'))
