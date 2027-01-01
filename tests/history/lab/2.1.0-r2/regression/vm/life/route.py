if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys
print("SUPERSEDED: pending intermediate build trials have been scheduled against the final r3 package", *sys.argv[1:])
sys.exit(75)
