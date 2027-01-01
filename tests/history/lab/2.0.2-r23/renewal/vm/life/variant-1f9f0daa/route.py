if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys; print('Trial A superseded by B, client regression scheduled in B');sys.exit(77)
