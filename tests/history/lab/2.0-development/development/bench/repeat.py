if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from bench import *
if label=='startup':startup()
elif label=='idle':idle()
elif label in ('web','public','lite'):active(label)
else:raise SystemExit(2)
