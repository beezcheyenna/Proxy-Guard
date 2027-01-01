"""Tab-separated unmodified screenshot index, each row links to a SHA-256 image."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,struct,hashlib,json
with P('flows/截图.tsv').open('w') as f:
 writer=csv.writer(f,delimiter='\t')
 writer.writerow(['组','路径','图片宽','图片高','SHA-256'])
 for row in json.loads(P('flows/index.json').read_text()):
  for name in row['shots']:
   file=P('runs')/row['case']/'browser/evidence'/name
   data=file.read_bytes()
   assert data[:8]==b'\x89PNG\r\n\x1a\n' and b'IEND' in data[-20:]
   writer.writerow([row['id'],file,*struct.unpack('>II',data[16:24]),hashlib.sha256(data).hexdigest()])
