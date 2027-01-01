if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from hashlib import sha256
import re
doc=P('复测报告.md')
s=doc.read_text()
links=re.findall(r'\]\(([^)]+)\)',s)
print(len(links),'report links')
assert not re.findall(r'@[A-Z]+@',s)
assert 'SHA256SUMS' in links
missing=[x for x in links if not P(x).is_file() and x!='SHA256SUMS']
assert not missing,missing
for content in [s,P('output/截图总览.html').read_text()]:
 assert not re.findall(r'\b[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}\b',content,re.I)
dest=P('SHA256SUMS')
files=sorted(x for x in P('.').rglob('*')if x!=dest and x.is_file()and x.name!='.DS_Store' and not x.is_symlink())
dest.write_text(''.join(sha256(x.read_bytes()).hexdigest()+'  '+str(x)+'\n' for x in files))
print(len(files),'files',sum(x.stat().st_size for x in files),'bytes')
