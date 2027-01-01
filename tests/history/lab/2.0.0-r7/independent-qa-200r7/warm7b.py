if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/warm7b');shutil.copytree('scripts/warm7',kit)
p=kit/'guest/wire.py';s=p.read_text();assert s.count('wanted=tag,')==1
s=s.replace('wanted=tag,','wanted=token,');compile(s,'wire.py','exec');p.write_text(s)
p=kit/'guest/suite.py';s=p.read_text();assert s.count("(D/'stop').touch();t.wait(timeout=8)")==1
s=s.replace("(D/'stop').touch();t.wait(timeout=8)","(D/'stop').touch();t.wait(timeout=8);report('sender.finished',t.returncode,0)")
compile(s,'suite.py','exec');p.write_text(s)
