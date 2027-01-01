if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('meter.c')
s=p.read_text().replace('unsigned flags;','unsigned flags,pending;').replace('if(i==9)', 'if(i==31)p->pending=strtoul(r,NULL,10);\n  if(i==9)').replace('wait\\twchan','wait\\twchan\\tpending')
s=s.replace('wait\\twchan\\tpending','wait\\twchan\\tpending')
s=s.replace('wait\\twchan\\n','wait\\twchan\\tpending\\n')
s=s.replace(r'wait\twchan\n',r'wait\twchan\tpending\n').replace(r'%lld\t%s\n",p->pre',r'%lld\t%s\t%u\n",p->pre').replace('p->loc:"-");','p->loc:"-",p->pending);')
assert 'p->pending);'in s
P('meter2.c').write_text(s)
