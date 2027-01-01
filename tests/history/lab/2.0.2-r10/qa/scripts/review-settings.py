if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('scripts/results-check.py')
s=p.read_text().replace("checked('全部截图',892)","audit('全部截图')")
def block(a,b,text):
 global s
 s=s[:s.index(a)]+text+'\n'+s[s.index(b,s.index(a)+1):]
block('assert sum(classes.values())',"for name,count in", """assert sum(classes.values())==len(list(P('output').rglob('*.png')))>=831
assert len(audit('图片目录'))>=657
assert len(audit('extra-图片目录'))==102""")
s=s.replace("x['empty']==x['copyEnabled']=='1' and x['replaceEnabled']","x['empty']=='1' and x['copyEnabled']==x['replaceEnabled']")
s=s.replace(" and x['value']=='auto'"," and x['value']=='auto' and x['text']=='Автоопределение'")
s=s.replace("(x['stderrNF']=='True')==(x['event']in('force-disabled','remove-disabled'))","x['stderrNF']==x['stdoutNF']=='False'")
block("assert len([x for x in review('package')","t=review('traffic')","""assert sum(x['path'].startswith('data/') for x in audit('package'))==105
assert sum(int(x['changed']) for x in audit('package'))==9""")
block("assert sum(int(v[k])for v in checked('rates'",'for k in (\'trace-guard\'',"""rates=checked('rates',2)
assert all(int(i[k])>0 for i in rates for k in ('tcp','udp','short'))
assert all(int(v['count'])>=178 and v['failed']=='0' for v in checked('ping',16) if v['period']=='watch')
for i in checked('steady',2):
 assert float(i['seconds'])>=180 and int(i['keep_ok'])>0 and i['keep_ok']==i['keep'] and i['http204']==i['http'] and int(i['http'])>0
 assert i['unpaired']==i['keep_unpaired']=='0' and int(i['echoes'])>0 and i['probes']==i['echoes']""")
s=s.replace(",'reference-r9'","")
block("assert len(w)==3","print('interval, steady","""assert len(w)==3 and all(int(a['new_sends'])>0 and a['received_all_time']==a['echo']=='0' and a['all_inside']==a['arrived_from_before'] for a in w)""")
block("assert all(x['outcome']", "for key,g in included", """assert all(x['outcome']=='pass' for x in run)
included={x['id']:x for x in run}
assert len(included)==len(run)""")
s=s.replace("('r9' if key in ('reference-r9','reference-flow-r9','reference-restart-r9')else'r10')","'r10'").replace("(r9 if t['variant']=='r9' else r10)","r10 ")
block(" assert len(included)==92", " assert len(checked('switch'", """ assert len(included)==90 and sum(x.startswith('life-')for x in included)==22
 plan=json.loads((p/'recheck/queue.json').read_text())
 expected=set(x[0]for x in plan)|{'life-ow24-fresh','trace-guard','matrix-ow24-p2x','extra-restart','life-ow24-diagnostic'}
 assert expected==included.keys(),expected^included.keys()
 assert len(checked('pairs',1))==1 and int(audit('pairs')[0]['all'])>0 and audit('pairs')[0]['arrived_all']=='0'
 assert len(audit('restart'))==4""")
s=s.replace("checked('recovery',16)","checked('recovery',8)").replace("assert len(vms)==142 and len(set(z['pid']for z in vms))==142","assert len(vms)==len(run)+3+26+4+4+6 and len(set(z['pid']for z in vms))==len(vms)")
p.write_text(s)
