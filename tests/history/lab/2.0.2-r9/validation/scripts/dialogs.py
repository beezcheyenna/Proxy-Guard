if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import json,sys
src=Path(sys.argv[1]) if len(sys.argv)>1 else Path('../output/playwright')
rows=['group\tsystem\tid\tviewport\toverflow\tleft\tright\tcontrols\tcloseInset']
warnings=[]
for suite in ('active','dialogs'):
 for d in sorted((src/suite).glob('*')):
  for e in map(json.loads,(d/'ui.jsonl').read_text().splitlines()):
   if not e['id'].startswith('geometry.'):continue
   q=e['value'];name=e['id'][9:];gap=''
   if suite=='active':
    w=q['vw'];over=q['overflow'];l,y,width,h=q['root']
    assert not q['hasSecret'],name
    controls=q['children']
    for c in controls:
     if 'button' in c['id'].lower() and (max(c['clip'])>1 or c['r'][0]<-1 or c['r'][0]+c['r'][2]>w+1):warnings.append((name,c['id'],c['clip']))
   else:
    w,_,full=q['dims'];over=full-w;l,y,width,h=q['rect'][:4];controls=[c for c in q['items'] if c['tag'] in ['BUTTON','A','SUMMARY']]
    for c in controls:
     if max(c['overflow'])>1 or c['r'][0]<-1 or c['r'][4]>w+1:warnings.append((name,c['tag'],c['overflow']))
    if name.endswith('previous-result'):
     gap=round(l+width-controls[-1]['r'][4],2)
     assert 0<=gap<=24,(name,gap)
   if over>0 or l<-1 or l+width>w+1:warnings.append((name,'edge',over,l,l+width))
   rows.append('\t'.join(map(str,(suite,d.name,name,w,over,l,round(l+width,2),len(controls),gap))))
print('dialog and transaction snapshots',len(rows)-1,'warnings',len(warnings))
print(warnings[:6])
if len(sys.argv)==1:
 Path('checks/弹窗测量.tsv').write_text('\n'.join(rows)+'\n')
 assert not warnings and len(rows)>=105
