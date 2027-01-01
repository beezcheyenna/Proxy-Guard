if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('scripts/collect.sh');s=p.read_text().replace("ui/{words,","ui/{repeat,phone,run-repeat,words,")
s=s.replace(' grep -q \'"result": *"executed"\' "$c/case.json" || continue',""" grep -Eq '"result": *"(executed|incomplete)"' "$c/case.json" || continue""")
s=s.replace('   out="report/output/playwright/$scene/$fw"\n   logs="report/checks/guest/$scene/$fw"',"""   name=$scene
   if test "$fw/$scene" = 'is24/repeat'; then name=active; fi
   out="report/output/playwright/$name/$fw"
   logs="report/checks/guest/$name/$fw"
   if ! grep -q '"result": *"executed"' "$c/case.json"; then
    if ! grep -q "\\[\"$scene-tail.txt\", .*, 0\\]" "$c/browser/steps.jsonl"; then
     out="report/checks/first/$(basename "$c")/$scene"
     logs="report/checks/first/$(basename "$c")/guest"
     mkdir -p "$logs"
     cp "$c"/runner-error.txt "$logs/" || :
    fi
   fi""".replace('    if ! grep -q ' + chr(34)+'\\[' + chr(34)+'$scene-tail.txt'+chr(34)+', .*, 0\\]'+chr(34),"""    if ! grep -E 'tail[.]txt", .*, 0[]]$' "$c/browser/steps.jsonl" | grep -Fq "$scene-tail.txt" --""").replace(' -- "$c/browser/steps.jsonl"; then','; then'))
s=s.replace('cp -a "$c"/case.json','cp -a "$c"/browser/steps.jsonl "$c"/case.json')
p.write_text(s)
p=P('scripts/verify.py');s=p.read_text().replace("'display','words')","'display','words','phone')")
s=s.replace("""  assert manifest['result']=='executed' and manifest.get('verified') and manifest['variant']=='2.0.2-r16'
  assert case in manifest['suites']""","""  assert manifest['variant']=='2.0.2-r16'
  actual='repeat' if (fw,case)==('is24','active') else case
  assert actual in manifest['suites']
  steps={k[0]:k[3] for k in rows(g/'steps.jsonl')}
  assert steps[actual+'-tail.txt']==0
  if manifest['result']!='executed':
   assert fw=='is24' and manifest['scenario']=='timing' and case in ('timing','dialogs','langs')
   assert manifest['result']=='incomplete' and steps['active-tail.txt']==1
   assert all(steps[x+'-tail.txt']==0 for x in ('timing','dialogs','langs'))
   assert 'TimeoutError: locator.screenshot' in manifest['error']
  else:assert manifest.get('verified')""")
s=s.replace("not in ['active','save']","not in ['active','save','phone']").replace("case=='active':","case in ('active','phone'):").replace("len(pngs),manifest['result']","len(pngs),'valid step in partial run' if manifest['result']!='executed' else 'executed'")
s=s.replace("  if case=='display':","""  if case=='display':
   for q in logs:
    if q['id'].startswith('small.'):
     v=q['value']
     check(not v['overflow'] and not v['cut'],q['id'],v)
""")
p.write_text(s)
p=P('scripts/status.py');s=p.read_text().replace(" assert data['result']=='executed' and data.get('verified'),runs",""" if fw=='is24' and group=='timing':
  steps={q[0]:q[-1]for q in [json.loads(k)for k in (runs/'steps.jsonl').read_text().splitlines()]}
  assert steps['timing-tail.txt']==0 and steps['active-tail.txt']==1 and data['result']=='incomplete'
 else:assert data['result']=='executed' and data.get('verified'),runs""")
p.write_text(s)
p=P('scripts/gallery.py');p.write_text(p.read_text().replace("cases={'words'","cases={'phone':'手机回退复验','words'"))
p=P('scripts/boards.cjs');p.write_text(p.read_text().replace("'display','words'","'display','words','phone'"))
