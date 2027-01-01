if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

exec(open('bin/coLoadReview24.py').read())
issues=[];partialdata=[];covered=collections.Counter();probed=[]
for row in runs:
 if row['guest_complete']:continue
 b=row['batch'];p=next(k for k,v in labels.items()if v==row['profile'])
 root=base/b/p/row['mode']/row['run'];d=root/'evidence';m=read(root/'manifest.json')
 assert row['manifest_sha256']==sha(root/'manifest.json')and m['stopped']and not m['ok']
 target=m['failure_phase'];hs=jsonl(d/'metrics.jsonl')if (d/'metrics.jsonl').exists()else []
 flows=jsonl(d/'log-gap-wire.jsonl')if (d/'log-gap-wire.jsonl').exists()else []
 events=jsonl(d/'final/fast-events.jsonl')if (d/'final/fast-events.jsonl').exists()else []
 latest=[z for z in events if z['event']=='fast_permit_expired']
 expired=latest[-1]if latest else None
 recovered=next((x['time']-expired['time']for x in events if expired and x['time']>=expired['time']and x['event']=='fast_restored'),None)
 for z in flows:
  assert set(z['results'])=={'4-tcp','4-udp','6-tcp','6-udp'}
  probed.extend(z['results'].values())
 for v in hs:
  covered[row['profile']]+=v['held']
  partialdata.append(dict(profile=row['profile'],firmware=row['firmware'],vcpus=row['vcpus'],run=row['run'],segment=v['tag'],seconds=round(v['seconds'],4),one_cpu_pct=v['pg'],samples=v['samples'],held_samples=v['held'],unstable=len(v['unstable']),data_sha256=sha(d/'metrics.jsonl')))
 issues.append(dict(profile=row['profile'],batch=b,mode=row['mode'],firmware=row['firmware'],vcpus=row['vcpus'],run=row['run'],failed_phase=target,partial_windows=len(hs),samples=sum(x['samples']for x in hs),held_samples=sum(x['held']for x in hs),probe_attempts=4*len(flows),failed_flows=' '.join(z['phase']+' '+k for z in flows for k,t in z['results'].items()if t is not True),permit_expirations=len(latest),last_expiry_utc_epoch=expired['time']if expired else None,recovery_s=recovered,manifest_sha256=row['manifest_sha256'],flow_sha256=sha(d/'log-gap-wire.jsonl')if flows else None,event_sha256=sha(d/'final/fast-events.jsonl')if events else None))
acc['held_samples_completed_guests']=acc['held_samples']
acc['held_samples']={k:v+covered[k] for k,v in acc['held_samples'].items()}
acc['unsuccessful_guests']=len(issues)
acc['all_samples_including_incomplete_guests']=acc['samples']+sum(x['samples']for x in partialdata)
acc['all_windows_including_incomplete_guests']=acc['windows']+len(partialdata)
acc['all_probes_including_incomplete_guests']=acc['probes']+len(probed)
acc['all_probe_failures']=acc['probes']-acc['successful_flow_probes']+sum(v is not True for v in probed)
acc['accounting']='Aggregates require matching firmware, batch, condition and sample groups. All available partial windows for guests that did not finish are in a separate table. No retry is substituted in these data.'
assert acc['completed_guests']+acc['unsuccessful_guests']==acc['finished']
print('all windows',acc['all_windows_including_incomplete_guests'],'all holds',acc['held_samples'],'failed probes',acc['all_probe_failures'])
if not partial:
 if issues:table('concurrent-interruptions',issues)
 if partialdata:table('concurrent-partial-windows',partialdata)
 save('concurrent-run-summary',acc)
