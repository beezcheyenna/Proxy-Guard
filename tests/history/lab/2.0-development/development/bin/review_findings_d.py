if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v10'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

v=read(dest/'installation-reviews.json')
def add(job,t,note,links):
 assert job not in v
 v[job]=dict(type=t,finding=note,comparisons=links)
add('boundary/003','test fixture','The missing-state control removed the watcher file before the stale-state check. Reversing those independent controls made both checks explicit.','monitorProof1/000 monitorProof2/000 monitorProof2/002')
add('compat/015','unresolved first stop','One HomeProxy init stop returned 1 although logs showed a stop and protection closed. The original exit status was not reproduced in two full repeats or six instrumented stops.','hptRepeat/000 hptRepeat/001')
add('compat/072','guest timing','A recorded guest pause outlasted a service permit. Once protection requalified, the test had fewer than 60 seconds left. Both unmodified repeats and two induced lease expirations were verified.','clientRetryOct/000 clientRetryOct/001')
add('regression/021','sampling during process turnover','The first replacement PID lacked respawn and three other roles on one sample. Recovery time for that attempt is unknown. A shared 18-second deadline now requires four live roles with respawn and a confirmed change of the main process.','supervise/000 supervise/002 superviseStress/000 superviseTrace/000')
add('regression/030','alternate transport','The receiver saw one request on a late-response trial while the sender counted two. Per user scope no upstream Xray diagnosis was performed. The same UDP assertions ran twice on this firmware with sing-box at both ends.','dualUDP/000 dualUDP/002')
for i in range(2):
 idx=f'{i:03d}'
 add('legacyBoot/'+idx,'test fixture','The initial lifecycle adapter had no installed proxy. Current checks refused to validate forwarding. The original lifecycle assertions then ran with PassWall sing-box and the current package format.','legacyClient/'+idx)
 add('optEdges/'+idx,'test prerequisites','The isolated image lacked three dependencies of the second client. Added geoview and both geodata packages from the offline media before rerunning the same two-client check.','pairComplete/'+idx)
 add('pairDeps/'+idx,'test harness','The lab serial channel rejected a multi-line setup command before the product test. Repeated with a single-line transfer.','pairComplete/'+idx)
 add('optEdges/'+f'{i+6:03d}','stale test assumption','The same watcher resumed and entered interruption. The test only recognized watchdog. Repeated with process identity, trip, generation, 15-second delay, timeout and four traffic paths checked.','recoverGate/'+idx)
 for j in range(2):
  links='trojanPinned/'+f'{2*j+i:03d}'+' '+('trojanStrict/'+idx if not j else 'trojanFinal/'+f'{i+2:03d}')
  add('wireProtocols/'+f'{4+6*i+j:03d}','private CA','Traffic was already unavailable before enabling the guard. The isolated Trojan client rejected the test CA. Repeated with a per-run certificate pin and the same server name.',links)
  if not j:
   add('trojanFinal/'+idx,'test harness','Both wrong-pin requests were refused and the valid pin restored service. A variable in the external driver then shadowed the test name before the guard check began. The repeat completed both stages.','trojanStrict/'+idx)
for name in ['trojanCheck','trojanTrace','trojanProbe','trojanVerbose']:
 job=name+'/000'
 if name in ['trojanCheck','trojanTrace']:
  add(job,'test harness','The external diagnostic payload could not be transferred over the lab serial channel. Repeated using compressed transfer.','trojanStrict/000')
 else:
  add(job,'private CA','OpenSSL peer and hostname verification succeeded. The client reset the proxied connection before protection was enabled. A client trace reported an unknown authority. The verified pin recovered the identical private route.','trojanPinned/000 trojanStrict/000')
for i in range(2):
 uid=f'{i:03d}'
 add('bootFault/'+uid,'timing reference','The legacy lost-state assertions passed. The additional hold-time check started at boot wait while the proxy was still unready. The repeat measured from the first service-ready tick through the full 15-second delay.','bootFinal/'+uid)
 add('optEdges/'+f'{14+i:03d}','test timing','The delayed-processing control paused for three seconds against a four-second limit. Its HTTPS exchange had succeeded. Repeated with a delay exceeding the configured limit.','tlsLimits/'+f'{2+i:03d}')
 add('tlsBounds/'+f'{4+i:03d}','test transport','The offline relay closed idle sockets after five seconds and interrupted the 15-second deadline. With the relay open beyond that deadline, curl reported a timeout and the late-recheck decision rejected the result.','tlsLimits/'+uid)
 add('optEdges/'+f'{20+i:03d}','test configuration','Preflight rejected an API default of 300 seconds with a 100-second cap. The 90-second control now verifies traffic across schedule end, API hold and cancellation.','scheduleHold/'+uid)
 add('regression/'+f'{16+i:03d}','false pass in test harness','The script returned zero after waiting for a disabled fixture to allow traffic.'+(' On the second firmware an active watcher could revoke before the first status read.' if i else '')+' The corrected script verifies active revocation and independent nft expiry separately, restores the original disabled configuration and propagates failures.','clockCheck/'+uid+' clockRepeat/'+uid)
 fail=json.loads((o/'campaigns/matrixExit/progress.json').read_bytes())[i]
 assert fail['state']=='review' and "KeyError: 'PG_SUPP'" in P(fail['log']).read_text()
 add('matrixExit/'+uid,'lab startup','The driver lacked the supplemental image selector before guest startup. Repeated using the same media as the first full matrix.','matrixStatus/'+uid)
add('bootVerify/000','timing reference','One log message appeared after the protection decision. A repeat derived the first ready tick from incident start plus elapsed time, then verified the entire hold and four traffic paths.','bootFinal/000')
add('wireAlt/002','transient deadline miss','Two existing IPv4 flows missed two-second deadlines. Both replies were present on LAN and peer captures. Protected-rule counters stayed unchanged. Three same-parameter repeats had zero misses. The origin of this simultaneous delay remains unconfirmed.','wireReplay/000 wireReplay/001 wireReplay/002')
actual={i['job'] for i in csvs('cases') if i['passed']=='False'}
print('reviews',len(v),'unresolved',actual-set(v),'unindexed',set(v)-actual)
assert actual==set(v) or os.getenv('INTERIM')=='1'
save('rerun-findings',v)
