#!/usr/bin/env python3
"""Re-run native heartbeat cases with precise fixture boundaries."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib
import os
from pathlib import Path

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
assert Path('/mnt/pg-evidence').is_mount()

source_path = Path(__file__).with_name('native_heartbeat_api.py')
source_bytes = source_path.read_bytes()
source_sha = hashlib.sha256(source_bytes).hexdigest()
assert source_sha == '5f11fd82b98f2cd98ee6ca65234e61e57255554eb166f21d8fee4c11b6af0786'
source = source_bytes.decode()

def replace_once(old, new):
    global source
    assert source.count(old) == 1, old
    source = source.replace(old, new, 1)

if os.environ.get('PG_TEST_MODE_ONLY') == '1':
    replace_once(
        " mode['web-two']='deny';wait(blocked,25)\n",
        """ failure_started=time.monotonic()
 mode['web-two']='deny'
 def both_website_failures_completed():
  sample=state()
  probes=sample.get('probes') or []
  if not (sample.get('enforcement')=='blocked' and sample.get('failures',0)>=2 and len(probes)==2 and
          sample.get('probe_started',0)>=int(failure_started) and
          all(probe.get('http_code')==403 and probe.get('curl_code')==0 for probe in probes)):
   return False
  return sample
 measured=wait(both_website_failures_completed,50)
 Path('/mnt/pg-evidence/web-double-denial.json').write_text(
     json.dumps({'started_uptime':failure_started,'blocked_sample_uptime':time.monotonic(),
                 'status':measured},indent=2)+'\\n')
""")
elif os.environ.get('PG_TEST_DIAGNOSTICS_TAIL') == '1':
    function = source.index('def latest_changes(')
    start = source.index(" draft={'check_mode':'public'", function)
    end = source.index(' def samples(stop,seen):', start)
    assert 'authenticated preview uses real SOCKS' in source[start:end]
    source = source[:start] + source[end:]
elif os.environ.get('PG_TEST_API_AUTH_TAIL') == '1':
    start = source.index("  for fam in ['4','6']:\n", source.index(" if not os.getenv('PG_TEST_TAIL_ONLY'):\n", source.index('def main():')))
    end = source.index("  b=call(one,'request_block',{'seconds':20})\n", start)
    source = source[:start] + """  apply({'api_enabled':'1'})
  wait(lambda:state().get('enforcement')=='allowing')
  one=reader=wait(uuid_value,15)
  request_id='owned-request-one'
  block=call(one,'request_block',{'seconds':30,'request_id':request_id})
  check(block.get('ok') and block.get('effective'),'owned API request is applied for the authentication check')
  requests=Path('/var/run/proxy-guard/api-requests.json')
  def active_request():
   rows=json.loads(requests.read_text())['items']
   return next((row for row in rows if row.get('id')==request_id),None)
  before=active_request()
  assert before is not None
  started=time.monotonic()
  code,_=http_api(None,'cancel',{'request_id':request_id})
  answered=time.monotonic()
  after=active_request()
  sample=state()
  verified=time.monotonic()
  deadline=before['until_uptime']
  Path('/mnt/pg-evidence/api-unauthenticated-cancel.json').write_text(
      json.dumps({'started_uptime':started,'response_uptime':answered,'rule_sample_uptime':verified,
                  'deadline':deadline,'same_owned_request':before==after,'http_code':code,
                  'enforcement':sample['enforcement'],'block_reasons':sample.get('block_reasons')},
                 indent=2)+'\\n')
  check(code==401 and before==after and verified<deadline and
        sample['enforcement']=='blocked' and 'api' in sample.get('block_reasons',[]),
        'unauthenticated cancellation leaves the same active deadline and real API rule')
""" + source[end:]
    replace_once(" if not os.getenv('PG_TEST_TAIL_ONLY'):\n  mode_switches(reader,users['pgdenied'])\n", "")
else:
    assert os.environ.get('PG_TEST_STABILITY') == 'timeout'
    replace_once('\nONE_TIMEOUT=False\nINJECTED_TIMEOUT_AT=None\n', '''
ONE_TIMEOUT=False
INJECTED_TIMEOUT_AT=None
SOCKS_TIMEOUT_AFTER=None
SOCKS_TIMEOUT_SAMPLE=None
SOCKS_TIMEOUT_LOCK=threading.Lock()
''')
    replace_once(
        "   with socket.create_connection(('127.0.0.1',19443),timeout=3)as remote:\n",
        """   if inject_first_socks_timeout(host, accepted):
    # The test peer completes SOCKS and withholds TLS on this connection.
    c.sendall(b'\\x05\\x00\\x00\\x01\\x7f\\x00\\x00\\x01\\x00\\x00')
    while c.recv(65536):
     pass
    return
   with socket.create_connection(('127.0.0.1',19443),timeout=3)as remote:
""")
    replace_once('class Socks(socketserver.BaseRequestHandler):\n', '''def inject_first_socks_timeout(host, accepted):
 global INJECTED_TIMEOUT_AT, SOCKS_TIMEOUT_SAMPLE
 if host!='hb.pghb.app' or SOCKS_TIMEOUT_AFTER is None:
  return False
 with SOCKS_TIMEOUT_LOCK:
  if SOCKS_TIMEOUT_SAMPLE is not None:
   return False
  try:
   progress=json.loads(Path('/var/run/proxy-guard/heartbeat-progress.json').read_text())
  except (OSError,ValueError):
   return False
  started=progress.get('started_uptime')
  if progress.get('running') is not True or not isinstance(started,(int,float)):
   return False
  if not (SOCKS_TIMEOUT_AFTER<=started<=accepted<=started+1.5):
   return False
  INJECTED_TIMEOUT_AT=time.monotonic()
  SOCKS_TIMEOUT_SAMPLE={'target':host,'socks_accepted':accepted,'injected_uptime':INJECTED_TIMEOUT_AT,
                        'armed_uptime':SOCKS_TIMEOUT_AFTER,'official_started_uptime':started}
  return True

class Socks(socketserver.BaseRequestHandler):
''')
    replace_once(' global ONE_TIMEOUT,INJECTED_TIMEOUT_AT,RETRY_RESPONSE_DELAY,RETRY_DELAY_FROM_SOCKS\n',
                 ' global ONE_TIMEOUT,INJECTED_TIMEOUT_AT,RETRY_RESPONSE_DELAY,RETRY_DELAY_FROM_SOCKS\n global SOCKS_TIMEOUT_AFTER\n')
    replace_once('    ONE_TIMEOUT=True\n', '    assert RETRY_RESPONSE_DELAY==RETRY_DELAY_FROM_SOCKS==0\n    SOCKS_TIMEOUT_AFTER=time.monotonic()\n')
    replace_once(
        "    data=until(verified_recheck,'the injected transport timeout is rechecked once through local SOCKS')\n",
        """    samples=[]
    def native_retry_completed():
     try:
      heartbeat=runtime_json('heartbeat.json')
     except (OSError,ValueError):
      return False
     identity=heartbeat.get('checked_uptime')
     if not samples or samples[-1].get('checked_uptime')!=identity:
      samples.append({key:heartbeat.get(key) for key in
                      ('checked_uptime','started_uptime','last_success_uptime','curl_code','allowed','retry','lease_write')})
     return verified_recheck({'heartbeat':heartbeat})
    try:
     wait(native_retry_completed,40)
    finally:
     retain('timeout-first-socks-injection.jsonl',{'injected':SOCKS_TIMEOUT_SAMPLE,'native_samples':samples})
    data=sample('live rules after the observed SOCKS recheck')
    check(verified_recheck(data),'the injected transport timeout is rechecked once through local SOCKS')
""")

Path('/mnt/pg-evidence/targeted-heartbeat-test.json').write_text(
    '{"shared_native_source_sha256":"' + source_sha + '"}\n')
exec(compile(source, str(source_path), 'exec'), globals())
