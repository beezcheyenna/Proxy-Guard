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

manual=w/'logs/release-tools-v10d.log';isolated=w/'logs/isolated-tool-checks-v10d.log'
a=manual.read_text().splitlines()
b=isolated.read_text()
assert len(a)==20
groups=[]
sdk=csvs('sdk-direct')
bld=csvs('builds')
for j in range(0,len(a),4):
 arch,recipe,verify,apk=a[j:j+4]
 assert arch in ('x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76')
 assert recipe.startswith('PASS SDK install recipe data, inventory, permissions and expanded hook equivalence')
 assert verify==f'pkg/25-{arch}/luci-app-proxy-guard-2.0.0-r1_{arch}.apk: OK'
 assert apk.startswith('PASS actual SDK APK payload, ownership, dependencies, conffiles and six hooks match IPK contracts')
 assert json.loads(recipe[recipe.index('{'):])==json.loads(apk[apk.index('{'):])=={'luci-app-proxy-guard':102}
 found=[r for r in sdk if r['architecture']==arch]
 assert all(any(r['distribution']==j['sha256']for j in bld)for r in found)
 assert len(found)==2 and {x['firmware']for x in found}=={'24','25'}
 groups.append(dict(architecture=arch,ipk_recipe_files=102,apk_payload_files=102,apk_verified=True,hooks_match=6,direct_builds=2))
assert len({a['architecture'] for a in groups})==5
assert 'Ran 29 tests' in b and '\nOK\nIN-MEMORY Git fixture only, no external Git process:'in b
tests=re.findall(r'^(test_[^ ]+) [^\n]+ \.\.\. ok$',b,re.M)
assert len(set(tests))==29
save('tools-audit',dict(architectures=groups,paired_release_checks=10,offline_test_count=len(tests),offline_tests=tests,offline_source_control='in memory only',tools_log_sha256=sha(manual),isolated_log_sha256=sha(isolated)))
print('verified',len(groups)*2,len(tests))
