if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
assert P.cwd().name=='2.0.1'
src=P('scripts/docshots')
dst=P('scripts/docshots2')
shutil.copytree(src,dst)
def change(name,a,b):
 p=dst/name
 s=p.read_text()
 assert s.count(a)==1,a
 p.write_text(s.replace(a,b))
change('runner.py',"  kit=self.tmp/'kit.raw';image(kit,16,work)", """  # One-use, lab-only sign-in for the screenshots. Not part of the package.
  # Never log a password, add it to the evidence or send it over the console.
  f=work/'lab-login'
  try:
   f.write_text(secrets.token_urlsafe(36))
   kit=self.tmp/'kit.raw';image(kit,16,work)
  finally:
   f.unlink(missing_ok=True)
  self.info['ephemeral_login']=True""")
change('guest/init.sh','echo prepared', """test "$1" = pwxr
test -e /.proxy-guard-test-root
python3 -B - <<'SET_CREDENTIAL'
import subprocess, pathlib
p=pathlib.Path('/mnt/qa/lab-login').read_bytes()
assert len(p)==48
r=subprocess.run(['passwd','root'],input=p+b'\\n'+p+b'\\n',stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
assert r.returncode==0
SET_CREDENTIAL
echo prepared""")
change('ui/check.cjs',"""await p.locator('input[name=luci_password]').fill('')""","""await p.locator('input[name=luci_password]').fill(fs.readFileSync('/mnt/qa/lab-login','utf8'))""")
change('ui/check.cjs','const conditions={redacted:',"""const noWarning=await p.getByText('No password set!',{exact:true}).count()===0
 const conditions={noWarning,redacted:""")
p=P('docshots/start.sh')
p2=P('docshots/second.sh')
p2.write_text(p.read_text().replace('docshots-01','docshots-02').replace('scripts/docshots/runner.py','scripts/docshots2/runner.py'))

