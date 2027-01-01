"""Apply a no-socket process filter to this command and descendants."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import ctypes as c,errno,os,sys,socket
if __debug__ is False: raise RuntimeError('enable assertions')
f=c.CDLL('libseccomp.so.2')
f.seccomp_init.restype=c.c_void_p
ctx=c.c_void_p(f.seccomp_init(0x7fff0000))
assert ctx.value
for key in ['socket','connect','listen','bind','sendto']:
    ident=f.seccomp_syscall_resolve_name(key.encode())
    assert ident>=0 and f.seccomp_rule_add(ctx,0x50000|errno.EPERM,ident,0)==0
assert f.seccomp_load(ctx)==0
try: socket.socket()
except PermissionError: pass
else: raise RuntimeError('socket not blocked')
os.umask(0o077)
os.environ.update(HOME=os.path.abspath('home'),TMPDIR=os.path.abspath('tmp'),PYTHONDONTWRITEBYTECODE='1')
os.execvp(sys.argv[1],sys.argv[1:])
