if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import subprocess as s
c=P('src/package/src/observe.c').read_text()
body=c[c.index('static bool service_identity('):c.index('static uc_value_t *processes(')]
text=r'''#include <stdio.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
static char *row;
static unsigned owner, perms;
static int objectinfo(const char *path,struct stat *st) {
 assert(!strcmp(path,"/proc/100/exe"));st->st_uid=owner;st->st_mode=perms;return 0;
}
#define stat(a,b) objectinfo(a,b)
static int pg_read(const char *p,char *buf,size_t n) {
 assert(!strcmp(p,"/proc/100/status"));
 return row?snprintf(buf,n,"Name: test\nUid:\t%s\n",row):-1;
}
'''+body+r'''
int main(void){
 char buf[64];bool ok;
 row=buf;perms=S_IFREG|0755;
 for(int i=0;i<16;i++){
  snprintf(buf,sizeof(buf),"%d\t%d\t%d\t%d", i&1,i&2,i&4,i&8);
  ok=true;assert(service_identity(100,&ok) && ok==(i==0));
 }
 row="0 0 0 0";
 owner=1;assert(!service_identity(100,&ok));owner=0;
 perms=S_IFREG|0775;assert(!service_identity(100,&ok));
 perms=S_IFREG|0757;assert(!service_identity(100,&ok));
 perms=S_IFDIR|0755;assert(!service_identity(100,&ok));
 perms=S_IFREG|0755;row="0 0 0";assert(!service_identity(100,&ok));
 row=NULL;assert(!service_identity(100,&ok));
 puts("PASS 22 process identity fixtures, UID fields, mode, owner, missing data");
}
'''
P('scratch/idcheck.c').write_text(text)
s.run(['gcc','-Wall','-Wextra','-Werror','-O1','-g','-fsanitize=address,undefined','-o','scratch/idcheck','scratch/idcheck.c'],check=True)
s.run(['scratch/idcheck'],check=True)
raw=P('src/package/root/usr/lib/proxy-guard/passwall-services.uc').read_text()
P('scratch/legacy-dns.uc').write_text('''let scope=true, own=true, extra=false, found=true, helper=false;
let native = {
  processes: function() {
    return [ { base: '/proc/100', start: '22', real: helper ? '/usr/sbin/dnsmasq' : '/usr/bin/xray',
        dns_only: helper, command: '/tmp/etc/passwall/bin/proxy\\x00' + (scope ? '/tmp/etc/passwall/acl/default/global' : '/other') } ];
  },
  sockets: function(port,ep,scope,root) {
    assert(port==15353 && !ep && !scope && root);
    return { tcp:{ '15353': found ? (extra ? ['90','91'] : ['90','90']) : [] }, udp:{} };
  },
  socket_owner:function(id,i) {return own && id=='/proc/100:22' && i=='90';}
};
''' + raw.split('\n',1)[1].replace('export function','function') + '''
let v=services('default');
assert(v.dns && v.tcp && v.udp && v.identities.dns=='/proc/100:22:tcp:90');
own=false;assert(!services('default').dns);own=true;
extra=true;assert(!services('default').dns);extra=false;
found=false;assert(!services('default').dns);found=true;
scope=false;assert(!services('default').dns);scope=true;
helper=true;v=services('default');assert(v.dns && !v.tcp && !v.udp);
print('PASS 6 legacy DNS ownership/ACL fixtures, duplicate inodes and DNS-only restriction\\n');
''')
s.run(['ucode','scratch/legacy-dns.uc'],check=True)
