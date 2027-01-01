#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <stdio.h>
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
static bool service_identity(pid_t pid, bool *privileged)
{
    char path[64], status[8192];
    struct stat st;
    snprintf(path,sizeof(path),"/proc/%d/exe",pid);
    if (stat(path,&st) || !S_ISREG(st.st_mode) || st.st_uid ||
        (st.st_mode & (S_IWGRP|S_IWOTH))) return false;
    snprintf(path,sizeof(path),"/proc/%d/status",pid);
    if (pg_read(path,status,sizeof(status))<=0) return false;
    const char *uid=strstr(status,"\nUid:");
    unsigned real,effective,saved,fs;
    if (!uid || sscanf(uid,"\nUid: %u %u %u %u",&real,&effective,&saved,&fs)!=4) return false;
    *privileged=!(real || effective || saved || fs);
    return true;
}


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
