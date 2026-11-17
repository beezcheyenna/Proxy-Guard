// Keep the requested deadline on curl builds with a synchronous resolver.
let timeout=int(ARGV[0]);
if (timeout<200 || timeout>=2000 || ARGV[1]!='curl') exit(2);
let args=slice(ARGV,1);
args[0]='/usr/bin/curl';
let result=system(args,timeout);
exit(result==-9 ? 28 : result==null ? 1 : result<0 ? 128-result : result);
