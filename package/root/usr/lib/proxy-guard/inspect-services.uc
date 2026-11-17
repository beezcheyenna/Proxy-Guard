import { services, socks_owner } from './services.uc';
if (ARGV[0]=='socks_owner') {
    let port=match(ARGV[2] || '',/^\d{1,5}$/) ? int(ARGV[2]) : 0;
    print(sprintf('%J\n',port>0 && port<=65535 ? socks_owner(ARGV[1],port) : null));
} else {
    let profile=null;
    if (ARGV[1]) { try { profile=json(ARGV[1]); } catch(e) {} }
    print(sprintf('%J\n',services(ARGV[0] || 'dnsmasq',profile)));
}
