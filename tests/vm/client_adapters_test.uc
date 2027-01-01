import { writefile, unlink } from 'fs';
import { dnsmasq_port, native_metadata } from '../../package/root/usr/lib/proxy-guard/clients.uc';
import { tunnel_fdinfo, forwarding_dispatch, tun_route } from '../../package/root/usr/lib/proxy-guard/services.uc';
import { distinct_sockets } from '../../package/root/usr/lib/proxy-guard/passwall-services.uc';
import { parse, consume } from '../../package/root/usr/lib/proxy-guard/passwall-log.uc';
import { step } from '../../package/root/usr/lib/proxy-guard/fast-state.uc';
let count=0;
function check(value,label) { count++; if (!value) die(label); };
check(join(',',sort(distinct_sockets(['6060','6046','6060'])))=='6046,6060',
    'a repeated DNS inode in a busy socket scan cannot create a listener restart');
check(join(',',distinct_sockets(['7290','7290']))=='7290' && !length(distinct_sockets([])),
    'duplicate UDP listener is stable while a missing listener stays missing');
check(join(',',sort(distinct_sockets(['7290','7291'])))=='7290,7291' &&
    join(',',distinct_sockets(['7291']))!='7290','separate listeners and replacement sockets remain distinguishable');
check(dnsmasq_port('port=11400\nserver=127.0.0.1#15353\n')==11400,'PassWall dedicated DNS redirect listener is read');
check(dnsmasq_port('  port = 11401 \n')==11401,'dnsmasq port whitespace');
check(dnsmasq_port('server=127.0.0.1#11400\n')==null,'an upstream DNS target is not a local listening port');
check(dnsmasq_port('#port=11400\n')==null,'commented listener is ignored');
check(dnsmasq_port('port=11400\nport=0\n')==null,'disabled DNS listening does not retain an earlier port');
check(dnsmasq_port('port=65536\n')==null,'invalid DNS listening port rejected');
check(dnsmasq_port('port=11400; touch /tmp/not-run\n')==null,'configuration text is parsed as data');
let wall=1793448000, d=localtime(wall);
let stamp=sprintf('%04d-%02d-%02d %02d:%02d:%02d',d.year,d.mon,d.mday,d.hour,d.min,d.sec);
const cases={
 openclash:[['[Tip] OpenClash Restart...','restart'],['[Info] Step 2: Delete OpenClash Firewall Rules...','rules_removed'],['[Tip] OpenClash Start Successful!','complete'],['[Tip] Firewall Reload Successful!','complete'],['[Error] Core Start Failed, Please Check The Log Infos!','start_failed']],
 nikki:[['[App] Start.','restart'],['[Core] Start.','rules_loading'],['[Proxy] Hijack successful.','complete'],['[Proxy] Hijack failed.','start_failed'],['[App] Exit.','start_failed']],
 homeproxy:[['[DAEMON] Reloading service...','restart'],['[DAEMON] Service stopped.','stopped'],['[DAEMON] sing-box 1.12.3 started.','complete'],['[DAEMON] Error: wrong client configuration detected.','start_failed']]
};
for (let client,caseset in cases) {
 for (let row in caseset) {
  let line=client=='nikki' ? '['+stamp+'] '+row[0] : stamp+' '+row[0];
  let event=parse(line,client);
  check(event && event.kind==row[1],client+': '+row[0]);
  check(event.time==wall,'native timestamp for '+client);
  check(!parse('subscription node: '+line,client),'embedded log must not authorize '+client);
  check(!parse(line+'\x00',client),'control byte is rejected '+client);
 }
 let s={trip:0,pending:false,recent:[]};
 let stop=client=='nikki' ? '['+stamp+'] [App] Start.\n' : stamp+' '+caseset[0][0]+'\n';
 consume(s,stop,wall,100,false,false,client);
 check(s.pending && s.trip==1,'native client lifecycle trips '+client);
 let complete=client=='nikki' ? '['+stamp+'] [Proxy] Hijack successful.\n' :
  stamp+' '+(client=='openclash' ? '[Tip] OpenClash Start Successful!' : '[DAEMON] sing-box 1.12.3 started.')+'\n';
 consume(s,complete,wall+40,140,false,false,client);
 check(s.pending && s.clock_error,'stale completion never releases '+client);
 consume(s,complete,wall,141,false,false,client);
 check(!s.pending,'fresh completion clears the same cycle '+client);
}
check(!parse(stamp+' [Info] sing-box 1.12.3 started.','homeproxy'),'foreign prefix is not HomeProxy completion');
check(!parse(stamp+' [DAEMON] OpenClash Start Successful!','openclash'),'foreign prefix is not OpenClash completion');
check(!parse('['+stamp+'] [Profile] Hijack successful.','nikki'),'subscription/profile output cannot authorize Nikki');
let c={stamp:'test',trigger_any:true,boot_guard:false,log_watch:false,wait_enabled:true,wait_seconds:15,stable_enabled:true,stable_seconds:60,interval:10,probe_freshness:30};
function observation() { return {up:100,wall,generation:'g',tcp:true,udp:null,dns:null,required:{tcp:true,udp:false,dns:false},available:true,identities:{tcp:'one'},probe:99,probe_started:98,probe_ok:true,network_healthy:true}; };
let o=observation(),s=step(c,null,o);
check(s.phase=='normal' && !s.holding,'unconfigured UDP and DNS do not trigger false blocking');
o.up++;o.udp=false;s=step(c,s,o);
check(!s.holding,'a disabled capability stays distinct from a stopped service');
o.up++;o.tcp=false;s=step(c,s,o);
check(s.holding && s.phase=='delay','a required TCP failure blocks');
o=observation();s=step(c,null,o);o=observation();o.up=101;o.identities.tcp='two';s=step(c,s,o);
check(s.holding,'required process generation changes trigger protection');
c.trigger_any=false;o=observation();s=step(c,null,o);o=observation();o.up=101;o.identities.tcp='two';s=step(c,s,o);
check(s.holding,'all-services trigger considers only required services');
c.trigger_any=true;o=observation();o.available=false;s=step(c,null,o);
check(s.holding,'an unavailable adapter cannot claim healthy capabilities');
o=observation();o.required={tcp:false,udp:false,dns:false};s=step(c,null,o);
check(s.holding,'an empty capability set cannot authorize access');
check(tunnel_fdinfo('pos:\t0\nflags:\t0100002\niff:\tnikki\nqueues:\t1\n','nikki'),'native multi-line TUN fdinfo');
check(tunnel_fdinfo('iff:\tpg.tun-0\n','pg.tun-0'),'literal interface punctuation');
check(!tunnel_fdinfo('other_iff:\tnikki\n','nikki'),'unrelated fdinfo key cannot identify a TUN owner');
check(!tunnel_fdinfo('iff:\tnikki-extra\n','nikki'),'TUN owner must match the whole interface name');
check(!tunnel_fdinfo('iff:\tnikki\n','other'),'a different interface is not the selected TUN owner');
let forwarding={client:'passwall',required:{tcp:true,udp:true},checks:{tcp:[{port:1041}],udp:[{port:1041}]}};
function l4(value) { return {match:{op:'==',left:{meta:{key:'l4proto'}},right:value}}; };
function table_rules(chain,expressions) { return {rule:{chain,expr:expressions}}; };
let forward={nftables:[
    {chain:{name:'mangle_prerouting',hook:'prerouting'}}, {chain:{name:'mangle_output',hook:'output'}},
    table_rules('mangle_prerouting',[{jump:{target:'PSW_DIVERT'}}]),
    table_rules('mangle_prerouting',[{jump:{target:'PSW_DNS'}}]),
    table_rules('PSW_DIVERT',[{mangle:{key:{meta:{key:'mark'}},value:1347639089}},{accept:null}]),
    table_rules('PSW_DNS',[{redirect:{port:11400}}]),
    table_rules('mangle_output',[{jump:{target:'PSW_OUTPUT'}}]),
    table_rules('PSW_OUTPUT',[{tproxy:{port:1041}}]),
    table_rules('PSW_MANGLE',[l4('udp'),{tproxy:{port:1041}}]),
    table_rules('PSW_MANGLE',[l4('tcp'),{tproxy:{port:1041}}])
]};
check(!forwarding_dispatch(forward,forwarding),'DNS, diversion and output actions cannot establish LAN forwarding');
push(forward.nftables,table_rules('mangle_prerouting',[l4('tcp'),{jump:{target:'PSW_MANGLE'}}]));
check(!forwarding_dispatch(forward,forwarding),'a TCP-only dispatch does not confirm the required UDP path');
forwarding.required.udp=false;
check(forwarding_dispatch(forward,forwarding),'a configured TCP-only client requires only its data rule');
forwarding.required.udp=true;
push(forward.nftables,table_rules('mangle_prerouting',[l4('udp'),{jump:{target:'PSW_MANGLE'}}]));
check(forwarding_dispatch(forward,forwarding),'connected TCP and UDP actions match running listener ports');
forwarding.checks.udp[0].port=1050;
check(!forwarding_dispatch(forward,forwarding),'an obsolete TCP/UDP listener port cannot confirm recovery');
let lan_nikki={nftables:[{chain:{name:'prerouting_lan',hook:'prerouting'}},
    table_rules('prerouting_lan',[{vmap:{key:{meta:{key:'l4proto'}},data:{set:[
        ['tcp',{jump:{target:'lan_tun'}}], ['udp',{jump:{target:'lan_tun'}}]
    ]}}}]),
    table_rules('lan_tun',[{mangle:{key:{meta:{key:'mark'}},value:{'|':[{'&':[{meta:{key:'mark'}},0xffff00ff]},3584]}}}])
]};
let nikki={client:'nikki',required:{tcp:true,udp:true},checks:{tcp:[{tun:'nikki'}],udp:[{tun:'nikki'}]}};
let rules=[{fwmark:'0xe00',fwmask:'0xff00',table:'101'}];
check(!forwarding_dispatch(lan_nikki,nikki,(mark,device)=>tun_route(mark,device,rules,[{table:'101',dev:'other',dst:'default'}])),
    'a verdict map with the wrong tunnel route stays unverified');
check(forwarding_dispatch(lan_nikki,nikki,(mark,device)=>tun_route(mark,device,rules,[{table:101,dev:'nikki',dst:'default'}])),
    'the Nikki verdict map and live masked policy route confirm both protocols');
check(!tun_route(3584,'nikki',rules,[{table:101,dev:'nikki',dst:'default',type:'blackhole'}]),
    'a blackhole route cannot confirm tunnel service');
let restricted={nftables:[lan_nikki.nftables[0],{set:{name:'lan',type:'ifname',elem:['br-lan']}},
    table_rules('prerouting_lan',[{match:{left:{meta:{key:'iifname'}},op:'==',right:'@lan'}},
        lan_nikki.nftables[1].rule.expr[0]]),lan_nikki.nftables[2]]};
check(forwarding_dispatch(restricted,nikki,()=>true,['br-lan']),'a protected Nikki interface is in the inbound set');
check(!forwarding_dispatch(restricted,nikki,()=>true,['br-lan','guest']),'all protected interfaces must be covered');
restricted.nftables[1].set.elem=['guest'];
check(!forwarding_dispatch(restricted,nikki,()=>true,['br-lan']),'unrelated interface set');
restricted.nftables[1].set.elem=['br-lan'];
splice(restricted.nftables,2,0,table_rules('prerouting_lan',[{return:null}]));
check(!forwarding_dispatch(restricted,nikki,()=>true,['br-lan']),'a prior return shadows dispatch');
lan_nikki.nftables[1].rule.expr[0].vmap.data='@foreign_dispatch';
check(!forwarding_dispatch(lan_nikki,nikki,()=>true),
    'an unverified named verdict map cannot establish the LAN path');
let native_path='/tmp/pg-native-metadata-test.json';
function native_profile() { return {required:{tcp:false,udp:false,dns:false},checks:{tcp:[],udp:[],dns:[]},proxy_ports:[],dns_ports:[]}; };
function native_case(data,kind) {
    writefile(native_path,sprintf('%J',data));
    let p=native_profile(), valid=native_metadata(p,native_path,kind);
    return {p,valid};
};
let row=native_case({server:'10.88.0.2:18444',socks5:{listen:'127.0.0.1:1070'},tcpTProxy:{listen:'0.0.0.0:1041'},udpTProxy:{listen:'0.0.0.0:1041'}},'hysteria2');
check(row.valid && row.p.socks_port==1070,'Hysteria native SOCKS listener is discovered');
check(row.p.required.tcp && row.p.required.udp && !row.p.required.dns,'Hysteria configured capabilities are read without inventing DNS');
check(row.p.checks.tcp[0].port==1041 && row.p.checks.udp[0].port==1041,'Hysteria transparent TCP and UDP listeners are checked');
check(index(row.p.proxy_ports,18444)<0,'Hysteria remote server port is never protected as a local listener');
row=native_case({socks5:{listen:'[::1]:1077',username:'user',password:'fixture'},tcpRedirect:{listen:':1042'}},'hysteria2');
check(row.valid && row.p.socks_port==1077 && row.p._auth_required,'IPv6 and native SOCKS credentials are retained privately');
check(!row.p.required.udp,'Hysteria TCP-only setup does not invent a UDP listener');
row=native_case({locals:[{protocol:'redir',local_port:1043,mode:'tcp_and_udp'},{local_port:1071,mode:'tcp_and_udp'},{protocol:'http',local_port:1082}],server_port:18445},'ss-rust');
check(row.valid && row.p.socks_port==1071,'Shadowsocks Rust default SOCKS protocol is discovered without an explicit protocol field');
check(row.p.required.tcp && row.p.required.udp && row.p.checks.udp[0].port==1043,'Shadowsocks Rust redirection mode covers both protocols');
check(index(row.p.proxy_ports,18445)<0 && index(row.p.proxy_ports,1082)>=0,'SS remote port stays separate from native local HTTP');
row=native_case({listen:['redir://0.0.0.0:1044','socks://127.0.0.1:1072'],proxy:'https://fixture@10.88.0.2:18443'},'naiveproxy');
check(row.valid && row.p.socks_port==1072 && row.p.required.tcp,'Naive native redirection and SOCKS listeners are discovered');
check(!row.p.required.udp && !row.p.required.dns,'Naive does not claim unsupported UDP forwarding');
check(index(row.p.proxy_ports,18443)<0,'Naive upstream proxy port is not a local interception port');
row=native_case({socks5:{listen:'127.0.0.1:1070'},tcpTProxy:{listen:'malformed'}},'hysteria2');
check(!row.valid && row.p.native_invalid,'invalid transparent listener cannot fall back to a healthy SOCKS claim');
row=native_case({listen:'socks://127.0.0.1:1070; command'},'naiveproxy');
check(!row.valid,'native listener values are parsed as data with exact ports');
row=native_case({inbounds:[]},'naiveproxy');
check(!row.valid && !row.p.native_invalid,'unrelated JSON cannot invalidate another native config');
row=native_case({locals:[{protocol:'redir',local_port:1044,mode:'unknown'}]},'ss-rust');
check(!row.valid && row.p.native_invalid,'unknown SS Rust mode is rejected');
unlink(native_path);

print(sprintf('PASS %d native multi-client parser and state assertions\n',count));
