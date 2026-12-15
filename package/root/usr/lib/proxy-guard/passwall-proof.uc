// Compare the persisted stock dispatch with the running rules. A stock fw4
// include may update only the literal address in its own WAN return rule.
function dispatch(text, family, second) {
    let out={}, name, first=index(text,'chain ');
    if (first<0) return out;
    // A stock dump can start with thousands of address-set entries. No
    // dispatch header can precede the first literal "chain ". Retain the
    // entire line containing that literal so the anchored grammar is exact.
    let start=rindex(substr(text,0,first),'\n')+1;
    for (let line in split(substr(text,start),'\n')) {
        let head=index(line,'chain ')>=0 && match(line,/^\s*chain (PSW2?_(MANGLE|MANGLE_V6|NAT|RULE|DNS)|mangle_prerouting|dstnat) \{$/);
        if (head) {
            name=head[1];
            if (substr(name,0,3)=='PSW') {
                if ((substr(name,0,5)=='PSW2_')!=!!second) { name=null;continue; }
                if (second) name='PSW_'+substr(name,5);
            }
            out[name]=[];
            continue;
        }
        if (!name) continue;
        if (trim(line)=='}') { name=null;continue; }
        push(out[name],replace(trim(line),/counter packets [0-9]+ bytes [0-9]+/g,'counter'));
    }
    if (family!='dual' && family!='redirect-dual') delete out.PSW_MANGLE_V6;
    if (family!='redirect-dual' && family!='redirect-ipv4') delete out.PSW_NAT;
    return out;
}

function wan_address(line, chain) {
    let v4=chain=='PSW_MANGLE' || chain=='PSW_NAT';
    let m=v4 ? match(line,/^ip daddr ([0-9.]+) counter return comment "WAN_IP_RETURN"$/) :
        chain=='PSW_MANGLE_V6' ? match(line,/^ip6 daddr ([0-9a-fA-F:]+) counter return comment "WAN6_IP_RETURN"$/) : null;
    let value=m && iptoarr(m[1]);
    return value && length(value)==(v4?4:16) ? arrtoip(value) : null;
}

function same_rule(previous,current,name,local_wan) {
    if (previous==current) return true;
    let ip=wan_address(current,name);
    return ip && wan_address(previous,name) && local_wan(name=='PSW_MANGLE_V6'?6:4,ip);
}
function custom_jump(line) {
    return match(line,/(^| )jump PSW_[A-Za-z0-9_]+( comment "[^"]*")?$/);
}
function ordered_dispatch(previous,current,name,local_wan) {
    let matched=0;
    for (let line in current) {
        if (matched<length(previous) && same_rule(previous[matched],line,name,local_wan)) {
            matched++;continue;
        }
        if (!custom_jump(line)) return false;
    }
    return matched==length(previous);
}
export function dispatch_matches(saved, live, family, local_wan, second) {
    let previous=dispatch(saved,family,second), current=dispatch(live,family,second);
    if (index(['ipv4','dual','redirect-ipv4','redirect-dual'],family)<0) return false;
    let required=['dstnat','mangle_prerouting','PSW_RULE','PSW_MANGLE'];
    if (family=='dual' || family=='redirect-dual') push(required,'PSW_MANGLE_V6');
    if (family=='redirect-ipv4' || family=='redirect-dual') push(required,'PSW_NAT');
    // A valid DNS chain may be empty. Both the saved and live dispatch
    // must nevertheless declare it, plus every active action chain.
    if (!('PSW_DNS' in previous) || length(keys(previous))!=length(keys(current))) return false;
    for (let name in required) if (!length(previous[name])) return false;
    for (let name,a in previous) {
        let b=current[name];
        if (!b) return false;
        // Legacy PassWall may have local proxy-only chain jumps inserted after
        // its stock snapshot. Base hooks and PassWall2 chains stay exact; the
        // translator validates every inserted jump and its target chain.
        if (!second && (name=='PSW_MANGLE' || name=='PSW_MANGLE_V6')) {
            if (!ordered_dispatch(a,b,name,local_wan)) return false;
            continue;
        }
        if (length(a)!=length(b)) return false;
        for (let i=0;i<length(a);i++)
            if (!same_rule(a[i],b[i],name,local_wan)) return false;
    }
    return true;
};

// A locally-addressed WAN return cannot be reached on our forwarded path.
// Omit only the exact stock exception so a later WAN reassignment cannot
// leave a cached direct exception for the old address.
export function forward_row(row) {
    let r=row.rule;
    if (!r || r.family!='inet' || r.table!='passwall' || !r.expr || length(r.expr)!=3) return true;
    let v4=(r.chain=='PSW_MANGLE' || r.chain=='PSW_NAT') && r.comment=='WAN_IP_RETURN';
    let v6=r.chain=='PSW_MANGLE_V6' && r.comment=='WAN6_IP_RETURN';
    if (!v4 && !v6) return true;
    let a=r.expr[0].match, p=a && a.left && a.left.payload;
    return !(p && a.op=='==' && p.protocol==(v4?'ip':'ip6') && p.field=='daddr' &&
        type(a.right)=='string' && length(iptoarr(a.right) || [])==(v4?4:16) &&
        ('counter' in r.expr[1]) && ('return' in r.expr[2]));
};

function stable(value) {
    if (type(value)=='array') return map(value, stable);
    if (type(value)!='object') return value;
    let result={};
    for (let k in sort(keys(value))) {
        if (k=='handle') continue;
        result[k]=k=='counter' ? null : stable(value[k]);
    }
    return result;
}

// Record only the permanent private forwarding hooks and their exact scope.
// Split chains and their mirrored sets are maintained by a separate writer.
export function fixed_scope(rows, read_set) {
    let chain={}, rules={forward:[],gate4:[],gate6:[],direct_hold:[],hold_gate4:[],hold_gate6:[],hold4:[],hold6:[]},
        declared={}, scope={};
    for (let item in rows) {
        let c=item.chain, r=item.rule;
        if (item.set && item.set.family=='inet' && item.set.table=='proxy_guard_path') declared[item.set.name]=true;
        if (c && c.family=='inet' && c.table=='proxy_guard_path') {
            if (c.hook && c.name!='forward' && c.name!='direct_hold') die('unexpected private base hook');
            if (c.name in rules) chain[c.name]=stable(c);
        }
        if (r && r.family=='inet' && r.table=='proxy_guard_path' && (r.chain in rules))
            push(rules[r.chain],stable(r));
    }
    let hook=chain.forward, hold=chain.direct_hold;
    if (!hook || hook.hook!='forward' || hook.type!='filter' || hook.prio!=-9 ||
        hook.policy!='accept' || !chain.gate4 || !chain.gate6 ||
        !length(rules.forward) || length(rules.gate4)!=4 || length(rules.gate6)!=4)
        die('incomplete private forwarding scope');
    if (!hold || hold.hook!='prerouting' || hold.type!='filter' || hold.prio!=-160 ||
        hold.policy!='accept' || !chain.hold_gate4 || !chain.hold_gate6 ||
        !chain.hold4 || !chain.hold6 || length(rules.hold_gate4)!=1 ||
        length(rules.hold_gate6)!=1 || length(rules.hold4)!=3 || length(rules.hold6)!=3 ||
        !length(rules.direct_hold) || !declared.direct_hold_ifaces)
        die('incomplete private direct-hold scope');
    for (let name in ['sources4','sources6','local4','local6']) {
        if (!declared[name]) die('missing private address scope');
        let s=read_set(name);
        if (!s || s.family!='inet' || s.table!='proxy_guard_path' || s.name!=name ||
            s.type!=(substr(name,-1)=='4'?'ipv4_addr':'ipv6_addr')) die('missing private address scope');
        let normalized=stable(s);
        normalized.elem=sort(map(normalized.elem || [], value=>sprintf('%J',value)));
        scope[name]=normalized;
    }
    // Chain declaration order can differ when a native table is restored.
    return [chain.forward,chain.gate4,chain.gate6,rules.forward,rules.gate4,rules.gate6,scope,
        chain.direct_hold,chain.hold_gate4,chain.hold_gate6,chain.hold4,chain.hold6,
        rules.direct_hold,rules.hold_gate4,rules.hold_gate6,rules.hold4,rules.hold6];
};

// Linux NETLINK_NETFILTER is protocol 12. Its NFTABLES notification
// group is number 7, bit 6 in /proc/net/netlink's hexadecimal mask.
export function netfilter_subscription(table, owned) {
    if (!table || !owned) return null;
    let rows=split(trim(table),'\n'), cols=split(trim(rows[0]),/\s+/);
    let eth=index(cols,'Eth'), groups=index(cols,'Groups'), inode=index(cols,'Inode'), drops=index(cols,'Drops');
    if (min(eth,groups,inode,drops)<0) return null;
    for (let i=1;i<length(rows);i++) {
        let fields=split(trim(rows[i]),/\s+/), mask=fields[groups], key=fields[inode];
        if (fields[eth]=='12' && key && owned[key] && match(mask||'',/^[0-9A-Fa-f]+$/) &&
            (int(mask,16) & 0x40) && fields[drops]=='0')
            return {protocol:12,groups:mask,inode:key,drops:0};
    }
    return null;
};
