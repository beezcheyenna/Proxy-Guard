// Translate authoritative stock renderings of NAT and TPROXY into a read-only decision:
// an original packet reaching FORWARD may pass only at a native direct verdict.
// Source rules and sets are never submitted back to PassWall.
// Remove an earlier decision only if a provably broader identical one follows,
// with no opposite decision in between. This avoids materializing country or
// DNS lists that make no difference to the configured global policy.
function simplify(rules) {
    if (length(rules)>256) return rules;
    // Rule order and the first opposite verdict remain decisive. Encode
    // each match once instead of rebuilding identical JSON in every pair.
    let comparisons=map(rules,rule=>{
        let expr=rule.expr, terms={};
        for (let e in expr) if (e.match) terms[sprintf('%J',e.match)]=true;
        return {decision:sprintf('%J',expr[length(expr)-1]),terms};
    }), keep=[];
    for (let i=0;i<length(rules);i++) {
        let cur=comparisons[i], redundant=false;
        for (let j=i+1;j<length(rules);j++) {
            let later=comparisons[j];
            if (later.decision!=cur.decision) break;
            let covers=true;
            for (let k,_ in later.terms) if (!cur.terms[k]) { covers=false;break; }
            if (covers) { redundant=true;break; }
        }
        if (!redundant) push(keep,rules[i]);
    }
    return keep;
}
function comparison(rule) {
    let expr=filter(rule.expr || [],e=>!('counter' in e));
    return length(expr)==2 && expr[0].match && expr[0].match.op=='==' ? expr[0].match : null;
}
function v4_transport(match, transport) {
    let p=match && match.left && match.left.payload;
    return p && p.protocol=='ip' && p.field=='protocol' &&
        index(transport=='tcp'?['tcp',6]:['udp',17],match.right)>=0;
}
function meta_values(match, key, supported) {
    if (!match || !match.left || !match.left.meta || match.left.meta.key!=key) return false;
    let values=type(match.right)=='object' ? match.right.set : [match.right];
    if (type(values)!='array' || !length(values)) return false;
    for (let v in values) if (index(supported,v)<0) return false;
    return true;
}
// Stock REDIRECT dispatch is protocol-specific. The DNS hook runs before TCP
// enters the NAT chain. Only IPv4 UDP enters the IPv4 mangle chain. Verify the
// selectors before giving each transport its own independent decision chain.
function verify_redirect_hooks(rules, dual) {
    let dns=false, nat=false, udp=false, v6=false;
    for (let rule in rules.dstnat || []) {
        let expr=rule.expr || [], last=expr[length(expr)-1], jump=last && last.jump && last.jump.target;
        if (jump=='PSW_DNS' && !nat) { dns=true;continue; }
        let m=comparison(rule);
        if (jump=='PSW_NAT' && dns && !nat && v4_transport(m,'tcp')) { nat=true;continue; }
        if (jump=='PSW_ICMP_REDIRECT' && meta_values(m,'l4proto',['icmp','ipv6-icmp','icmpv6',1,58])) continue;
        die('unsupported PassWall REDIRECT NAT dispatch');
    }
    for (let rule in rules.mangle_prerouting || []) {
        let expr=filter(rule.expr || [],e=>!('counter' in e));
        let last=expr[length(expr)-1], jump=last && last.jump && last.jump.target;
        if (jump=='PSW_DIVERT' && length(expr)==1) continue;
        let m=comparison(rule);
        if (jump=='PSW_MANGLE' && !udp && v4_transport(m,'udp')) { udp=true;continue; }
        if (jump=='PSW_MANGLE_V6' && !v6 && meta_values(m,'nfproto',['ipv6',10])) { v6=true;continue; }
        die('unsupported PassWall REDIRECT mangle dispatch');
    }
    if (!nat || !udp || (dual && !v6)) die('incomplete PassWall REDIRECT dispatch');
}
let stock_passwall_chains=['dstnat','mangle_prerouting','mangle_output','nat_output','PSW_DIVERT','PSW_DNS','PSW_RULE','PSW_MANGLE','PSW_OUTPUT_MANGLE','PSW_MANGLE_V6','PSW_OUTPUT_MANGLE_V6','PSW_NAT','PSW_ICMP_REDIRECT','PSW2_DNS','PSW2_RULE','PSW2_MANGLE','PSW2_MANGLE_V6','PSW2_NAT'];

// A local PassWall hook may insert a jump to a PSW_* helper chain. Inline it
// only when the chain is defined, acyclic, and can add proxy verdicts only.
function find_custom_jump(expr,chains) {
    for (let i=0;i<length(expr);i++) {
        let e=expr[i];
        if (!(e.jump && e.jump.target)) continue;
        let target=e.jump.target;
        if (match(target,/^PSW_[A-Za-z0-9_]+$/) && index(stock_passwall_chains,target)<0) {
            if (!chains[target]) die('missing custom PassWall chain');
            return {target,index:i};
        }
        return null;
    }
    return null;
}
function custom_rule_safe(expr) {
    let verdict=false, proxy_accept=false;
    for (let e in expr) {
        if ('counter' in e) continue;
        if (verdict) {
            if (proxy_accept && 'accept' in e) { proxy_accept=false;continue; }
            die('unexpected expression after custom PassWall verdict');
        }
        if (e.match) continue;
        if (e.jump && e.jump.target=='PSW_RULE') { verdict=true;continue; }
        if ('drop' in e || 'reject' in e) { verdict=true;continue; }
        if (e.tproxy || e.redirect) { verdict=true;proxy_accept=true;continue; }
        if ('return' in e || 'accept' in e) die('custom PassWall direct verdict is not supported');
        die('unrecognized custom PassWall action');
    }
}
function flatten_target(rules,chains,target,prefix,stack,depth,out) {
    if (stack[target] || depth>8) die('cyclic custom PassWall chain');
    let next_stack={};
    for (let name in stack) next_stack[name]=true;
    next_stack[target]=true;
    for (let rule in rules[target] || []) {
        let expr=rule.expr || [];
        let jump=find_custom_jump(expr,chains);
        if (jump) {
            for (let i=0;i<length(expr);i++) {
                if (i==jump.index || 'counter' in expr[i]) continue;
                if (i>jump.index || !('match' in expr[i])) die('unsupported custom PassWall jump');
            }
            let nested=[];
            for (let m in prefix) push(nested,m);
            for (let i=0;i<jump.index;i++) if ('match' in expr[i]) push(nested,expr[i]);
            flatten_target(rules,chains,jump.target,nested,next_stack,depth+1,out);
            continue;
        }
        custom_rule_safe(expr);
        let combined=[];
        for (let m in prefix) push(combined,m);
        for (let e in expr) if (!('counter' in e)) push(combined,e);
        push(out,{family:'inet',table:'passwall',chain:target,expr:combined});
    }
}
function flatten_chain(rules,chains,chain) {
    let out=[];
    for (let rule in rules[chain] || []) {
        let expr=rule.expr || [];
        let jump=find_custom_jump(expr,chains);
        if (!jump) { push(out,rule);continue; }
        for (let i=0;i<length(expr);i++) {
            if (i==jump.index || 'counter' in expr[i]) continue;
            if (i>jump.index || !('match' in expr[i])) die('unsupported custom PassWall jump');
        }
        let prefix=[];
        for (let i=0;i<jump.index;i++) if ('match' in expr[i]) push(prefix,expr[i]);
        flatten_target(rules,chains,jump.target,prefix,{},0,out);
    }
    return out;
}

export function translate(rows, families, method) {
    if (method!=null && method!='tproxy' && method!='redirect') die('unsupported PassWall transfer method');
    let redirect=method=='redirect';
    let chains={}, rules={}, sets={}, used={};
    for (let row in rows) {
        let obj=row.chain || row.rule || row.set;
        if (!obj || obj.family!='inet' || obj.table!='passwall') continue;
        if (row.chain) chains[obj.name]=obj;
        if (row.set) sets[obj.name]=obj;
        if (row.rule) { if (!rules[obj.chain]) rules[obj.chain]=[]; push(rules[obj.chain],obj); }
    }
    let hook=chains.mangle_prerouting;
    if (!hook || hook.hook!='prerouting' || hook.type!='filter' || hook.policy!='accept') die('unsupported PassWall ingress');
    let out={}, aliases={}, next=0;
    let dns_root=chains.dstnat;
    if (!dns_root || dns_root.type!='nat' || dns_root.hook!='prerouting' || dns_root.policy!='accept' || !chains.PSW_DNS)
        die('missing PassWall DNS dispatch');
    let selected=['dstnat','PSW_DNS','PSW_MANGLE','PSW_MANGLE_V6'];
    if (redirect) {
        verify_redirect_hooks(rules,index(families,6)>=0);
        push(selected,'PSW_NAT');
    }
    for (let chain in selected) {
        let nat=chain=='PSW_NAT', f=nat || chain=='PSW_MANGLE'?4:chain=='PSW_MANGLE_V6'?6:0;
        if (f && index(families,f)<0) continue;
        let dns_entry=chain=='dstnat', dst=f?'split'+f:dns_entry?'dns_split':'dns_rules';
        if (nat) dst='redirect4';
        else if (redirect && f==4) dst='mangle4';
        let entered=false;
        for (let rule in rules.mangle_prerouting || [])
            for (let e in rule.expr || []) if (e.jump && e.jump.target==chain) entered=true;
        if (f && !nat && (!entered || !length(rules[chain]) || !length(rules.PSW_RULE))) die('missing PassWall family dispatch');
        let translated=[], has_proxy=false, dns_entered=false;
        for (let rule in flatten_chain(rules,chains,chain)) {
            // This verified stock jump is emitted in split4 after the DNS
            // decisions, so a NAT return cannot grant anything to UDP.
            let tail=rule.expr[length(rule.expr)-1];
            if (redirect && dns_entry && tail && tail.jump && tail.jump.target=='PSW_NAT') continue;
            let expr=[], verdict=null, accept_after_proxy=false;
            for (let e in rule.expr) {
                if ('counter' in e) continue;
                if (verdict!=null) {
                    if (accept_after_proxy && 'accept' in e) { accept_after_proxy=false;continue; }
                    die('unexpected expression after verdict');
                }
                if (e.match) {
                    let m=e.match, left=m.left;
                    // Stock 26.11 exempts established connections' reply direction.
                    // The original hook must observe conntrack, as our forward hook does.
                    let target_hook=nat?dns_root:hook;
                    let tracked_reply=f && left && type(left.ct)=='object' && length(keys(left.ct))==1 &&
                        left.ct.key=='direction' && m.op=='==' && m.right=='reply' &&
                        type(target_hook.prio)=='int' && target_hook.prio>-200;
                    if (!(tracked_reply || left && (left.meta && index(['mark','nfproto','l4proto','iif','iifname'],left.meta.key)>=0 ||
                        left.payload && index(['ip','ip6','tcp','udp','th','ether'],left.payload.protocol)>=0 &&
                        index(['protocol','saddr','daddr','dport','sport','nexthdr'],left.payload.field)>=0)))
                        die('unsupported PassWall selector');
                    push(expr,{match:{op:m.op,left:m.left,right:m.right}});
                } else if (dns_entry && e.jump && e.jump.target=='PSW_DNS') {
                    // Keep the hook's source and destination tests on its jump.
                    // A return from the DNS subchain resumes at the next hook rule.
                    verdict='dns_jump'; dns_entered=true;
                } else if (dns_entry && e.jump && e.jump.target=='PSW_ICMP_REDIRECT') {
                    // The stock hook selects ICMP here. A forwarded packet that
                    // did match an additional redirect must stay denied.
                    verdict='drop';
                } else if ('return' in e || 'accept' in e) verdict=f?'accept':'return';
                else if ('drop' in e || 'reject' in e) verdict='drop';
                else if ((!nat && e.tproxy) || e.redirect || f && !nat && e.jump && e.jump.target=='PSW_RULE') {
                    verdict='drop';
                    accept_after_proxy=!!(e.tproxy || e.redirect);
                    if (nat ? e.redirect : e.tproxy) has_proxy=true;
                } else die('unrecognized PassWall action');
            }
            if (!verdict) die('missing PassWall verdict');
            for (let part in expr) {
                let m=part.match, right=m.right;
                if (type(right)!='string' || substr(right,0,1)!='@') continue;
                let original=substr(right,1), source=sets[original];
                if (!match(original,/^[A-Za-z_][A-Za-z0-9_]{0,200}$/) || !source ||
                    index(['ipv4_addr','ipv6_addr','ether_addr','inet_service'],source.type)<0 ||
                    index(['==','in','!='],m.op)<0) die('unsupported PassWall set');
                // Entering the DNS subchain can only add a denial. Keep its
                // positive set members conservatively when a source TTL is unknown.
                let permits=verdict=='accept' || verdict=='return';
                let grants=permits!=(m.op=='!='), key=original+':'+grants;
                if (!aliases[key]) {
                    let name='path_set_'+(++next);
                    aliases[key]=name; used[name]={original,grants,source};
                }
                m.right='@'+aliases[key];
            }
            let action=verdict=='dns_jump'?{jump:{target:'dns_rules'}}:
                verdict=='drop'?{drop:null}:verdict=='return'?{return:null}:{accept:null};
            push(expr,{counter:null},action);
            push(translated,{family:'inet',table:'proxy_guard_path',chain:dst,expr});
        }
        if (dns_entry && !dns_entered) die('missing PassWall DNS jump');
        if (f && !has_proxy) die(nat?'missing PassWall TCP REDIRECT target':'missing PassWall TPROXY target');
        // A complete stock chain returning to its base hook selected direct.
        if (f) push(translated,{family:'inet',table:'proxy_guard_path',chain:dst,expr:[{counter:null},{accept:null}]});
        out[dst]=simplify(translated);
    }
    if (redirect) {
        out.split4=[];
        for (let transport in ['tcp','udp']) {
            let match={op:'==',left:{payload:{protocol:'ip',field:'protocol'}},right:transport};
            push(out.split4,{family:'inet',table:'proxy_guard_path',chain:'split4',
                expr:[{match},{counter:null},{jump:{target:transport=='tcp'?'redirect4':'mangle4'}}]});
        }
    }
    let relevant={};
    for (let chain,list in out) for (let r in list) for (let e in r.expr)
        if (e.match && type(e.match.right)=='string' && substr(e.match.right,0,1)=='@') {
            let key=substr(e.match.right,1); relevant[key]=used[key];
        }
    return {rules:out,sets:relevant};
};

export function elements(set,age,grants) {
    let result=[];
    for (let item in set.elem || []) {
        if (type(item)=='object' && item.elem) {
            let e=item.elem;
            if (e.expires!=null || e.timeout!=null) {
                // Positive expiry is rounded down by nft's JSON API. Never extend it.
                if (!grants) push(result,e.val);
                else if (e.expires!=null) {
                    let ttl=int(e.expires)-age;
                    if (ttl>0) push(result,{elem:{val:e.val,timeout:ttl}});
                }
            } else push(result,e.val);
        } else push(result,item);
    }
    return result;
};
