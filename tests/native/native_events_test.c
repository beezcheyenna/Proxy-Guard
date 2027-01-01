// SPDX-License-Identifier: MIT
// Exercise the production notification parser without touching a real ruleset.
#include <assert.h>
#include "../../package/src/events.c"

union frame {
    struct nlmsghdr h;
    unsigned char bytes[2048];
};

static struct nlmsghdr *begin(union frame *f, unsigned type)
{
    memset(f, 0, sizeof(*f));
    f->h.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | type;
    f->h.nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    ((struct nfgenmsg *)NLMSG_DATA(&f->h))->nfgen_family = NFPROTO_INET;
    return &f->h;
}

static struct nlattr *attr(union frame *f, unsigned kind, const char *value)
{
    size_t len = value ? strlen(value) + 1 : 0;
    assert(f->h.nlmsg_len + NLA_ALIGN(NLA_HDRLEN + len) <= sizeof(f->bytes));
    struct nlattr *a = (void *)(f->bytes + f->h.nlmsg_len);
    a->nla_type = kind;
    a->nla_len = NLA_HDRLEN + len;
    if (len) memcpy((unsigned char *)a + NLA_HDRLEN, value, len);
    f->h.nlmsg_len += NLA_ALIGN(a->nla_len);
    return a;
}

static void expect(const union frame *f, const char *client, const char *line)
{
    char result[512];
    int n = event_line(&f->h, client, result, sizeof(result));
    if (!line) assert(n < 0);
    else if (!*line) assert(n == 0);
    else {
        assert((size_t)n == strlen(line) && !strcmp(result,line));
        assert(event_line(&f->h, client, result, (size_t)n) < 0);
    }
}

int main(void)
{
    union frame f, other;
    unsigned ops[][3] = {
        {NFT_MSG_NEWTABLE,NFT_MSG_DELTABLE,NFT_MSG_DESTROYTABLE},
        {NFT_MSG_NEWCHAIN,NFT_MSG_DELCHAIN,NFT_MSG_DESTROYCHAIN},
        {NFT_MSG_NEWRULE,NFT_MSG_DELRULE,NFT_MSG_DESTROYRULE},
        {NFT_MSG_NEWSET,NFT_MSG_DELSET,NFT_MSG_DESTROYSET},
        {NFT_MSG_NEWSETELEM,NFT_MSG_DELSETELEM,NFT_MSG_DESTROYSETELEM}
    };
    const char *clients[] = {"passwall","passwall2"};
    const char *names[] = {"table","chain","rule","set","element"};
    const unsigned tbl[] = {NFTA_TABLE_NAME,NFTA_CHAIN_TABLE,NFTA_RULE_TABLE,
                            NFTA_SET_TABLE,NFTA_SET_ELEM_LIST_TABLE};
    const unsigned obj[] = {0,NFTA_CHAIN_NAME,NFTA_RULE_CHAIN,NFTA_SET_NAME,
                            NFTA_SET_ELEM_LIST_SET};
    unsigned trials = 0;
    for (unsigned c=0;c<2;c++) for (unsigned k=0;k<5;k++) {
        for (unsigned op=0;op<3;op++) for (unsigned path=0;path<2;path++) {
            char expected[256];
            const char *table = path ? "proxy_guard_path" : clients[c];
            begin(&f,ops[k][op]);
            if (obj[k]) attr(&f,obj[k],"test_01");
            attr(&f,tbl[k],table);
            if (k==1) attr(&f,NFTA_CHAIN_HOOK|NLA_F_NESTED,NULL);
            snprintf(expected,sizeof(expected),"add %s inet %s%s%s\n",
                     names[k],table,k ? " test_01" : "",k==1 ? " hook changed" : "");
            expect(&f,clients[c],expected);
            expect(&f,clients[1-c],path?expected:"");
            ((struct nfgenmsg *)NLMSG_DATA(&f.h))->nfgen_family=NFPROTO_IPV4;
            expect(&f,clients[c],"");
            trials++;
        }
    }
    assert(trials==60);
    for (unsigned k=3;k<5;k++) for (unsigned op=0;op<3;op++) {
        char expected[160];
        begin(&f,ops[k][op]);
        attr(&f,tbl[k],"proxy_guard_path");
        attr(&f,obj[k],"path_set_26");
        expect(&f,clients[0],"");
        expect(&f,clients[1],"");
        begin(&f,ops[k][op]);
        attr(&f,tbl[k],"passwall");
        attr(&f,obj[k],"path_set_26");
        snprintf(expected,sizeof(expected),"add %s inet passwall path_set_26\n",names[k]);
        expect(&f,clients[0],expected);
        const char *scope[] = {"sources4","sources6","local4","local6","path_set_","path_set_26x"};
        for (unsigned i=0; i<sizeof(scope)/sizeof(scope[0]); i++) {
            begin(&f,ops[k][op]);
            attr(&f,tbl[k],"proxy_guard_path");
            attr(&f,obj[k],scope[i]);
            snprintf(expected,sizeof(expected),"add %s inet proxy_guard_path %s\n",names[k],scope[i]);
            expect(&f,clients[0],expected);
        }
    }
    begin(&f,NFT_MSG_NEWGEN);expect(&f,clients[0],"");
    begin(&f,NFT_MSG_NEWSETELEM);
    attr(&f,NFTA_SET_ELEM_LIST_TABLE,"proxy_guard");
    attr(&f,NFTA_SET_ELEM_LIST_SET,"healthy_ifaces");
    expect(&f,clients[0],"");
    begin(&f,NFT_MSG_DELSET);
    expect(&f,clients[0],"flush ruleset\n");
    attr(&f,NFTA_SET_TABLE,clients[0]);
    expect(&f,clients[0],"add table inet passwall\n");
    attr(&f,NFTA_SET_NAME,"unexpected\nname");
    expect(&f,clients[0],"add table inet passwall\n");
    attr(&f,NFTA_SET_NAME,"duplicate");
    expect(&f,clients[0],NULL);
    begin(&f,NFT_MSG_NEWSET);
    struct nlattr *a=attr(&f,NFTA_SET_TABLE,clients[0]);
    unsigned char *p=(unsigned char *)a+NLA_HDRLEN;
    p[1]=0;
    expect(&f,clients[0],NULL);
    p[1]='a';
    a->nla_len--;
    expect(&f,clients[0],NULL);
    a->nla_len=0;
    expect(&f,clients[0],NULL);
    a->nla_len=65535;
    expect(&f,clients[0],NULL);
    f.h.nlmsg_len=NLMSG_HDRLEN;
    expect(&f,clients[0],NULL);
    begin(&f,NFT_MSG_NEWSET);f.h.nlmsg_flags=NLM_F_DUMP_INTR;
    expect(&f,clients[0],NULL);
    f.h.nlmsg_flags=0;f.h.nlmsg_type=NLMSG_OVERRUN;
    expect(&f,clients[0],NULL);
    f.h.nlmsg_type=NLMSG_ERROR;
    expect(&f,clients[0],NULL);

    begin(&f,NFT_MSG_NEWSET);
    attr(&f,NFTA_SET_TABLE,"passwall");
    attr(&f,NFTA_SET_NAME,"test_01");
    size_t n=f.h.nlmsg_len;
    int pipefd[2];assert(pipe(pipefd)==0);
    for (size_t i=0;i<n;i++) assert(!consume(f.bytes,i,clients[0],pipefd[1]));
    assert(!consume(f.bytes,n,clients[0],-1));
    begin(&other,NFT_MSG_DELTABLE);
    attr(&other,NFTA_TABLE_NAME,"proxy_guard_path");
    memcpy(f.bytes+n,other.bytes,other.h.nlmsg_len);
    assert(consume(f.bytes,n+other.h.nlmsg_len,clients[0],pipefd[1]));
    close(pipefd[1]);
    const char expected[]="add set inet passwall test_01\nadd table inet proxy_guard_path\n";
    char output[256];
    size_t got=0;
    for (;;) {
        ssize_t len=read(pipefd[0],output+got,sizeof(output)-got);
        assert(len>=0);
        if (!len) break;
        got+=(size_t)len;
    }
    close(pipefd[0]);
    assert(got==sizeof(expected)-1 && !memcmp(expected,output,got));
    printf("PASS %u client and path combinations, loss handling and datagram framing\n",trials);
    return 0;
}
