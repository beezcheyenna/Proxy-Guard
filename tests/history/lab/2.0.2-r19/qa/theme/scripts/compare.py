if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,hashlib,csv,struct,zlib,re,collections
base=P('output/playwright')
# r8/r16 LuCI default colors on the lab's two firmwares.
palette={'is24': ('rgb(17, 205, 239)', 'rgb(255, 255, 255)'), 'ow24': ('rgb(245, 245, 245)', 'rgb(64, 64, 64)')}
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def log(job,fw):
    return [json.loads(x) for x in (base/job/fw/'ui.jsonl').read_text().splitlines()]
def load(job,fw):
    return {k['id'][9:]:k['value'] for k in log(job,fw) if k['id'].startswith('geometry.')}
def lum(c):
    parts=[int(v)/255 for v in re.findall(r'[0-9]+',c)]
    assert len(parts)==3
    return sum((x/12.92 if x<=0.04045 else ((x+.055)/1.055)**2.4)*w for w,x in zip([.2126,.7152,.0722],parts))
def contrast(a,b):
    x,y=sorted((lum(a),lum(b)))
    return round((y+.05)/(x+.05),2)
def png(f):
    b=f.read_bytes()
    assert b[:8]==b'\x89PNG\r\n\x1a\n'
    w,h,depth,typ,comp,flt,inter=struct.unpack('>IIBBBBB',b[16:29])
    assert typ in (2,6) and depth==8 and inter==0
    pos=8; data=b''
    while pos<len(b):
        n,key=struct.unpack('>I4s',b[pos:pos+8])
        if key==b'IDAT':data+=b[pos+8:pos+8+n]
        pos+=n+12
    raw=zlib.decompress(data)
    stride=3 if typ==2 else 4
    assert len(raw)==(w*stride+1)*h
    left=bytes(24*stride)
    for i in range(13):
        ix=i*(w*stride+1)
        kind=raw[ix];row=bytearray(raw[ix+1:ix+1+len(left)])
        for j,byte in enumerate(row):
            a=row[j-stride] if j>=stride else 0;b=left[j];c=left[j-stride] if j>=stride else 0
            if kind==4:
                p=a+b-c
                opt=min((a,b,c),key=lambda x:abs(x-p))
            else:opt=(0,a,b,(a+b)//2)[kind]
            row[j]=(byte+opt)&255
        left=row
    return (w,h),'rgb(%d, %d, %d)'%tuple(left[8*stride:8*stride+3])
def geo(m):
    box=m['panel']
    return dict(size=box['rect'][2:],shape=box['style'],font=box['font'],heading=m['heading']['rect'][2:],headingFont=m['heading']['font'],total=m['total'],grid=[[f[:6] for f in r] for r in m['fields']],rows=[r[2:] for r in m['rows']],labels=m['labels'],lines=m['rules'],tools=m['tools'],tabs=m['tabs'])
review=[];out=[];counts=collections.Counter();same=collections.Counter()
def check(k,v,condition):
    if not condition:review.append((k,v))
summary={};initial=[]
for fw in ('is24','ow24'):
    a,b=load('baseline',fw),load('candidate',fw)
    assert len(a)==len(b)==63 and a.keys()==b.keys(),(fw,len(a),len(b))
    for job in ['baseline','candidate','live','touch']:
        logs=log(job,fw)
        issues=[]
        for x in logs:
            if x.get('result')!='review' and x['id'] not in ('error.capture','js-error','exception','http') and not x['id'].startswith(('skip-private-','miss-','hidden-')):continue
            landed=min(z['t'] for z in logs if z['id']=='land-zh-CN' and z.get('device')==x.get('device'))
            if x['t']<landed and x.get('detail')=='/cgi-bin/luci/' and ((x['id']=='http' and x['value']==403) or (fw=='ow24' and x['id']=='js-error' and str(x['value']).startswith('RPC call to uci/get failed with error -32002: Access denied'))):
                initial.append((fw,job,x.get('device'),x['t'],x['id'],str(x['value']).splitlines()[0]))
            else:issues.append((x['id'],str(x['value'])[:115]))
        check(fw+' '+job+' browser errors',issues,not issues)
        check(fw+' '+job+' complete','missing',len([k for k in logs if k['id']=='complete' and k['value']])==(1 if job=='touch' else 2))
    for stem,y in sorted(b.items()):
        x=a[stem];k=fw+' '+stem
        tag=y['state'].split()[-1];counts[tag]+=1
        check(k,'state',x['state']==y['state'] and tag in ('notice','warning','danger'))
        check(k,'overflow or clipping',not y['overflow'] and not y['bad'] and y['cols']==1)
        check(k,'rules',all(z=='1px' for z in y['rules']))
        diff=[n for n,v in geo(x).items() if v!=geo(y)[n]]
        check(k,'geometry '+','.join(diff),not diff)
        img=stem+('-status' if stem.startswith('disabled-') else '')+'.png'
        before,after=[base/d/fw/img for d in ('baseline','candidate')]
        size,bg=png(after)
        check(k,'screen dimensions',png(before)[0]==size)
        check(k,'image color '+bg,bg==y['panel']['bg'])
        if sha(before)==sha(after):same[tag]+=1
        if tag=='notice':
            check(k,'normal palette',(bg,y['panel']['color'])==palette[fw])
        else:
            check(k,'warning/error palette',all(y['panel'][n]==x['panel'][n] for n in ('bg','color','style','edge','right')) and y['ruleColors']==x['ruleColors'] and x['heading']['color']==y['heading']['color'] and all([v[-1] for v in r]==[v[-1] for v in r2] for r,r2 in zip(x['fields'],y['fields'])))
        check(k,'text color',all(z[-1]==y['panel']['color'] for r in y['fields'] for z in r) and y['heading']['color']==y['panel']['color'])
        out.append([fw,stem,tag,x['panel']['bg'],x['panel']['color'],bg,y['panel']['color'],contrast(bg,y['panel']['color']),len(y['labels']),len(y['bad']),y['overflow'],','.join(diff),sha(before)==sha(after)])
    raw=load('live',fw)
    assert len(raw)==3
    for stem,m in raw.items():
        size,fill=png(base/'live'/fw/(stem+'-status.png'))
        print(fw,stem,m['state'],size,fill,m['panel']['color'])
        check(fw+' '+stem,'monitor',m['state'].endswith('notice') and (fill,m['panel']['color'])==palette[fw] and not m['bad'] and not m['overflow'])
    summary[fw]={}
    for job in ['baseline','candidate','live','touch']:
        summary[fw][job]=len(list((base/job/fw).glob('*.png')))
    print(fw,summary[fw])
with P('checks/colors.tsv').open('w') as f:
    w=csv.writer(f,delimiter='\t')
    w.writerow(('firmware','sample','class','old_bg','old_text','background','text','contrast','rows','clipped','overflow','geometry_changes','identical_png'));w.writerows(out)
print('counts',counts,'pixel file identical',same,'review',len(review))
for j in review[:20]: print(str(j)[:208])
P('checks/ui.json').write_text(json.dumps(dict(checks=len(out),classes=counts,identical_png=same,shots=summary,review=review),ensure_ascii=False,indent=2)+'\n')
P('checks/luci-login.json').write_text(json.dumps(initial,indent=1)+'\n')
if review:sys.exit(1)
