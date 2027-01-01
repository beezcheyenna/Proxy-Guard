#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
date -u
python3 -B analyse.py >logs/current-check || tail -2 logs/current-check
python3 -B detail.py >logs/current-details || tail -2 logs/current-details
python3 -B - <<'PY'
from analyse import *
def get(name):
 with open('report/'+name+'.tsv',encoding='utf-8-sig') as f:return list(csv.reader(f,delimiter='\t'))[1:]
print('network',Counter(t[-3]for t in get('matrix')),'arm',Counter(t[-2]for t in get('arm')))
print('others',[(t[0],t[5],t[8][:50])for t in get('other')if (t[5]!='executed' or t[7]!='0') and t[0] not in ['extra-shadow','extra-protocols','ssretry','feature-01','feature-07']])
print('UI',len(get('ui')),[(t[0],t[6],t[8],t[11][:39])for t in get('ui')if (t[8]!='0'or t[6]!='True')and not t[0].startswith(('guide6-','cycle-','switch-','wizard-form-'))])
print('done',[(t,len(show(P('logs')/t).splitlines())) for t in ('other.queue','feature.queue','pair.queue','extra.queue','latestui','moreui','notice-results','additional')])
print('live',[(t[0],t[7])for t in get('runs')if t[6]=='in-progress'])
PY
tail -n2 logs/netdone
tail -n1 logs/arm
df -h /data|tail -1
