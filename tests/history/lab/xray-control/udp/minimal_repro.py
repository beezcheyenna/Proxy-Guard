#!/usr/bin/env python3
"""Independent blocking client. Run in the offline guest with official Xray on 127.0.0.1:18080."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections, json, select, socket, struct, threading, time, uuid

N = 450
records = []
echo_records = []
stop = threading.Event()
echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
echo.bind(('127.0.0.2', 23456))
echo.settimeout(.2)

def echo_loop():
    while not stop.is_set():
        try:
            data, peer = echo.recvfrom(65535)
        except socket.timeout:
            continue
        echo_records.append({'time_ns':time.time_ns(),'peer':peer,'payload':data.decode()})
        echo.sendto(data,peer)

def read_exact(s,n):
    data=b''
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk:raise RuntimeError('TCP control closed during handshake')
        data+=chunk
    return data

def probe(a,label):
    payload=f'MINIMAL|{a["id"]}|{label}|{uuid.uuid4().hex}'.encode()
    packet=b'\0\0\0\1'+socket.inet_aton('127.0.0.2')+struct.pack('!H',23456)+payload
    start=time.time_ns();a['udp'].sendto(packet,a['bnd'])
    ok=False;reply=None
    try:
        data,peer=a['udp'].recvfrom(65535);reply={'peer':peer,'hex':data.hex()}
        ok=data==packet and peer==a['bnd']
    except socket.timeout:pass
    readable=bool(select.select([a['tcp']],[],[],0)[0])
    eof=readable and a['tcp'].recv(1,socket.MSG_PEEK)==b''
    result={'session':a['id'],'label':label,'sent_ns':start,'finished_ns':time.time_ns(),'ok':ok,'tcp_eof':eof,'udp_source':a['udp'].getsockname(),'bnd':a['bnd'],'payload':payload.decode(),'reply':reply}
    records.append(result);return result

thread=threading.Thread(target=echo_loop,daemon=True);thread.start()
sessions=[]
try:
    for i in range(N):
        udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('127.0.0.1',0));udp.settimeout(1)
        tcp=socket.create_connection(('127.0.0.1',18080),timeout=5)
        tcp.sendall(b'\x05\x01\x00');assert read_exact(tcp,2)==b'\x05\x00'
        tcp.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
        response=read_exact(tcp,10);assert response[:4]==b'\x05\x00\x00\x01'
        a={'id':i,'tcp':tcp,'udp':udp,'tcp_source':tcp.getsockname(),'response_hex':response.hex(),'bnd':(socket.inet_ntoa(response[4:8]),struct.unpack('!H',response[8:])[0]),'closed':False}
        sessions.append(a);probe(a,'prime')
    assert len({a['udp'].getsockname() for a in sessions})==N
    for round_id in range(2):
        for a in sessions:probe(a,'sweep'+str(round_id))
    groups=collections.defaultdict(list)
    for a in sessions:groups[a['bnd']].append(a)
    interventions=[]
    for bnd,group in groups.items():
        if len(group)<2:continue
        before=[probe(a,'before_close_competitor') for a in group]
        bad=[a for a in group if any(r['session']==a['id'] and not r['ok'] for r in before)]
        survivor=bad[0] if bad else group[0]
        for a in group:
            if a is not survivor:a['tcp'].close();a['closed']=True
        time.sleep(.3)
        after=[probe(survivor,'after_close_competitor'+str(i)) for i in range(3)]
        intervention={'bnd':bnd,'survivor':survivor['id'],'before':before,'after':after}
        if any(not result['ok'] for result in after):
            # Rebuild only TCP association; retain the identical client UDP socket.
            intervention['previous_tcp_source']=survivor['tcp_source']
            intervention['previous_response_hex']=survivor['response_hex']
            survivor['tcp'].close()
            tcp=socket.create_connection(('127.0.0.1',18080),timeout=5)
            tcp.sendall(b'\x05\x01\x00');assert read_exact(tcp,2)==b'\x05\x00'
            tcp.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
            response=read_exact(tcp,10);assert response[:4]==b'\x05\x00\x00\x01'
            survivor.update(tcp=tcp,tcp_source=tcp.getsockname(),response_hex=response.hex(),bnd=(socket.inet_ntoa(response[4:8]),struct.unpack('!H',response[8:])[0]))
            intervention['rebuilt_bnd']=survivor['bnd']
            intervention['same_udp_socket_after_rebuild']=[probe(survivor,'rebuilt_association'+str(i)) for i in range(3)]
        interventions.append(intervention)
    output={'count':N,'unique_client_udp_endpoints':N,'duplicate_groups':{str(k):[a['id'] for a in v] for k,v in groups.items() if len(v)>1},'sessions':[{k:v for k,v in a.items() if k not in ['tcp','udp']}|{'udp_source':a['udp'].getsockname()} for a in sessions],'probes':len(records),'failures':sum(not r['ok'] for r in records),'records':records,'echo_records':echo_records,'interventions':interventions}
    print(json.dumps(output,indent=2))
finally:
    for a in sessions:
        a['tcp'].close();a['udp'].close()
    stop.set();thread.join(timeout=1);echo.close()
