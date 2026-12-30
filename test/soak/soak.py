import socket, struct, threading, time, random, urllib.request, os, sys, json
SOCKS = [18411, 18412]          # quic client, tcp client
HTTP = ('127.0.0.1', 18402); UDPE = ('127.0.0.1', 18403)
PP = {'server': 16060, 'cq': 16061, 'ct': 16062}
LOAD = int(sys.argv[1]); IDLE = int(sys.argv[2])
stats = {'tcp_ok':0,'tcp_err':0,'abort':0,'udp_ok':0,'udp_err':0,'big':0}
lock = threading.Lock()
def inc(k):
    with lock: stats[k]+=1
def socks_connect(port, host, dport, cmd=1):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(b'\x05\x01\x00'); s.recv(2)
    s.sendall(b'\x05'+bytes([cmd])+b'\x00\x01'+socket.inet_aton(host)+struct.pack('>H', dport))
    r = b''
    while len(r) < 10:
        d = s.recv(10-len(r))
        if not d: raise IOError('eof')
        r += d
    if r[1] != 0: raise IOError('socks fail %d' % r[1])
    return s, r
def http_get(port, path, abort=False):
    s,_ = socks_connect(port, *HTTP)
    s.sendall(f'GET {path} HTTP/1.0\r\nHost: x\r\n\r\n'.encode())
    n = 0
    while True:
        d = s.recv(65536)
        if not d: break
        n += len(d)
        if abort and n > 1_000_000:
            s.close(); return -1
    s.close(); return n
def udp_assoc(port):
    c,_ = socks_connect(port, '0.0.0.0', 0, cmd=3)
    # bound port from reply
    c2 = c
    r = None
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
    # reply already consumed in socks_connect; re-derive port
    return c, u
def worker(stop):
    while not stop.is_set():
        port = random.choice(SOCKS)
        x = random.random()
        try:
            if x < 0.55:
                http_get(port, '/small'); inc('tcp_ok')
            elif x < 0.65:
                http_get(port, '/f10', abort=True); inc('abort')
            elif x < 0.68:
                if http_get(port, '/f10') >= 10_000_000: inc('big')
            else:
                c, r = socks_connect(port, '0.0.0.0', 0, cmd=3)
                bport = struct.unpack('>H', r[8:10])[0]
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
                hdr = b'\x00\x00\x00\x01'+socket.inet_aton(UDPE[0])+struct.pack('>H', UDPE[1])
                got = 0
                for i in range(20):
                    u.sendto(hdr+os.urandom(200), ('127.0.0.1', bport))
                for i in range(20):
                    try: u.recv(2048); got += 1
                    except socket.timeout: break
                u.close()
                if random.random() < 0.5: c.close()   # half the time leave it to idle timeout? no: close control (client must clean up)
                else: c.close()
                inc('udp_ok' if got >= 18 else 'udp_err')
        except Exception as e:
            inc('tcp_err')
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def gor(port):
    try:
        t = opener.open(f'http://127.0.0.1:{port}/debug/pprof/goroutine?debug=1', timeout=5).read().decode()
        return int(t.split('total ')[1].split()[0])
    except Exception as e:
        return -1
def heap(port):
    try:
        t = opener.open(f'http://127.0.0.1:{port}/debug/pprof/heap?debug=1', timeout=5).read().decode()
        for line in t.splitlines():
            if line.startswith('# HeapInuse'): return int(line.split('=')[1])//1024
    except Exception: pass
    return -1
def rss(name):
    pid = os.popen(f'pgrep -x {name}').read().split()
    out = {}
    for p in pid:
        try:
            for l in open(f'/proc/{p}/status'):
                if l.startswith('VmRSS'): out[p] = int(l.split()[1])
        except Exception: pass
    return out
def sample(tag):
    row = {'t': tag}
    for k, p in PP.items(): row[k] = (gor(p), heap(p))
    row['rss'] = {**rss('tidal-server'), **rss('tidal-client')}
    print(json.dumps(row), json.dumps(stats), flush=True)
http_get_ok = None
for k, p in PP.items(): print(k, 'baseline goroutines', gor(p))
sample('base')
stop = threading.Event()
ths = [threading.Thread(target=worker, args=(stop,), daemon=True) for _ in range(32)]
[t.start() for t in ths]
t0 = time.time()
while time.time()-t0 < LOAD:
    time.sleep(20); sample(f'load+{int(time.time()-t0)}s')
stop.set(); [t.join(timeout=15) for t in ths]
t1 = time.time()
while time.time()-t1 < IDLE:
    time.sleep(15); sample(f'idle+{int(time.time()-t1)}s')
