cd /tmp/soak
pkill -x tidal-server; pkill -x tidal-client; sleep 0.5
(cd www && python3 -m http.server 18402 --bind 127.0.0.1 >/dev/null 2>&1 &)
python3 /tmp/rel/udpecho.py >/dev/null 2>&1 &
sed -i 's/18102/18403/' /tmp/rel/udpecho.py
./tidal-server -listen 127.0.0.1:18401 -password pw -selfsigned tidal.local -data-dir /tmp/soak/data -udp-idle 30s -pprof 127.0.0.1:16060 > srv.log 2>&1 &
sleep 1
PIN=$(grep -o 'pin (client -pin): [0-9a-f]*' srv.log | awk '{print $4}')
U="tidal://pw@127.0.0.1:18401?sni=tidal.local&pin=$PIN"
./tidal-client -mode quic -fec-adaptive -server "$U" -socks 127.0.0.1:18411 -pprof 127.0.0.1:16061 > cq.log 2>&1 &
./tidal-client -mode tcp -server "$U" -socks 127.0.0.1:18412 -pprof 127.0.0.1:16062 > ct.log 2>&1 &
sleep 1
python3 soak.py ${1:-300} ${2:-120}
pkill -x tidal-server; pkill -x tidal-client; pkill -f "http.serve[r] 18402"; pkill -f "udpech[o].py"
