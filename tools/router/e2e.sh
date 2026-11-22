#!/bin/sh
# The gateway end to end: a "television" in a network namespace behind the VM,
# the service as the network's gateway, Xray on the Mac. Run with sudo.
R=/Users/tim/.cache/bwlx/router
D=/tmp/gw; rm -rf $D; mkdir -p $D/cfg; cp $R/blackwall-service-gw $D/svc; cp $R/gw-config.json $D/cfg/config.json
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; }
cleanup() {
  [ -n "$SP" ] && kill $SP 2>/dev/null; sleep 0.5
  $D/svc --release-router 2>/dev/null
  nft delete table inet gwtest 2>/dev/null
  ip netns del tv 2>/dev/null; ip link del lan0 2>/dev/null
}
trap cleanup EXIT
cleanup 2>/dev/null
modprobe nft_tproxy 2>/dev/null; modprobe nft_socket 2>/dev/null; modprobe nft_fib_inet 2>/dev/null
ip netns add tv
ip link add lan0 type veth peer name tv0
ip link set tv0 netns tv
ip addr add 10.77.0.1/24 dev lan0; ip link set lan0 up
ip netns exec tv ip addr add 10.77.0.2/24 dev tv0
ip netns exec tv ip link set tv0 up; ip netns exec tv ip link set lo up
ip netns exec tv ip route add default via 10.77.0.1
sysctl -qw net.ipv4.ip_forward=1
nft -f - <<N
table inet gwtest {
  chain post {
    type nat hook postrouting priority srcnat;
    ip saddr 10.77.0.0/24 oifname != "lan0" masquerade
  }
}
N
MAC=$(ip netns exec tv cat /sys/class/net/tv0/address)
TV="ip netns exec tv"
start() { $D/svc --config $D/cfg --router lan0 --dns 192.168.5.2 > $D/svc.log 2>&1 & SP=$!; sleep 1.5; }
reload() { python3 - "$@" <<'P'
import json,sys,socket
d='/tmp/gw/cfg'; c=json.load(open(d+'/config.json'))
exec(sys.argv[1])
json.dump(c,open(d+'/config.json','w'))
s=socket.socket(socket.AF_UNIX); s.connect(d+'/service.sock'); s.sendall(b'{"cmd":"reload"}\n'); s.recv(4096)
P
sleep 0.7; }
status() { python3 - <<'P'
import socket
s=socket.socket(socket.AF_UNIX); s.connect('/tmp/gw/cfg/service.sock'); s.sendall(b'{"cmd":"status"}\n'); print(s.recv(65536).decode())
P
}

start
kill -0 $SP 2>/dev/null && ok "service runs as the gateway" || { bad "service start"; cat $D/svc.log; exit 1; }

A=$($TV nslookup site.test 8.8.8.8 2>/dev/null | awk '/^Address/ && !/#53|:53/ {print $NF}' | tail -1)
case "$A" in 198.18.*|198.19.*) ok "a lookup sent to 8.8.8.8 is answered by us with a fake address ($A)";; *) bad "lookup answered: '$A'";; esac

O=$($TV curl -sk --max-time 15 https://site.test:19480/)
[ "$O" = "ok" ] && ok "a request by name goes through the VPN" || bad "request by name: '$O'"

O=$($TV curl -sk --max-time 60 -o /dev/null -w '%{http_code} %{size_download} %{speed_download}' https://site.test:19480/bytes/50000000)
case "$O" in "200 50000000 "*) ok "50 MB through the VPN ($(echo $O | awk '{printf "%.0f Mbit/s", $3*8/1000000}'))";; *) bad "download: $O";; esac

status | grep -q "$MAC" && ok "the traffic is counted under the television's address $MAC" || { bad "no counters for $MAC"; status; }

# the television is blocked
reload "c['rules']=[{'app_id':'$MAC','name':'tv','route':{'block':{}}}]"
O=$($TV curl -sk --max-time 4 https://site.test:19480/; echo " rc=$?")
case "$O" in " rc=0"|"ok rc=0") bad "blocked device got through";; *) ok "a blocked device has no network ($O)";; esac

# the television goes direct: names keep their real addresses, nothing comes to the service
reload "c['rules']=[{'app_id':'$MAC','name':'tv','route':{'direct':{}}}]"
B=$(status | python3 -c "import sys,json; print(json.load(sys.stdin).get('down',0))")
O=$($TV curl -s --max-time 10 -o /dev/null -w '%{http_code}' http://192.168.5.2:19481/ 2>/dev/null)
A=$($TV nslookup example.com 2>/dev/null | awk '/^Address/ && !/#53|:53/ {print $NF}' | tail -1)
O=$($TV curl -s --max-time 10 -o /dev/null -w '%{http_code}' http://1.1.1.1/)
A2=$(status | python3 -c "import sys,json; print(json.load(sys.stdin).get('down',0))")
[ "$O" != "000" ] && [ "$B" = "$A2" ] && ok "a direct device passes the service by (http $O, counters unchanged)" || bad "direct device: http $O, service counted $B -> $A2"

# back through the VPN, then the service dies: nothing gets out
reload "c['rules']=[]"
O=$($TV curl -sk --max-time 15 https://site.test:19480/)
[ "$O" = "ok" ] && ok "rule removed: through the VPN again" || bad "after removing the rule: '$O'"
kill -9 $SP; SP=; sleep 0.5
O=$($TV curl -s --max-time 4 -o /dev/null -w '%{http_code}' http://1.1.1.1/)
[ "$O" = "000" ] && ok "service killed: the device's traffic does not leave (kill switch)" || bad "leak after kill: http $O"
nft list table inet blackwall_router >/dev/null 2>&1 && ok "the rules outlive the service" || bad "rules gone"

# a new service takes over
start
O=$($TV curl -sk --max-time 15 https://site.test:19480/)
[ "$O" = "ok" ] && ok "a new service takes the network over" || bad "after restart: '$O'"

# a clean stop lets the network go
python3 -c "
import socket
s=socket.socket(socket.AF_UNIX); s.connect('/tmp/gw/cfg/service.sock'); s.sendall(b'{\"cmd\":\"stop\"}\n'); s.recv(100)"
sleep 1.5; SP=
nft list table inet blackwall_router >/dev/null 2>&1 && bad "rules left after a clean stop" || ok "a clean stop removes the rules"
O=$($TV curl -s --max-time 8 -o /dev/null -w '%{http_code}' http://1.1.1.1/)
[ "$O" != "000" ] && ok "and the device is back on the plain network (http $O)" || bad "no network after stop"
echo "--- service log"; tail -25 $D/svc.log
