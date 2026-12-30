#!/bin/bash
# SPDX-License-Identifier: MIT
# Two hypervisors (FRR, VXLAN, bridge) and one client in network namespaces.
# Usage: lab.sh CLIENT-BINARY WIREGUARD-GO-BINARY   (root, frr, wireguard-tools)
set -u
CLIENT=$1 WGGO=$2 D=$(mktemp -d) FAIL=0
chmod 755 "$D"
n() { ip netns exec "$@"; }
ok() { if [ "$1" = 0 ]; then echo "PASS  $2"; else echo "FAIL  $2"; FAIL=1; fi; }
cleanup() {
	kill $(cat "$D"/*.pid 2>/dev/null) 2>/dev/null; sleep 1
	for i in h1 h2 cl vm ul; do ip netns pids $i 2>/dev/null | xargs -r kill -9; ip netns del $i 2>/dev/null; done
}
trap cleanup EXIT
ip netns add ul; n ul ip link add ul type bridge; n ul ip link set ul up # own namespace: no host firewall
join() { ip netns add $1; ip link add u$1 netns ul type veth peer name eth0 netns $1; n ul ip link set u$1 master ul up; n $1 ip link set lo up; n $1 ip link set eth0 up; n $1 ip addr add $2/24 dev eth0; }
join h1 192.0.2.1; join h2 192.0.2.2; join cl 192.0.2.100
for i in h1 h2 cl; do wg genkey | tee $D/$i.key | wg pubkey > $D/$i.pub; done
hex() { base64 -d < $1 | od -An -tx1 | tr -d ' \n'; }

for h in 1 2; do
	o=$((3-h)); ns=h$h
	n $ns sysctl -qw net.ipv4.ip_forward=1
	n $ns ip addr add 10.255.0.$h/32 dev lo
	n $ns ip route add 10.255.0.$o/32 via 192.0.2.$o src 10.255.0.$h
	n $ns ip link add br100 address 02:00:00:00:01:00 type bridge
	n $ns ip link add vx100 type vxlan id 100 local 10.255.0.$h dstport 4789 nolearning
	n $ns ip link set vx100 master br100 up; n $ns ip link set br100 up
	n $ns ip addr add 10.10.0.1/24 dev br100
	WG_PROCESS_FOREGROUND=1 n $ns $WGGO -f wg$h >$D/wg$h.log 2>&1 & echo $! > $D/wg$h.pid
	sleep 1
	n $ns wg set wg$h private-key $D/h$h.key listen-port 51820 peer $(cat $D/cl.pub) allowed-ips 100.64.0.100/32
	n $ns ip addr add 100.64.0.$h/32 dev wg$h; n $ns ip link set wg$h up
	n $ns ip route add 100.64.0.100/32 dev wg$h
	mkdir -p $D/$ns; cat > $D/$ns/frr.conf <<X
router bgp 65000
 bgp router-id 10.255.0.$h
 no bgp default ipv4-unicast
 no bgp ebgp-requires-policy
 neighbor 10.255.0.$o remote-as 65000
 neighbor 10.255.0.$o update-source 10.255.0.$h
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as 65000
 neighbor CLIENTS passive
 bgp listen range 100.64.0.0/24 peer-group CLIENTS
 address-family l2vpn evpn
  neighbor 10.255.0.$o activate
  neighbor CLIENTS activate
  neighbor CLIENTS route-map DENY in
  advertise-all-vni
 exit-address-family
exit
route-map DENY deny 10
X
	chown -R frr:frr $D/$ns; chmod 711 $D
	for d in zebra bgpd; do n $ns /usr/lib/frr/$d -d -f $D/$ns/frr.conf --vty_socket $D/$ns -z $D/$ns/z.sock -i $D/$ns/$d.pid --log file:$D/$ns/$d.log 2>$D/$ns/$d.err; done
	cat $D/$ns/*.pid > $D/$ns.pid
done
vt() { ns=$1; shift; n $ns vtysh --vty_socket $D/$ns -c "$@"; }

plug() { # attach VM namespace to host $1
	ip netns add vm; ip link add tap0 netns h$1 type veth peer name eth0 netns vm
	n h$1 ip link set tap0 master br100 up
	n vm ip link set eth0 address 02:00:00:00:0a:11 up; n vm ip addr add 10.10.0.11/24 dev eth0; n vm ip route add default via 10.10.0.1
	n vm ping -c2 -i.2 -W1 10.10.0.1 >/dev/null
}
sleep 3; plug 1

cat > $D/uapi <<X
private_key=$(hex $D/cl.key)
public_key=$(hex $D/h1.pub)
endpoint=192.0.2.1:51820
persistent_keepalive_interval=25
allowed_ip=100.64.0.1/32
allowed_ip=10.10.0.0/16
public_key=$(hex $D/h2.pub)
endpoint=192.0.2.2:51820
persistent_keepalive_interval=25
allowed_ip=100.64.0.2/32
X
cat > $D/evpn <<X
local=100.64.0.100
static=100.64.0.1/32
static=100.64.0.2/32
static=10.10.0.0/16
peer=$(hex $D/h1.pub),100.64.0.1
allow=10.10.0.0/16
peer=$(hex $D/h2.pub),100.64.0.2
allow=10.10.0.0/24
X
start_client() {
	n cl $CLIENT wgc $D/uapi $D/evpn >>$D/client.log 2>&1 & CL=$!; echo $CL > $D/cl.pid; sleep 1
	n cl ip addr add 100.64.0.100/32 dev wgc; n cl ip link set wgc up
	n cl ip route add 100.64.0.0/24 dev wgc; n cl ip route add 10.10.0.0/16 dev wgc
}
start_client
owner() { n cl wg show wgc allowed-ips | grep -F "$1" | cut -f1; }
on() { [ "$(owner $1)" = "$(cat $D/h$2.pub)" ]; }
waitfor() { for i in $(seq $1); do "${@:2}" && return 0; sleep .5; done; return 1; }

waitfor 40 on 10.10.0.11/32 1; ok $? "VM on host 1: host route points to host 1"
n cl ping -c3 -i.2 -W1 10.10.0.11 >/dev/null; ok $? "client reaches the VM"
[ -z "$(owner 10.10.0.1/32)" ] || echo "note: gateway address was learned"

# live migration
n cl ping -D -i.1 -W1 -w25 10.10.0.11 >$D/ping.log & P=$!
sleep 3; ip netns del vm; T0=$(date +%s%N); sleep .2; plug 2
waitfor 40 on 10.10.0.11/32 2; R=$?; T1=$(date +%s%N)
ok $R "VM moved to host 2: route follows ($(( (T1-T0)/1000000 )) ms incl. simulated move)"
wait $P; tail -2 $D/ping.log | head -1
n cl ping -c3 -i.2 -W1 10.10.0.11 >/dev/null; ok $? "client reaches the VM on host 2"
b=$(n h1 cat /sys/class/net/vx100/statistics/tx_packets); n cl ping -c10 -i.1 -W1 10.10.0.11 >/dev/null; a=$(n h1 cat /sys/class/net/vx100/statistics/tx_packets)
[ $((a-b)) -lt 5 ]; ok $? "traffic goes straight to host 2, not through host 1"

# hostile routes from a trusted host
vt h2 "conf t" -c "router bgp 65000" -c "address-family ipv4 unicast" -c "network 0.0.0.0/0" >/dev/null 2>&1
n h2 ip link add br999 type bridge; n h2 ip link set br999 up
n h2 ip neigh replace 100.64.0.1 lladdr 02:00:00:00:66:66 dev br100 nud permanent
n h2 ip neigh replace 8.8.8.8 lladdr 02:00:00:00:66:67 dev br100 nud permanent
n h2 ip addr add 10.10.7.1/24 dev br100; n h2 ip neigh replace 10.10.7.7 lladdr 02:00:00:00:66:67 dev br100 nud permanent
n h2 bridge fdb add 02:00:00:00:66:66 dev tap0 master static 2>/dev/null; n h2 bridge fdb add 02:00:00:00:66:67 dev tap0 master static 2>/dev/null
waitfor 20 sh -c "ip netns exec h2 vtysh --vty_socket $D/h2 -c 'show bgp l2vpn evpn' | grep -q 8.8.8.8"; ok $? "host 2 announces foreign addresses"
sleep 2; [ -z "$(owner 8.8.8.8/32)" ] && [ -z "$(owner 10.10.7.7/32)" ] && on 100.64.0.1/32 1; ok $? "client ignores addresses outside the host's range and other hosts' BGP addresses"

# a client must not be able to announce anything, nor learn relayed routes
[ -z "$(vt h1 'show bgp l2vpn evpn neighbors 100.64.0.100 routes' | grep 10.10)" ]; ok $? "host accepted nothing from the client"
[ -z "$(vt h1 'show bgp l2vpn evpn neighbors 100.64.0.100 advertised-routes' | grep 10.10.0.11)" ]; ok $? "host 1 does not relay host 2's routes"

# session loss: routes survive, then resync
kill $(cat $D/h1/bgpd.pid); sleep 4
on 10.10.0.11/32 2 && n cl ping -c2 -W1 10.10.0.11 >/dev/null; ok $? "BGP on host 1 dead: VM still reachable"
kill $(cat $D/h2/bgpd.pid); sleep 6
n cl ping -c2 -W1 10.10.0.11 >/dev/null; ok $? "BGP on both hosts dead: VM still reachable"
for h in 1 2; do n h$h /usr/lib/frr/bgpd -d -f $D/h$h/frr.conf --vty_socket $D/h$h -z $D/h$h/z.sock -i $D/h$h/bgpd.pid --log file:$D/h$h/bgpd.log 2>/dev/null; done
waitfor 80 on 10.10.0.11/32 2; ok $? "sessions and routes recover on their own"

pkill -INT -f "^$CLIENT"; sleep 2; grep -q "clean exit" $D/client.log; ok $? "clean shutdown"
! grep -E "DATA RACE|panic" $D/client.log; ok $? "no data races or panics"
grep "EVPN" $D/client.log | cut -c1-150 > /tmp/lab/evpn.log 2>/dev/null; cp $D/client.log $D/h1/bgpd.log /tmp/lab/ 2>/dev/null
cat $D/h?/*.err
exit $FAIL
