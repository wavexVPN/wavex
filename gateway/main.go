//go:build linux

// wavex-gateway — the WAVEX node service (UDP, Linux TUN), and the `wavex` command that manages it.
//
//	wavex-gateway genkey -key /etc/wavex/server.key     # create the node key, print the public key
//	wavex-gateway run -key … -peers /etc/wavex/peers.json [-listen :51900,:443] [-dns 1.1.1.1,9.9.9.9]
//	wavex status | users | monitor | logs [-f] | start | stop | restart | debug on|off     (see cli.go)
//
// peers.json lists the authorized devices: {"peers":[{"public_key":"…","ip":"10.69.0.2"}]}. Write it by hand or
// from your own control plane; it is re-read when it changes and removed peers lose their sessions at once.
// Live counts go to -stats (JSON) for monitoring.
//
// Throughput: one UDP socket (SO_REUSEPORT) and one TUN queue per core, each read by its own goroutine with its own
// buffers. The per-packet lookups are lock-free, and handshakes (public-key work, ~2 ms) run in their own worker
// pool, so a burst of thousands of devices connecting at once never stalls the traffic of devices already connected.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/wavexvpn/wavex/core"
	"github.com/wavexvpn/wavex/core/tun"
)

const (
	socketBuffer   = 7 << 20 // like wireguard-go: absorbs bursts at gigabit rates
	loadThreshold  = 200     // handshakes per second above which a cookie (mac2) is required
	maxLimiterKeys = 65536   // per-address handshake buckets kept at most
	batchSize      = 64      // datagrams read per system call (recvmmsg)
	handshakeQueue = 4096    // handshakes waiting for a worker; beyond this they're dropped (the client retries)
	perAddrBurst   = 200     // handshakes one address may start at once while the node is busy
	perAddrRate    = 100     // … and per second after that (~22% of one core even if all are a flood)
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "-V", "--version":
		fmt.Println("wavex-gateway", version)
	case "genkey":
		fs := flag.NewFlagSet("genkey", flag.ExitOnError)
		key := fs.String("key", "/etc/wavex/server.key", "private key file")
		_ = fs.Parse(os.Args[2:])
		kp, err := core.WriteKeyFile(*key)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(core.EncodeKey(kp.Public))
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfg := config{}
		fs.StringVar(&cfg.key, "key", "/etc/wavex/server.key", "private key file")
		fs.StringVar(&cfg.peers, "peers", "/etc/wavex/peers.json", "authorized devices (by hand or from your control plane)")
		fs.StringVar(&cfg.listen, "listen", ":51900", "UDP addresses, comma-separated (e.g. :51900,:443 for networks that only let UDP 443 through)")
		dns := fs.String("dns", "1.1.1.1,9.9.9.9", "DNS servers sent to devices in the handshake (IPv4 or IPv6, comma-separated, up to 4; empty: none)")
		fs.StringVar(&cfg.ifname, "tun", "wavex0", "TUN interface")
		fs.StringVar(&cfg.addr, "addr", "10.69.0.1/16", "interface address")
		fs.StringVar(&cfg.addr6, "addr6", "", "IPv6 /64 for the tunnel (e.g. a random fd00::/8 prefix); empty: IPv4 only")
		fs.StringVar(&cfg.stats, "stats", "/run/wavex/stats.json", "live counts for monitoring (JSON)")
		fs.StringVar(&cfg.logging, "logging", "/etc/wavex/logging.json", `log switches: {"server":true,"handshakes":false}`)
		fs.StringVar(&cfg.control, "control", defaultControl, "control socket for the wavex-gateway command (root only)")
		fs.StringVar(&cfg.state, "state", "/var/lib/wavex/handshakes", "where handshake timestamps are kept across restarts")
		fs.IntVar(&cfg.rate, "rate", 0, "speed limit per device, Mbit/s in each direction (0: none; rate_mbit in peers.json overrides it)")
		fs.StringVar(&cfg.metrics, "metrics", "", "serve Prometheus metrics on this address, e.g. 127.0.0.1:9101 (empty: off)")
		fs.IntVar(&cfg.workers, "workers", runtime.NumCPU(), "sockets and TUN queues (one per core)")
		fs.BoolVar(&cfg.telemetry, "telemetry", true, "anonymous daily ping: version, OS, device counts; no addresses or keys (WAVEX_TELEMETRY=off also stops it)")
		_ = fs.Parse(os.Args[2:])
		var err error
		if cfg.dns, err = parseDNS(*dns); err != nil {
			log.Fatal(err)
		}
		cfg.workers = max(1, min(cfg.workers, 16))
		if err := run(cfg); err != nil {
			log.Fatal(err)
		}
	default:
		if !cli(os.Args[1], os.Args[2:]) {
			usage()
			os.Exit(2)
		}
	}
}

var version = "dev" // set at release: -ldflags "-X main.version=v1.0.0"

type config struct {
	key, peers, listen, ifname, addr, addr6, stats, logging, control, state, metrics string
	workers, rate                                                                    int
	telemetry                                                                        bool
	dns                                                                              []netip.Addr
}

type peer struct {
	key      [32]byte
	ip, ip6  netip.Addr // ip6 is invalid when the node has no IPv6
	mu       sync.Mutex
	current  *core.Session // sends and receives
	previous *core.Session // receives only, briefly: in-flight packets under the old keys still decrypt
	next     *core.Session // from the newest handshake, used once the client proves it has the keys
	endpoint *net.UDPAddr
	conn     *net.UDPConn // the socket the client reaches us on (keeps its packets on one core)
	since    time.Time    // first handshake of this connection
	info     string       // what the device says it is (OS, client, version), from its handshake

	lastHandshake atomic.Int64 // unix seconds
	rx, tx        atomic.Uint64

	// speed limit (under mu); limited lets unlimited devices skip the lock on every packet
	up, down *rateLimit
	limited  atomic.Bool
}

// setRate applies a speed limit in Mbit/s (0: none). Call with p.mu held.
func (p *peer) setRate(mbit int) {
	p.up, p.down = newRateLimit(mbit), newRateLimit(mbit)
	p.limited.Store(mbit > 0)
}

type server struct {
	cfg   config
	conns []*net.UDPConn
	tuns  []*os.File
	resp  *core.Responder
	pub   string
	self  netip.Addr   // the node's own tunnel address (devices may reach it: ping, DNS on the node)
	pool  netip.Prefix // the tunnel network: devices may not reach each other inside it
	self6 netip.Addr   // the same for IPv6, when -addr6 is set (invalid otherwise)
	pool6 netip.Prefix

	// Read on every packet, so lock-free: tunnel IP → peer and session index → peer.
	byIP    sync.Map
	byIndex sync.Map

	mu        sync.Mutex // handshakes, housekeeping, the peer list
	allowed   map[[32]byte]netip.Addr
	names     map[[32]byte]string // from peers.json, for the operator's eyes only
	rates     map[[32]byte]int    // per-device speed limits from peers.json (Mbit/s; absent: -rate)
	byKey     map[[32]byte]*peer
	limiter   map[string]*bucket
	frags     core.Reassembler // handshakes from devices on networks that drop large datagrams
	peersMod  time.Time
	peersLoad sync.Mutex

	hsQueue  chan handshakeJob
	hsSecond atomic.Int64 // the second the handshake count below belongs to
	hsCount  atomic.Int64 // handshakes seen in that second, for "under load"

	started                              time.Time
	hsOK, hsRejected, hsDropped, cookies atomic.Uint64
	rxBytes, txBytes, rxPkts, txPkts     atomic.Uint64
	logs                                 logSwitches
}

type handshakeJob struct {
	conn *net.UDPConn
	pkt  []byte
	from *net.UDPAddr
	at   time.Time
}

func (s *server) Authorize(k [32]byte) (netip.Addr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip, ok := s.allowed[k]
	return ip, ok
}

func run(cfg config) error {
	// A VPN server allocates small, short-lived buffers at packet rate: collect garbage less often (more headroom,
	// far less GC CPU), with a memory ceiling so a busy node still can't grow without bound.
	debug.SetGCPercent(400)
	debug.SetMemoryLimit(1 << 30)

	kp, err := core.LoadKeyFile(cfg.key)
	if err != nil {
		return fmt.Errorf("node key: %w (create it with: wavex-gateway genkey)", err)
	}
	tuns, err := tun.OpenQueues(cfg.ifname, cfg.workers)
	if err != nil {
		return err
	}
	if err := tun.Configure(cfg.ifname, cfg.addr, core.TunnelMTU); err != nil {
		return err
	}
	tunnel, err := netip.ParsePrefix(cfg.addr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	var conns []*net.UDPConn
	for _, a := range strings.Split(cfg.listen, ",") {
		cs, err := listenAll(strings.TrimSpace(a), cfg.workers)
		if err != nil {
			return err
		}
		conns = append(conns, cs...)
	}
	s := &server{
		cfg: cfg, conns: conns, tuns: tuns, pub: core.EncodeKey(kp.Public), started: time.Now(), self: tunnel.Addr(), pool: tunnel.Masked(),
		byKey: map[[32]byte]*peer{}, limiter: map[string]*bucket{}, hsQueue: make(chan handshakeJob, handshakeQueue),
	}
	s.resp = &core.Responder{Static: kp, Auth: s, DNS: cfg.dns}
	if cfg.addr6 != "" {
		p6, err := netip.ParsePrefix(cfg.addr6)
		if err != nil || !p6.Addr().Is6() || p6.Bits() != 64 {
			return fmt.Errorf("-addr6: want an IPv6 /64 such as fd12:3456:789a::/64, got %q", cfg.addr6)
		}
		s.pool6, s.self6 = p6.Masked(), core.TunnelIPv6(p6, s.self)
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+cfg.ifname+"/disable_ipv6", []byte("0"), 0o644)
		if err := tun.Configure(cfg.ifname, netip.PrefixFrom(s.self6, 64).String(), core.TunnelMTU); err != nil {
			return err
		}
		s.resp.IPv6 = s.pool6
	}
	s.logs.load(cfg.logging)
	if err := s.loadPeers(cfg.peers); err != nil {
		log.Printf("peers: %v (no clients can connect until it exists)", err)
	}
	s.loadTimestamps()
	log.Printf("wavex-gateway listening on %s (%d workers), %s on %s, DNS %v, public key %s", cfg.listen, cfg.workers, cfg.addr, cfg.ifname, cfg.dns, s.pub)
	log.Printf("logging: %s", s.logs.describe())

	go s.housekeeping()
	go s.serveControl()
	if telemetryOn(cfg.telemetry) {
		go s.telemetryLoop(stateDirOf(cfg.state), cfg.addr6 != "")
	}
	if cfg.metrics != "" {
		go s.serveMetrics(cfg.metrics)
	}
	for i := 0; i < runtime.NumCPU(); i++ {
		go s.handshakeWorker()
	}
	for _, q := range tuns {
		go s.fromTun(q)
	}
	for i := 1; i < len(conns); i++ { // every socket, on every port, shares the TUN queues
		go func(c *net.UDPConn, q *os.File) { log.Fatal(s.fromNet(c, q)) }(conns[i], tuns[i%len(tuns)])
	}
	return s.fromNet(conns[0], tuns[0])
}

// listenAll opens n UDP sockets on the same port (SO_REUSEPORT) with large buffers.
func listenAll(listen string, n int) ([]*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			// as root, past net.core.rmem_max; harmless when it fails (SetReadBuffer below still applies)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBuffer)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBuffer)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	conns := make([]*net.UDPConn, 0, n)
	for i := 0; i < n; i++ {
		pc, err := lc.ListenPacket(context.Background(), "udp", listen)
		if err != nil {
			return nil, err
		}
		c := pc.(*net.UDPConn)
		_ = c.SetReadBuffer(socketBuffer)
		_ = c.SetWriteBuffer(socketBuffer)
		conns = append(conns, c)
	}
	return conns, nil
}

// loadPeers (re)reads the authorized client list; peers that were removed lose their sessions at once.
func (s *server) loadPeers(path string) error {
	s.peersLoad.Lock() // the 10 s poll and a reload from the control socket can arrive together
	defer s.peersLoad.Unlock()
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.ModTime().After(s.peersMod) {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		Peers []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			IP        string `json:"ip"`
			RateMbit  *int   `json:"rate_mbit"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	allowed, names, rates := map[[32]byte]netip.Addr{}, map[[32]byte]string{}, map[[32]byte]int{}
	taken := map[netip.Addr]bool{}
	for _, p := range doc.Peers {
		k, err := core.DecodeKey(p.PublicKey)
		ip, perr := netip.ParseAddr(p.IP)
		if err != nil || perr != nil || !s.usableTunnelIP(ip) {
			log.Printf("peers: skipping invalid entry %q / %q (the address must be a host address in %s)", p.PublicKey, p.IP, s.pool)
			continue
		}
		if taken[ip] { // two devices on one address would receive each other's traffic
			log.Printf("peers: skipping %q: %s is already given to another device", p.PublicKey, ip)
			continue
		}
		taken[ip] = true
		allowed[k], names[k] = ip, p.Name
		if p.RateMbit != nil {
			rates[k] = *p.RateMbit
		}
	}
	s.mu.Lock()
	s.allowed, s.names, s.rates, s.peersMod = allowed, names, rates, st.ModTime()
	dropped := 0
	for k, p := range s.byKey {
		if ip, ok := allowed[k]; !ok || ip != p.ip {
			s.dropLocked(k, p)
			dropped++
			continue
		}
		p.mu.Lock() // a changed speed limit applies to connected devices at once
		p.setRate(s.rateLocked(k))
		p.mu.Unlock()
	}
	s.mu.Unlock()
	s.logs.server("peers: %d authorized, %d disconnected", len(allowed), dropped)
	return nil
}

// rateLocked is a device's speed limit: its own from peers.json, else -rate. Call with s.mu held.
func (s *server) rateLocked(k [32]byte) int {
	if r, ok := s.rates[k]; ok {
		return r
	}
	return s.cfg.rate
}

// usableTunnelIP: an IPv4 host address in the tunnel network that isn't the node's own, the network address or the
// broadcast address.
func (s *server) usableTunnelIP(ip netip.Addr) bool {
	if !ip.Is4() || !s.pool.Contains(ip) || ip == s.self || ip == s.pool.Addr() {
		return false
	}
	b, bits := ip.As4(), s.pool.Bits()
	hostMask := uint32(1)<<(32-bits) - 1
	return binary.BigEndian.Uint32(b[:])&hostMask != hostMask
}

// dropLocked forgets a peer: its sessions, its tunnel IP and its real address. O(1): a peer is reachable only
// through its own three session indexes, so there's no scan over every index on the node. Call with s.mu held.
func (s *server) dropLocked(k [32]byte, p *peer) {
	delete(s.byKey, k)
	s.byIP.CompareAndDelete(p.ip, p)
	if p.ip6.IsValid() {
		s.byIP.CompareAndDelete(p.ip6, p)
	}
	p.mu.Lock()
	for _, c := range []*core.Session{p.current, p.previous, p.next} {
		if c != nil {
			s.byIndex.CompareAndDelete(c.Local, p)
		}
	}
	p.endpoint = nil // the device's real address is gone with the session
	p.mu.Unlock()
}

// underLoad: more handshakes this second than we hand out without a cookie.
func (s *server) underLoad(now time.Time) bool {
	sec := now.Unix()
	if s.hsSecond.Swap(sec) != sec {
		s.hsCount.Store(0)
	}
	return s.hsCount.Add(1) > loadThreshold
}

func (s *server) fromNet(conn *net.UDPConn, dev *os.File) error {
	// recvmmsg: up to batchSize datagrams per system call instead of one (the socket is dual-stack, hence ipv6).
	pc := ipv6.NewPacketConn(conn)
	msgs := make([]ipv6.Message, batchSize)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, core.MaxPacket)}
	}
	for {
		n, err := pc.ReadBatch(msgs, 0)
		if err != nil {
			return err
		}
		now := time.Now()
		for i := range msgs[:n] {
			if from, ok := msgs[i].Addr.(*net.UDPAddr); ok {
				s.packet(conn, dev, msgs[i].Buffers[0][:msgs[i].N], from, now)
			}
		}
	}
}

func (s *server) packet(conn *net.UDPConn, dev *os.File, pkt []byte, from *net.UDPAddr, now time.Time) {
	switch core.PacketType(pkt) {
	case core.TypeInit:
		// Cheap checks here (mac1, cookie, rate limit); the expensive part goes to the handshake workers.
		src := append(from.IP.To16(), byte(from.Port>>8), byte(from.Port))
		busy := s.underLoad(now)
		reply, ok := s.resp.Admit(pkt, src, busy, now)
		if reply != nil {
			s.cookies.Add(1)
			_, _ = conn.WriteToUDP(reply, from) // a 64-byte cookie: no public-key work, no amplification
		}
		if !ok {
			return
		}
		// Per-address limit only while busy, and only after the cookie proved the address is real: thousands of
		// users can share one address (carrier-grade NAT on mobile networks) and must all get in.
		if busy && !s.allow(from.IP.String(), now) {
			s.hsRejected.Add(1)
			s.logs.handshake("rejected from %s: rate limited", from)
			return
		}
		select {
		case s.hsQueue <- handshakeJob{conn: conn, pkt: append([]byte(nil), pkt...), from: from, at: now}:
		default:
			s.hsDropped.Add(1) // workers saturated: the device retries in a few seconds, as on any lost packet
		}
	case core.TypeData:
		s.data(conn, dev, pkt, from, now)
	case core.TypeFragment:
		if msg, ok := s.frags.Add(from.String(), pkt, now); ok && core.PacketType(msg) == core.TypeInit {
			s.packet(conn, dev, msg, from, now) // the whole init: same checks as one that arrived in one piece
		}
	}
}

func (s *server) data(conn *net.UDPConn, dev *os.File, pkt []byte, from *net.UDPAddr, now time.Time) {
	idx, _ := core.ReceiverIndex(pkt)
	v, ok := s.byIndex.Load(idx)
	if !ok {
		return
	}
	p := v.(*peer)
	p.mu.Lock()
	var sess *core.Session
	for _, c := range []*core.Session{p.current, p.next, p.previous} {
		if c != nil && c.Local == idx {
			sess = c
			break
		}
	}
	p.mu.Unlock()
	if sess == nil {
		return
	}
	plain, err := sess.OpenInPlace(pkt, now)
	if err != nil {
		return
	}
	p.mu.Lock()
	if sess == p.next { // the client has the new keys: switch to them (key confirmation)
		if old := p.previous; old != nil {
			s.byIndex.CompareAndDelete(old.Local, p)
		}
		p.previous, p.current, p.next = p.current, p.next, nil
	}
	p.endpoint, p.conn = from, conn // roaming: answer where the client is now
	p.mu.Unlock()
	p.rx.Add(uint64(len(pkt)))
	s.rxBytes.Add(uint64(len(pkt)))
	s.rxPkts.Add(1)
	if len(plain) == 0 {
		// Answer a keepalive: the device can then tell a quiet tunnel from a dead one, and reconnects within
		// seconds after this node restarts instead of waiting for its next rekey.
		if ka, err := sess.Seal(nil, now); err == nil {
			_, _ = conn.WriteToUDP(ka, from)
		}
		return
	}
	if core.IsGoodbye(plain) { // the device disconnected: free its session now (it handshakes again to come back)
		s.mu.Lock()
		if s.byKey[p.key] == p {
			s.dropLocked(p.key, p)
		}
		s.mu.Unlock()
		return
	}
	if src, ok := ipSource(plain); !ok || (src != p.ip && (!p.ip6.IsValid() || src != p.ip6)) {
		return // a client may only send as its own tunnel addresses
	}
	if dst, ok := ipDest(plain); ok && ((s.pool.Contains(dst) && dst != s.self) || (s.pool6.IsValid() && s.pool6.Contains(dst) && dst != s.self6)) {
		return // devices may not reach each other (the node firewall blocks this too)
	}
	if p.limited.Load() {
		p.mu.Lock()
		ok := p.up.allow(len(plain), now)
		p.mu.Unlock()
		if !ok {
			return // over its speed limit
		}
	}
	_, _ = dev.Write(plain)
}

func (s *server) handshakeWorker() {
	for j := range s.hsQueue {
		s.handshake(j)
	}
}

func (s *server) handshake(j handshakeJob) {
	started := time.Now()
	idx := s.newIndex()
	res, err := s.resp.Respond(j.pkt, idx, j.at)
	if err != nil {
		s.hsRejected.Add(1)
		s.logs.handshake("rejected from %s: %v", j.from, err)
		return
	}
	s.mu.Lock()
	if ip, ok := s.allowed[res.Client]; !ok || ip != res.TunnelIP {
		s.mu.Unlock() // revoked or moved while its handshake was being computed
		s.hsRejected.Add(1)
		return
	}
	p := s.byKey[res.Client]
	if p == nil {
		p = &peer{key: res.Client, ip: res.TunnelIP, since: j.at}
		p.setRate(s.rateLocked(res.Client))
		s.byKey[res.Client] = p
		s.byIP.Store(res.TunnelIP, p)
		if s.pool6.IsValid() {
			p.ip6 = core.TunnelIPv6(s.pool6, res.TunnelIP)
			s.byIP.Store(p.ip6, p)
		}
	}
	s.mu.Unlock()
	p.mu.Lock()
	if p.next != nil { // a newer handshake replaces one that was never confirmed
		s.byIndex.CompareAndDelete(p.next.Local, p)
	}
	p.next = res.Session
	p.info = res.DeviceInfo
	if p.current == nil {
		p.endpoint, p.conn = j.from, j.conn
	}
	p.mu.Unlock()
	s.byIndex.Store(idx, p) // only now can data for the new keys find it
	p.lastHandshake.Store(j.at.Unix())
	s.hsOK.Add(1)
	if res.SmallReplies { // the device's network drops large datagrams
		for _, f := range core.Fragment(res.Response) {
			_, _ = j.conn.WriteToUDP(f, j.from)
		}
	} else {
		_, _ = j.conn.WriteToUDP(res.Response, j.from)
	}
	s.logs.handshake("ok %s ip=%s from=%s took=%s device=%q", shortKey(res.Client), res.TunnelIP, j.from, time.Since(started).Round(10*time.Microsecond), res.DeviceInfo)
}

func (s *server) newIndex() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		idx := binary.LittleEndian.Uint32(b[:])
		if _, taken := s.byIndex.Load(idx); idx != 0 && !taken {
			return idx
		}
	}
}

func (s *server) fromTun(dev *os.File) {
	buf := make([]byte, core.MaxPacket)
	out := make([]byte, 0, core.MaxPacket+64)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			log.Fatalf("tun: %v", err)
		}
		dst, ok := ipDest(buf[:n])
		if !ok {
			continue
		}
		v, ok := s.byIP.Load(dst)
		if !ok {
			continue
		}
		p := v.(*peer)
		p.mu.Lock()
		sess, ep, conn := p.current, p.endpoint, p.conn
		allowed := !p.limited.Load() || p.down.allow(n, time.Now())
		p.mu.Unlock()
		if sess == nil || ep == nil || conn == nil || !allowed {
			continue // not confirmed yet (the client's keepalive after the handshake confirms it), or over its limit
		}
		pkt, err := sess.AppendSeal(out[:0], buf[:n], time.Now())
		if err != nil {
			continue
		}
		if _, err := conn.WriteToUDP(pkt, ep); err == nil {
			p.tx.Add(uint64(len(pkt)))
			s.txBytes.Add(uint64(len(pkt)))
			s.txPkts.Add(1)
		}
	}
}

// liveWindow: a session counts as live while it was heard from this recently. An idle device sends a keepalive
// every 25 s, so a quiet but connected one stays counted; one that vanished without a goodbye drops off in about a minute.
const liveWindow = 2*core.KeepaliveEvery + 20*time.Second

// housekeeping: reload peers and log switches, expire dead sessions, publish live counts for monitoring.
func (s *server) housekeeping() {
	_ = os.MkdirAll(dirOf(s.cfg.stats), 0o755)
	var savedAt uint64
	for range time.Tick(10 * time.Second) {
		if n := s.hsOK.Load(); n != savedAt { // only after new handshakes
			s.saveTimestamps()
			savedAt = n
		}
		if err := s.loadPeers(s.cfg.peers); err != nil && !os.IsNotExist(err) {
			log.Printf("peers: %v", err)
		}
		s.logs.load(s.cfg.logging)
		now := time.Now()
		live, expired := 0, 0
		s.mu.Lock()
		for k, p := range s.byKey {
			p.mu.Lock()
			cur, next := p.current, p.next
			p.mu.Unlock()
			alive := (cur != nil && !cur.Expired(now)) || (next != nil && !next.Expired(now))
			if !alive {
				s.dropLocked(k, p)
				expired++
				continue
			}
			if cur != nil && now.Sub(cur.LastReceive()) < liveWindow {
				live++
			}
		}
		for ip, b := range s.limiter {
			if now.Sub(b.at) > time.Minute {
				delete(s.limiter, ip)
			}
		}
		s.mu.Unlock()
		if expired > 0 {
			s.logs.server("sessions: %d ended, %d live", expired, live)
		}
		b, _ := json.Marshal(map[string]any{"sessions": live, "at": now.Unix(), "rx_bytes": s.rxBytes.Load(), "tx_bytes": s.txBytes.Load()})
		_ = os.WriteFile(s.cfg.stats, b, 0o644)
	}
}

// A token bucket per source address, used only while the node is busy (after cookies): perAddrBurst handshakes,
// refilling perAddrRate per second. Generous, because one address can be a whole mobile network's NAT; the
// handshake queue still bounds the total. The table is capped, so many addresses can't grow it without bound.
type bucket struct {
	tokens float64
	at     time.Time
}

func (s *server) allow(ip string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.limiter[ip]
	if b == nil {
		if len(s.limiter) >= maxLimiterKeys {
			return false
		}
		b = &bucket{tokens: perAddrBurst, at: now}
		s.limiter[ip] = b
	}
	b.tokens = min(perAddrBurst, b.tokens+now.Sub(b.at).Seconds()*perAddrRate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ipSource and ipDest read an IPv4 or IPv6 packet's addresses.
func ipSource(p []byte) (netip.Addr, bool) {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(p[12:16])), true
	case len(p) >= 40 && p[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(p[8:24])), true
	}
	return netip.Addr{}, false
}

func ipDest(p []byte) (netip.Addr, bool) {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(p[16:20])), true
	case len(p) >= 40 && p[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(p[24:40])), true
	}
	return netip.Addr{}, false
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return "."
}

// shortKey: enough of a device key to recognise it in logs and tables.
func shortKey(k [32]byte) string { return core.EncodeKey(k[:])[:10] + "…" }

// parseDNS reads the -dns list: IPv4 addresses only, at most core.MaxDNS.
func parseDNS(list string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("-dns: %q is not an IP address", f)
		}
		out = append(out, a)
	}
	if len(out) > core.MaxDNS {
		return nil, fmt.Errorf("-dns: at most %d servers", core.MaxDNS)
	}
	return out, nil
}
