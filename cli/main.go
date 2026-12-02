//go:build linux

// wavex — a Linux command-line WAVEX client, for testing nodes and for servers/routers.
// Apps embed the same engine (WAVEX Core, package core) through each platform's tunnel API.
//
//	wavex genkey -key ~/.wavex.key          # prints the public key to register as a device
//	wavex up -config phone.wavex [-route-all]                       # the file `wavex-gateway add phone` wrote
//	wavex up -key … -server host:51900 -server-key BASE64 [-tun wavex0] [-route-all]
package main

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/wavexvpn/wavex/core"
	"github.com/wavexvpn/wavex/core/tun"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: wavex <command>

  up -config NAME.wavex [-route-all]     connect, with the device file from wavex-gateway add
  up -key FILE -server HOST:PORT -server-key KEY [-route-all]
                                         connect with a key file instead of a device file
  genkey -key FILE                       create this device's key; prints the public key for the server
  version                                print the version

  -route-all   send all IPv4 traffic through the tunnel (without it: only the tunnel network)
  -tun NAME    TUN interface (default wavex0)

The server side is wavex-gateway. Stop the tunnel with Ctrl+C.
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "help", "-h", "-help", "--help":
		usage()
	case "version", "-v", "-V", "--version":
		fmt.Println("wavex", version)
	case "genkey":
		fs := flag.NewFlagSet("genkey", flag.ExitOnError)
		key := fs.String("key", "wavex.key", "private key file")
		_ = fs.Parse(os.Args[2:])
		kp, err := core.WriteKeyFile(*key)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(core.EncodeKey(kp.Public))
	case "up":
		fs := flag.NewFlagSet("up", flag.ExitOnError)
		cfg := fs.String("config", "", "device file NAME.wavex from wavex-gateway add (key, server and server key in one)")
		key := fs.String("key", "wavex.key", "private key file")
		srv := fs.String("server", "", "node address host:port")
		srvKey := fs.String("server-key", "", "node public key (base64)")
		ifname := fs.String("tun", "wavex0", "TUN interface")
		all := fs.Bool("route-all", false, "send all IPv4 traffic through the tunnel")
		_ = fs.Parse(os.Args[2:])
		kp, server, serverKey, err := settings(*cfg, *key, *srv, *srvKey)
		if err != nil {
			log.Fatal(err)
		}
		if err := up(kp, server, serverKey, *ifname, *all); err != nil {
			log.Fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "wavex: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

type client struct {
	kp       core.KeyPair
	srvPub   [32]byte
	conn     *net.UDPConn
	mu       sync.Mutex
	sess     *core.Session
	pending  *core.ClientHandshake
	cookie   []byte // from the server while it's under load (mac2), valid for CookieLifetime
	cookieAt time.Time
	dns      []netip.Addr // resolvers the node pushed in the handshake
	routeAll bool         // all traffic goes through the tunnel; the node itself is reached through gw
	gw       string       // the local gateway the route to the node uses (maintain keeps it current)
	ip6      netip.Addr   // our IPv6 tunnel address, if the node offers IPv6

	// srv is the node. conn is not connected to it: each packet leaves from whatever address this machine has now,
	// so moving between networks (Wi-Fi to mobile data) keeps the tunnel, and the node follows the new address.
	srv *net.UDPAddr

	// unanswered: when we first sent something the node hasn't answered yet (unix ns; 0 = all answered).
	// probe: when we then sent a keepalive to check (0 = not yet). Silence alone proves nothing (the node rightly
	// drops some packets, such as IPv6 or traffic to blocked addresses), but the node answers every keepalive:
	// an unanswered probe means the session is gone (say, the node restarted), and we reconnect at once.
	unanswered, probe atomic.Int64
	reconnecting      atomic.Bool

	// small: this network has dropped full-size handshakes, so they go in fragments from now on.
	// noReply counts handshakes sent since the node last answered.
	small     atomic.Bool
	noReply   atomic.Int32
	frags     core.Reassembler
	downSince atomic.Int64 // when the node stopped answering (unix ns; 0 = it answers)
}

// probeAfter: silence this long starts a keepalive probe; the same again without an answer means dead.
// retryEvery: how often a handshake is sent while (re)connecting.
const (
	probeAfter = 3 * time.Second
	retryEvery = 5 * time.Second
	// maxRetry: a node silent for long (down, or this device was removed from it, which it never says) gets a
	// handshake at most this often, so a removed device doesn't keep costing the server work.
	maxRetry = 2 * time.Minute
)

// send writes a data packet to the node and starts the "no answer yet" clock if it isn't running.
func (c *client) send(pkt []byte) {
	if _, err := c.conn.WriteToUDP(pkt, c.srv); err == nil {
		c.unanswered.CompareAndSwap(0, time.Now().UnixNano())
	}
}

// answered: the node sent something valid, so the session is alive.
func (c *client) answered() {
	c.noReply.Store(0)
	c.downSince.Store(0)
	c.unanswered.Store(0)
	c.probe.Store(0)
	if c.reconnecting.Swap(false) {
		log.Printf("reconnected")
	}
}

func (c *client) fromNode(a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	return ok && u.Port == c.srv.Port && u.IP.Equal(c.srv.IP)
}

var version = "dev" // set at release: -ldflags "-X main.version=v1.0.0"

// settings: a device file from `wavex-gateway add`, or a key file plus -server and -server-key. Flags given on the
// command line win over the file; a file without a private key (the device made its own) uses -key.
func settings(cfgPath, keyPath, server, serverKey string) (core.KeyPair, string, string, error) {
	var f struct {
		PrivateKey string `json:"private_key"`
		Server     string `json:"server"`
		ServerKey  string `json:"server_key"`
	}
	if cfgPath != "" {
		b, err := os.ReadFile(cfgPath)
		if err != nil {
			return core.KeyPair{}, "", "", err
		}
		if err := json.Unmarshal(b, &f); err != nil {
			return core.KeyPair{}, "", "", fmt.Errorf("%s: %w", cfgPath, err)
		}
		server, serverKey = cmp.Or(server, f.Server), cmp.Or(serverKey, f.ServerKey)
	}
	if server == "" || serverKey == "" {
		return core.KeyPair{}, "", "", errors.New("which server? use -config NAME.wavex, or -server and -server-key")
	}
	if f.PrivateKey != "" {
		priv, err := core.DecodeKey(f.PrivateKey)
		if err != nil {
			return core.KeyPair{}, "", "", err
		}
		kp, err := core.KeyPairFromPrivate(priv)
		return kp, server, serverKey, err
	}
	kp, err := core.LoadKeyFile(keyPath)
	if err != nil {
		return kp, "", "", fmt.Errorf("key: %w (create it with: wavex genkey)", err)
	}
	return kp, server, serverKey, nil
}

func up(kp core.KeyPair, server, serverKey, ifname string, routeAll bool) error {
	pub, err := core.DecodeKey(serverKey)
	if err != nil {
		return err
	}
	ra, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return err
	}
	network := "udp4"
	if ra.IP.To4() == nil {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return err
	}
	c := &client{kp: kp, srvPub: pub, conn: conn, srv: ra}

	ip, err := c.connect()
	if err != nil {
		return err
	}
	dev, err := tun.Open(ifname)
	if err != nil {
		return err
	}
	if err := tun.Configure(ifname, ip.String()+"/32", core.TunnelMTU); err != nil {
		return err
	}
	_ = exec.Command("ip", "route", "replace", "10.69.0.0/16", "dev", ifname).Run()
	if routeAll {
		// Keep the path to the node outside the tunnel, then send everything else in.
		c.routeAll = true
		c.followGateway()
		_ = exec.Command("ip", "route", "replace", "0.0.0.0/1", "dev", ifname).Run()
		_ = exec.Command("ip", "route", "replace", "128.0.0.0/1", "dev", ifname).Run()
	}
	undoIPv6 := c.routeIPv6(ifname, routeAll)
	undo := func() {
		undoIPv6()
		if routeAll {
			_ = exec.Command("ip", "route", "del", ra.IP.String()+"/32").Run()
		}
	}
	if routeAll {
		useDNS(ifname, c.dns)
	}
	go func() { // leave the device's own network as it was: routes outside the tunnel don't vanish with it
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		c.mu.Lock()
		s := c.sess
		c.mu.Unlock()
		if s != nil { // tell the gateway, so it frees the session now
			if bye, err := s.Seal(core.Goodbye, time.Now()); err == nil {
				_, _ = c.conn.WriteToUDP(bye, c.srv)
			}
		}
		undo()
		os.Exit(0)
	}()
	if c.ip6.IsValid() {
		log.Printf("connected to %s as %s and %s, DNS %v", server, ip, c.ip6, c.dns)
	} else {
		log.Printf("connected to %s as %s, DNS %v", server, ip, c.dns)
	}

	go c.maintain()
	go func() {
		buf := make([]byte, core.MaxPacket)
		out := make([]byte, 0, core.MaxPacket+64)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				log.Fatalf("tun: %v", err)
			}
			c.mu.Lock()
			s := c.sess
			c.mu.Unlock()
			if s == nil {
				continue
			}
			if pkt, err := s.AppendSeal(out[:0], buf[:n], time.Now()); err == nil {
				c.send(pkt)
			}
		}
	}()
	// recvmmsg: up to 64 datagrams per system call (downloads are the busy direction for a client)
	pc := ipv4.NewPacketConn(c.conn)
	msgs := make([]ipv4.Message, 64)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, core.MaxPacket)}
	}
	for {
		n, err := pc.ReadBatch(msgs, 0)
		if errors.Is(err, syscall.ECONNREFUSED) {
			// the node is restarting (its port answered "unreachable"): keep waiting; the dead-session check
			// reconnects once it's back
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if err != nil {
			return err
		}
		for i := range msgs[:n] {
			if c.fromNode(msgs[i].Addr) {
				c.packet(dev, msgs[i].Buffers[0][:msgs[i].N])
			}
		}
	}
}

func (c *client) packet(dev *os.File, pkt []byte) {
	switch core.PacketType(pkt) {
	case core.TypeResponse:
		c.finish(pkt)
	case core.TypeCookie:
		c.takeCookie(pkt)
	case core.TypeFragment:
		if msg, ok := c.frags.Add("node", pkt, time.Now()); ok {
			c.packet(dev, msg)
		}
	case core.TypeData:
		c.mu.Lock()
		s := c.sess
		c.mu.Unlock()
		if s == nil {
			return
		}
		if plain, err := s.OpenInPlace(pkt, time.Now()); err == nil {
			c.answered()
			if len(plain) > 0 {
				_, _ = dev.Write(plain)
			}
		}
	}
}

// connect does the first handshake synchronously (retrying) and returns the tunnel address.
func (c *client) connect() (ip interface{ String() string }, err error) {
	buf := make([]byte, core.MaxPacket)
	for attempt := 1; attempt <= 6; attempt++ {
		hs, err := c.sendInit(time.Now(), c.freshCookie())
		if err != nil {
			return nil, err
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var msg []byte
		for msg == nil {
			n, from, rerr := c.conn.ReadFromUDP(buf)
			if err = rerr; err != nil {
				break
			}
			if !c.fromNode(from) {
				continue
			}
			if core.PacketType(buf[:n]) != core.TypeFragment {
				msg = buf[:n]
			} else if whole, ok := c.frags.Add("node", buf[:n], time.Now()); ok {
				msg = whole
			}
		}
		_ = c.conn.SetReadDeadline(time.Time{})
		if err != nil {
			log.Printf("handshake attempt %d: %v", attempt, err)
			continue
		}
		if core.PacketType(msg) == core.TypeCookie { // the node is busy: prove our address and retry at once
			if cookie, err := hs.ReadCookie(msg); err == nil {
				c.mu.Lock()
				c.cookie, c.cookieAt = cookie, time.Now()
				c.mu.Unlock()
			}
			continue
		}
		sess, addr, err := hs.Finish(msg, time.Now())
		if err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		c.dns, c.ip6 = hs.DNS, hs.TunnelIP6
		c.mu.Lock()
		c.sess = sess
		c.mu.Unlock()
		c.confirm(sess)
		return addr, nil
	}
	return nil, fmt.Errorf("no answer from the node (is this device authorized?)")
}

func (c *client) finish(pkt []byte) {
	c.mu.Lock()
	hs := c.pending
	c.mu.Unlock()
	if hs == nil {
		return
	}
	sess, _, err := hs.Finish(pkt, time.Now())
	if err != nil {
		return
	}
	c.mu.Lock()
	c.sess, c.pending = sess, nil
	c.mu.Unlock()
	c.confirm(sess)
}

// confirm sends a keepalive under new keys at once: the server switches to them only after it hears one.
func (c *client) confirm(s *core.Session) {
	c.answered() // a fresh session: its clock starts with this keepalive
	if out, err := s.Seal(nil, time.Now()); err == nil {
		c.send(out)
	}
}

// takeCookie stores a cookie reply to the pending handshake and retries with it straight away.
func (c *client) takeCookie(pkt []byte) {
	c.mu.Lock()
	hs := c.pending
	c.mu.Unlock()
	if hs == nil {
		return
	}
	cookie, err := hs.ReadCookie(pkt)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.cookie, c.cookieAt = cookie, time.Now()
	c.mu.Unlock()
	if next, err := c.sendInit(time.Now(), cookie); err == nil {
		c.mu.Lock()
		c.pending = next
		c.mu.Unlock()
	}
}

// sendInit sends a new handshake. Once two in a row went unanswered, it sends it in fragments (and asks for the
// response in fragments): some mobile networks drop datagrams the size of a full handshake.
func (c *client) sendInit(now time.Time, cookie []byte) (*core.ClientHandshake, error) {
	if c.noReply.Add(1) > 2 && !c.small.Swap(true) {
		log.Printf("no answer to full-size handshakes: switching to small packets")
	}
	pkts, hs, err := core.NewInitWith(c.kp, c.srvPub[:], index(), now, core.InitConfig{Cookie: cookie, Small: c.small.Load(), DeviceInfo: deviceInfo()})
	if err != nil {
		return nil, err
	}
	for _, p := range pkts {
		_, _ = c.conn.WriteToUDP(p, c.srv)
	}
	return hs, nil
}

// deviceInfo tells the node's operator what this device runs, e.g. "Ubuntu 24.04.1 LTS · wavex v0.1.0".
func deviceInfo() string {
	osName := "Linux"
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				osName = strings.Trim(v, `"`)
			}
		}
	}
	return osName + " · wavex " + version
}

func (c *client) freshCookie() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cookie != nil && time.Since(c.cookieAt) < core.CookieLifetime {
		return c.cookie
	}
	return nil
}

// maintain rekeys before RekeyAfter, sends keepalives so NAT mappings stay open, and notices within seconds when
// the node stops answering. It looks every second, but sends a handshake at most every retryEvery, so a node that
// just restarted isn't flooded by every device at once.
func (c *client) maintain() {
	var lastInit, lastKeepalive time.Time
	warned := false
	for now := range time.Tick(time.Second) {
		if c.routeAll && now.Second()%5 == 0 {
			c.followGateway()
		}
		c.mu.Lock()
		s := c.sess
		c.mu.Unlock()
		dead := false
		if first := c.unanswered.Load(); s != nil && first != 0 && now.Sub(time.Unix(0, first)) >= probeAfter {
			if probe := c.probe.Load(); probe == 0 {
				if ka, err := s.Seal(nil, now); err == nil { // the node answers every keepalive
					_, _ = c.conn.WriteToUDP(ka, c.srv)
					c.probe.Store(now.UnixNano())
				}
			} else if now.Sub(time.Unix(0, probe)) >= probeAfter {
				dead = true // and again until the node answers a handshake
				if !c.reconnecting.Swap(true) {
					c.downSince.Store(now.UnixNano())
					log.Printf("the node stopped answering: reconnecting")
				}
			}
		}
		if s == nil || s.NeedsRekey(now) || dead {
			wait := retryEvery
			if down := c.downSince.Load(); down != 0 {
				outage := now.Sub(time.Unix(0, down))
				wait = min(max(retryEvery, outage/4), maxRetry) // back off as the outage grows
				if outage >= time.Minute && !warned {
					warned = true
					log.Printf("still no answer after %s: the node may be down, or this device was removed from it; retrying less often", outage.Round(time.Second))
				}
			} else {
				warned = false
			}
			if now.Sub(lastInit) < wait {
				continue
			}
			lastInit = now
			if hs, err := c.sendInit(now, c.freshCookie()); err == nil {
				c.mu.Lock()
				c.pending = hs
				c.mu.Unlock()
			}
			continue
		}
		if now.Sub(lastKeepalive) >= core.KeepaliveEvery {
			if out, err := s.Seal(nil, now); err == nil {
				c.send(out)
				lastKeepalive = now
			}
		}
	}
}

func index() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint32(b[:]) | 1
}

// followGateway keeps the route to the node going through the network's current gateway. On -route-all everything
// else goes into the tunnel, so when the device moves to another network (Wi-Fi to mobile data) this route must
// move too, or the tunnel's own packets would try to enter the tunnel.
func (c *client) followGateway() {
	out, _ := exec.Command("ip", "-4", "route", "show", "default").Output()
	f := strings.Fields(string(out))
	gw := ""
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "via" {
			gw = f[i+1]
			break
		}
	}
	if gw == "" || gw == c.gw {
		return
	}
	if err := exec.Command("ip", "route", "replace", c.srv.IP.String()+"/32", "via", gw).Run(); err == nil {
		if c.gw != "" {
			log.Printf("network changed: reaching the node through %s now", gw)
		}
		c.gw = gw
	}
}

// routeIPv6 sets up IPv6 on the tunnel. With an IPv6 tunnel address it is routed like IPv4. Without one, and with
// -route-all, IPv6 is blocked instead: otherwise it would leave outside the tunnel, revealing the device's real
// address (an IPv6 leak). It returns what undoes the routes that would outlive the tunnel interface.
func (c *client) routeIPv6(ifname string, routeAll bool) func() {
	ip6 := func(args ...string) { _ = exec.Command("ip", append([]string{"-6"}, args...)...).Run() }
	if c.ip6.IsValid() {
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+ifname+"/disable_ipv6", []byte("0"), 0o644)
		ip6("addr", "replace", c.ip6.String()+"/128", "dev", ifname)
		ip6("route", "replace", netip.PrefixFrom(c.ip6, 64).Masked().String(), "dev", ifname)
		if routeAll {
			ip6("route", "replace", "::/1", "dev", ifname)
			ip6("route", "replace", "8000::/1", "dev", ifname)
		}
		return func() {} // these go with the interface
	}
	if !routeAll {
		return func() {}
	}
	ip6("route", "replace", "unreachable", "::/1")
	ip6("route", "replace", "unreachable", "8000::/1")
	log.Printf("IPv6: the node offers none, so IPv6 is blocked while connected (no leak around the tunnel)")
	return func() {
		ip6("route", "del", "unreachable", "::/1")
		ip6("route", "del", "unreachable", "8000::/1")
	}
}

// useDNS points the system's DNS at the node's resolvers on the tunnel link (systemd-resolved), so lookups go
// through the tunnel instead of leaking to the local network's resolver.
func useDNS(ifname string, dns []netip.Addr) {
	if len(dns) == 0 {
		return
	}
	args := []string{"dns", ifname}
	for _, d := range dns {
		args = append(args, d.String())
	}
	if exec.Command("resolvectl", args...).Run() == nil && exec.Command("resolvectl", "domain", ifname, "~.").Run() == nil {
		return
	}
	log.Printf("DNS: set %v as the resolver yourself (no systemd-resolved here), or lookups bypass the tunnel", dns)
}
