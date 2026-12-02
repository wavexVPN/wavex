// wavex-loadtest — connects many simulated devices to one WAVEX node at once and keeps them talking,
// to measure what the node spends and what devices feel. A test tool; it never runs on production gateways.
//
//	wavex-loadtest genpeers -n 2000 -keys /tmp/devices.keys -peers /tmp/peers.json   # copy peers.json to the node
//	wavex-loadtest run -keys /tmp/devices.keys -server NODE:51900 -server-key KEY [-ping 1s] [-for 30s]
//
// Each device has its own UDP socket and does a real handshake (answering cookies when the node is busy), then
// sends an ICMP echo to the node's tunnel address every -ping and times the reply.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wavexvpn/wavex/core"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: wavex-loadtest genpeers|run [flags]")
	}
	switch os.Args[1] {
	case "genpeers":
		fs := flag.NewFlagSet("genpeers", flag.ExitOnError)
		n := fs.Int("n", 2000, "devices")
		keys := fs.String("keys", "/tmp/devices.keys", "private keys out (one per line)")
		peers := fs.String("peers", "/tmp/peers.json", "peers.json out, for the node")
		_ = fs.Parse(os.Args[2:])
		genpeers(*n, *keys, *peers)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		keys := fs.String("keys", "/tmp/devices.keys", "device keys from genpeers")
		server := fs.String("server", "", "node host:port")
		serverKey := fs.String("server-key", "", "node public key")
		ping := fs.Duration("ping", time.Second, "each device pings this often")
		dur := fs.Duration("for", 30*time.Second, "how long devices stay connected after the last one is in")
		_ = fs.Parse(os.Args[2:])
		run(*keys, *server, *serverKey, *ping, *dur)
	}
}

func genpeers(n int, keysPath, peersPath string) {
	kf, err := os.Create(keysPath)
	if err != nil {
		log.Fatal(err)
	}
	defer kf.Close()
	type entry struct {
		PublicKey string `json:"public_key"`
		IP        string `json:"ip"`
	}
	var doc struct {
		Peers []entry `json:"peers"`
	}
	for i := 0; i < n; i++ {
		kp, err := core.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		ip := netip.AddrFrom4([4]byte{10, 69, byte(1 + (i+2)/250), byte(1 + (i+2)%250)})
		fmt.Fprintf(kf, "%s %s\n", core.EncodeKey(kp.Private), ip)
		doc.Peers = append(doc.Peers, entry{core.EncodeKey(kp.Public), ip.String()})
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(peersPath, b, 0o600); err != nil {
		log.Fatal(err)
	}
	log.Printf("%d devices: keys in %s, peers in %s", n, keysPath, peersPath)
}

type device struct {
	kp   core.KeyPair
	ip   netip.Addr
	conn *net.UDPConn
	sess atomic.Pointer[core.Session]
	seq  atomic.Uint32
	sent sync.Map // seq → time
}

var (
	connected, failed, cookies atomic.Int64
	rttMu                      sync.Mutex
	rtts                       []time.Duration
	lost                       atomic.Int64
)

func run(keysPath, server, serverKey string, ping, dur time.Duration) {
	srvPub, err := core.DecodeKey(serverKey)
	if err != nil {
		log.Fatal("server key: ", err)
	}
	ra, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		log.Fatal(err)
	}
	devs := loadDevices(keysPath)
	log.Printf("connecting %d devices to %s at once…", len(devs), server)
	start := time.Now()
	var wg sync.WaitGroup
	for _, d := range devs {
		wg.Add(1)
		go func(d *device) {
			defer wg.Done()
			if err := d.connect(ra, srvPub); err != nil {
				failed.Add(1)
				return
			}
			connected.Add(1)
			go d.receive()
		}(d)
	}
	wg.Wait()
	took := time.Since(start)
	log.Printf("connected %d, failed %d, in %s (cookies answered: %d)", connected.Load(), failed.Load(), took.Round(time.Millisecond), cookies.Load())

	// steady state: every device pings the node's tunnel address
	stop := time.After(dur)
	t := time.NewTicker(ping)
	defer t.Stop()
	rounds := 0
loop:
	for {
		select {
		case <-stop:
			break loop
		case <-t.C:
			rounds++
			for _, d := range devs {
				if s := d.sess.Load(); s != nil {
					d.ping(s)
				}
			}
		}
	}
	time.Sleep(2 * time.Second) // late replies
	rttMu.Lock()
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	n := len(rtts)
	pct := func(p float64) time.Duration {
		if n == 0 {
			return 0
		}
		return rtts[min(n-1, int(float64(n)*p))].Round(10 * time.Microsecond)
	}
	sent := int64(rounds) * connected.Load()
	log.Printf("pings: %d sent, %d answered, %d lost (%.2f%%); RTT p50 %s, p90 %s, p99 %s, max %s",
		sent, n, sent-int64(n), 100*float64(sent-int64(n))/float64(max(sent, 1)), pct(.5), pct(.9), pct(.99), pct(1))
	rttMu.Unlock()
}

func loadDevices(path string) []*device {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var out []*device
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var k, ip string
		if _, err := fmt.Sscan(sc.Text(), &k, &ip); err != nil {
			continue
		}
		priv, err := core.DecodeKey(k)
		if err != nil {
			log.Fatal(err)
		}
		kp, err := core.KeyPairFromPrivate(priv)
		if err != nil {
			log.Fatal(err)
		}
		out = append(out, &device{kp: kp, ip: netip.MustParseAddr(ip)})
	}
	return out
}

func (d *device) connect(ra *net.UDPAddr, srvPub [32]byte) error {
	c, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return err
	}
	d.conn = c
	buf := make([]byte, core.MaxPacket)
	var cookie []byte
	for attempt := 0; attempt < 8; attempt++ {
		init, hs, err := core.NewInitWithCookie(d.kp, srvPub[:], 1+uint32(attempt), time.Now(), cookie)
		if err != nil {
			return err
		}
		_, _ = c.Write(init)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		if core.PacketType(buf[:n]) == core.TypeCookie {
			if ck, err := hs.ReadCookie(buf[:n]); err == nil {
				cookie = ck
				cookies.Add(1)
			}
			continue
		}
		s, _, err := hs.Finish(buf[:n], time.Now())
		if err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Time{})
		d.sess.Store(s)
		if ka, err := s.Seal(nil, time.Now()); err == nil { // key confirmation
			_, _ = c.Write(ka)
		}
		return nil
	}
	return fmt.Errorf("no handshake")
}

// ping sends an ICMP echo from the device's tunnel IP to the node (10.69.0.1).
func (d *device) ping(s *core.Session) {
	seq := d.seq.Add(1)
	pkt := icmpEcho(d.ip, netip.MustParseAddr("10.69.0.1"), uint16(seq))
	d.sent.Store(uint16(seq), time.Now())
	if out, err := s.Seal(pkt, time.Now()); err == nil {
		_, _ = d.conn.Write(out)
	}
}

func (d *device) receive() {
	buf := make([]byte, core.MaxPacket)
	for {
		n, err := d.conn.Read(buf)
		if err != nil {
			return
		}
		s := d.sess.Load()
		if s == nil || core.PacketType(buf[:n]) != core.TypeData {
			continue
		}
		plain, err := s.OpenInPlace(buf[:n], time.Now())
		if err != nil || len(plain) < 28 || plain[9] != 1 || plain[20] != 0 { // IPv4, ICMP, echo reply
			continue
		}
		seq := binary.BigEndian.Uint16(plain[26:28])
		if v, ok := d.sent.LoadAndDelete(seq); ok {
			rttMu.Lock()
			rtts = append(rtts, time.Since(v.(time.Time)))
			rttMu.Unlock()
		}
	}
}

func icmpEcho(src, dst netip.Addr, seq uint16) []byte {
	p := make([]byte, 28+32)
	p[0], p[8], p[9] = 0x45, 64, 1 // IPv4, TTL, ICMP
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))
	p[20] = 8 // echo request
	binary.BigEndian.PutUint16(p[24:26], 0x1157)
	binary.BigEndian.PutUint16(p[26:28], seq)
	binary.BigEndian.PutUint16(p[22:24], checksum(p[20:]))
	return p
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
