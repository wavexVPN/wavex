//go:build linux

package main

// Running your own WAVEX server. `setup` turns a Linux machine into a WAVEX server (service, NAT, firewall port,
// node key); `add`, `remove` and `list` manage the devices allowed to connect, and `add` writes the file a device
// connects with: `wavex up -config NAME.wavex`.

import (
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/wavexvpn/wavex/core"
)

const (
	etcDir      = "/etc/wavex"
	serverKey   = etcDir + "/server.key"
	peersFile   = etcDir + "/peers.json"
	setupFile   = etcDir + "/gateway.json" // what `add` needs to write device files: the public endpoint
	installBin  = "/usr/local/bin/wavex-gateway"
	packagedBin = "/usr/bin/wavex-gateway"
	gatewayUnit = "/etc/systemd/system/wavex-gateway.service"
	natUnit     = "/etc/systemd/system/wavex-nat.service"
	tunnelNet   = "10.69.0.0/16" // the node is .1; devices get the next free address
)

// deviceFile is what `add` writes and `wavex up -config` reads.
type deviceFile struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key,omitempty"` // empty when the device brought its own key (add -key)
	Server     string `json:"server"`
	ServerKey  string `json:"server_key"`
}

type peerEntry struct {
	Name      string `json:"name,omitempty"`
	PublicKey string `json:"public_key"`
	IP        string `json:"ip"`
	RateMbit  *int   `json:"rate_mbit,omitempty"` // this device's speed limit (Mbit/s; 0: none); absent: the server's
}

type peerDoc struct {
	Peers []peerEntry `json:"peers"`
}

// setupInfo is /etc/wavex/gateway.json: everything setup decided. Running setup again keeps each setting unless
// its flag is given, so a re-run never quietly changes a port, the DNS servers or devices' addresses.
type setupInfo struct {
	Endpoint   string `json:"endpoint"`                // host:port devices connect to
	Port       int    `json:"port,omitempty"`          // UDP port the server listens on
	DNS        string `json:"dns,omitempty"`           // DNS servers sent to devices
	AllowLAN   bool   `json:"allow_lan,omitempty"`     // devices may reach private networks behind the server
	IPv6Prefix string `json:"ipv6_prefix,omitempty"`   // the tunnel's IPv6 /64, kept so devices keep their addresses
	RateMbit   int    `json:"rate_mbit,omitempty"`     // default speed limit per device and direction (0: none)
	Metrics    string `json:"metrics,omitempty"`       // Prometheus listen address (empty: off)
	NoPing     bool   `json:"telemetry_off,omitempty"` // the anonymous daily ping is switched off
}

func setupCmd(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "public address devices connect to, host or host:port (default: this server's public IP)")
	port := fs.Int("port", 51900, "UDP port")
	dns := fs.String("dns", "1.1.1.1,9.9.9.9", "DNS servers sent to devices (comma-separated, up to 4)")
	allowLAN := fs.Bool("allow-lan", false, "let devices reach private networks behind this server (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7)")
	ipv6 := fs.String("ipv6", "auto", "IPv6 inside the tunnel: auto (when this server has IPv6 internet; kept once on), on or off")
	rate := fs.Int("rate", 0, "speed limit per device, Mbit/s in each direction (0: none; add -rate sets one device)")
	metrics := fs.String("metrics", "", "serve Prometheus metrics on this address, e.g. 127.0.0.1:9101 (empty: off)")
	telemetry := fs.String("telemetry", "", "anonymous daily ping (version, OS, device counts; no addresses or keys): on or off (kept)")
	_ = fs.Parse(args)
	if *ipv6 != "auto" && *ipv6 != "on" && *ipv6 != "off" {
		fail(fmt.Errorf("-ipv6: auto, on or off, not %q", *ipv6))
	}
	// start from the last setup; flags given now override it
	var info setupInfo
	_ = readJSON(setupFile, &info)
	prev := info
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["port"] || info.Port == 0 {
		info.Port = *port
	}
	if given["dns"] || info.DNS == "" {
		info.DNS = *dns
	}
	if given["allow-lan"] {
		info.AllowLAN = *allowLAN
	}
	if given["rate"] {
		info.RateMbit = *rate
	}
	if given["metrics"] {
		info.Metrics = *metrics
	}
	if given["telemetry"] {
		switch *telemetry {
		case "on":
			info.NoPing = false
		case "off":
			info.NoPing = true
		default:
			fail(fmt.Errorf("-telemetry: use on or off"))
		}
	}
	switch {
	case given["endpoint"]:
		info.Endpoint = *endpoint
	case given["port"] && info.Endpoint != "": // same host, new port
		if host, _, err := net.SplitHostPort(info.Endpoint); err == nil {
			info.Endpoint = host
		}
	}
	if err := setup(prev, info, *ipv6); err != nil {
		fail(err)
	}
}

func setup(prev, info setupInfo, ipv6 string) error {
	if os.Geteuid() != 0 {
		return errors.New("setup must run as root (sudo wavex-gateway setup)")
	}
	for _, bin := range []string{"systemctl", "iptables", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("%s not found: WAVEX setup needs systemd, iptables and iproute2 (Debian/Ubuntu: apt install iptables iproute2)", bin)
		}
	}
	if _, err := parseDNS(info.DNS); err != nil {
		return err
	}
	if info.RateMbit < 0 {
		return errors.New("-rate: Mbit/s, 0 or more")
	}
	bin, err := installSelf()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(etcDir, 0o700); err != nil {
		return err
	}
	kp, err := core.WriteKeyFile(serverKey) // keeps an existing key: devices trust it
	if err != nil {
		return err
	}
	if _, err := os.Stat(peersFile); err != nil {
		if err := writeFileAtomic(peersFile, []byte(`{"peers":[]}`+"\n"), 0o600); err != nil {
			return err
		}
	}
	if info.Endpoint == "" {
		if info.Endpoint, err = publicIP(); err != nil {
			return fmt.Errorf("%w; pass -endpoint with this server's public IP or domain", err)
		}
	}
	if _, _, err := net.SplitHostPort(info.Endpoint); err != nil {
		info.Endpoint = net.JoinHostPort(info.Endpoint, fmt.Sprint(info.Port))
	}
	_, has6 := defaultRoute6()
	// auto: on when this server has IPv6, and kept once set up, so running setup again never changes devices' addresses
	switch want := ipv6 == "on" || (ipv6 == "auto" && (has6 || info.IPv6Prefix != "")); {
	case !want:
		info.IPv6Prefix = ""
	case !has("ip6tables"):
		if ipv6 == "on" {
			return errors.New("-ipv6 on needs ip6tables (Debian/Ubuntu: apt install iptables)")
		}
		info.IPv6Prefix = ""
	default:
		info.IPv6Prefix = cmp.Or(info.IPv6Prefix, randomULA())
	}
	if err := writeJSON(setupFile, info); err != nil {
		return err
	}

	sysctl := "net.ipv4.ip_forward=1\n"
	if info.IPv6Prefix != "" {
		sysctl += "net.ipv6.conf.all.forwarding=1\n"
	}
	if err := os.WriteFile("/etc/sysctl.d/90-wavex.conf", []byte(sysctl), 0o644); err != nil {
		return err
	}
	if err := enableForwarding(info.IPv6Prefix != ""); err != nil {
		return err
	}
	if prev.AllowLAN != info.AllowLAN || prev.IPv6Prefix != info.IPv6Prefix {
		_ = applyFirewall(prev, false) // the old rules; the restart below adds the new ones
	}
	if err := os.WriteFile(natUnit, []byte(natUnitContent(bin)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(gatewayUnit, []byte(gatewayUnitContent(bin, info)), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(string(out), "Status: active") {
		_ = run1("ufw", "allow", fmt.Sprintf("%d/udp", info.Port))
	}
	for _, step := range [][]string{
		{"daemon-reload"},
		{"enable", "wavex-nat", "wavex-gateway"},
		{"restart", "wavex-nat"}, // re-applies the rules (an earlier setup may have used another interface)
		{"restart", "wavex-gateway"},
	} {
		if err := run1("systemctl", step...); err != nil {
			return err
		}
	}
	time.Sleep(time.Second)
	if systemd("is-active", "--quiet", service) != nil {
		return errors.New("wavex-gateway did not start; see: wavex-gateway logs")
	}

	limit := "none"
	if info.RateMbit > 0 {
		limit = fmt.Sprintf("%d Mbit/s per device", info.RateMbit)
	}
	fmt.Printf(`
  WAVEX server is running.

  endpoint   %s (UDP; open it in your cloud firewall too)
  node key   %s
  IPv6       %s
  speed      %s
  metrics    %s
  telemetry  %s

  Add a device:      sudo wavex-gateway add phone
  Then on it:        sudo wavex up -config phone.wavex -route-all
  Check the server:  sudo wavex-gateway status

`, info.Endpoint, core.EncodeKey(kp.Public), cmp.Or(info.IPv6Prefix, "off (this server has no IPv6 route; devices on -route-all block IPv6)"),
		limit, cmp.Or(info.Metrics, "off"), pingState(info.NoPing))
	return nil
}

func pingState(off bool) string {
	if off {
		return "off"
	}
	return "on: an anonymous daily ping (version, OS, device counts; no addresses or keys). Off: setup -telemetry off"
}

// enableForwarding turns on IP forwarding now, without the sysctl command (minimal Debian has none). A setting
// that is already on is left alone: in a container /proc/sys is read-only, and docker run --sysctl set it.
func enableForwarding(ipv6 bool) error {
	files := []string{"/proc/sys/net/ipv4/ip_forward"}
	if ipv6 {
		files = append(files, "/proc/sys/net/ipv6/conf/all/forwarding")
	}
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == "1" {
			continue
		}
		if err := os.WriteFile(f, []byte("1\n"), 0o644); err != nil {
			return fmt.Errorf("enable forwarding (%s): %w", f, err)
		}
	}
	return nil
}

// runArgs is the server's command line for a setup.
func runArgs(info setupInfo) string {
	a := " -key " + serverKey + " -peers " + peersFile + " -listen :" + fmt.Sprint(info.Port) + " -dns " + info.DNS
	if info.IPv6Prefix != "" {
		a += " -addr6 " + info.IPv6Prefix
	}
	if info.RateMbit > 0 {
		a += " -rate " + fmt.Sprint(info.RateMbit)
	}
	if info.Metrics != "" {
		a += " -metrics " + info.Metrics
	}
	if info.NoPing {
		a += " -telemetry=false"
	}
	return a
}

func gatewayUnitContent(bin string, info setupInfo) string {
	return `[Unit]
Description=WAVEX gateway
After=network-online.target wavex-nat.service
Wants=network-online.target

[Service]
ExecStart=` + bin + ` run` + runArgs(info) + `
Restart=always
RestartSec=5
LimitNOFILE=65536
# Sandbox: it only needs to run the tunnel, read its key and device list, and write /run/wavex.
RuntimeDirectory=wavex
StateDirectory=wavex
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
`
}

// natUnitContent: the firewall rules come from `wavex-gateway firewall`, which reads gateway.json and finds the
// network interfaces when it runs, so they follow the current setup and survive an interface being renamed.
func natUnitContent(bin string) string {
	return "[Unit]\nDescription=WAVEX NAT and forwarding\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
		"ExecStart=" + bin + " firewall up\n" +
		"ExecStop=" + bin + " firewall down\n\n[Install]\nWantedBy=multi-user.target\n"
}

func addCmd(args []string) {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	pub := fs.String("key", "", "the device's public key, if it made its own (wavex genkey); otherwise one is created")
	out := fs.String("o", "", "where to write the device file (default NAME.wavex; - for stdout)")
	rate := fs.Int("rate", -1, "this device's speed limit, Mbit/s in each direction (0: none; default: the server's)")
	name, rest := nameArg(args)
	_ = fs.Parse(rest)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	var info setupInfo
	if err := readJSON(setupFile, &info); err != nil {
		fail(fmt.Errorf("%w (run: sudo wavex-gateway setup)", err))
	}
	node, err := core.LoadKeyFile(serverKey)
	if err != nil {
		fail(err)
	}
	dev := deviceFile{Name: name, Server: info.Endpoint, ServerKey: core.EncodeKey(node.Public)}
	if *pub == "" {
		kp, err := core.GenerateKeyPair()
		if err != nil {
			fail(err)
		}
		*pub, dev.PrivateKey = core.EncodeKey(kp.Public), core.EncodeKey(kp.Private)
	}
	var limit *int
	if *rate >= 0 {
		limit = rate
	}
	ip, err := addDevice(peersFile, name, *pub, limit)
	if err != nil {
		fail(err)
	}
	reload()

	b, _ := json.MarshalIndent(dev, "", "  ")
	b = append(b, '\n')
	if *out == "-" {
		os.Stdout.Write(b)
		return
	}
	if *out == "" {
		*out = name + ".wavex"
	}
	if err := writeFileAtomic(*out, b, 0o600); err != nil {
		fail(err)
	}
	fmt.Printf("%s added as %s. Device file: %s\n", name, ip, *out)
	if dev.PrivateKey != "" {
		fmt.Println("It holds the device's private key: copy it to the device only, then delete it here.")
	}
	fmt.Printf("On the device:  sudo wavex up -config %s -route-all\n", *out)
}

func removeCmd(args []string) {
	name, _ := nameArg(args)
	if err := removeDevice(peersFile, name); err != nil {
		fail(err)
	}
	reload()
	fmt.Printf("%s removed and disconnected\n", name)
}

func listCmd([]string) {
	var doc peerDoc
	if err := readJSON(peersFile, &doc); err != nil {
		fail(err)
	}
	if len(doc.Peers) == 0 {
		fmt.Println("no devices yet: sudo wavex-gateway add NAME")
		return
	}
	fmt.Printf("%-20s %-15s %-10s %s\n", "NAME", "TUNNEL IP", "SPEED", "PUBLIC KEY")
	for _, p := range doc.Peers {
		speed := "server's"
		if p.RateMbit != nil {
			speed = cmp.Or(map[bool]string{true: "unlimited"}[*p.RateMbit == 0], fmt.Sprintf("%d Mbit/s", *p.RateMbit))
		}
		fmt.Printf("%-20s %-15s %-10s %s\n", p.Name, p.IP, speed, p.PublicKey)
	}
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// nameArg takes the device name from the front of args (so `add phone -key …` works as well as `add -key … phone`).
func nameArg(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

// addDevice allows a device: a unique name and key, and the first free tunnel address after the node's own.
func addDevice(path, name, pub string, rateMbit *int) (netip.Addr, error) {
	if !validName.MatchString(name) {
		return netip.Addr{}, fmt.Errorf("device name %q: use 1-32 letters, digits, '.', '_' or '-'", name)
	}
	if _, err := core.DecodeKey(pub); err != nil {
		return netip.Addr{}, err
	}
	var doc peerDoc
	if err := readJSON(path, &doc); err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{}
	for _, p := range doc.Peers {
		if p.Name == name {
			return netip.Addr{}, fmt.Errorf("a device named %q exists (wavex-gateway remove %s first)", name, name)
		}
		if p.PublicKey == pub {
			return netip.Addr{}, fmt.Errorf("that key is already allowed as %q", p.Name)
		}
		if ip, err := netip.ParseAddr(p.IP); err == nil {
			used[ip] = true
		}
	}
	ip, err := nextFree(netip.MustParsePrefix(tunnelNet), used)
	if err != nil {
		return ip, err
	}
	doc.Peers = append(doc.Peers, peerEntry{Name: name, PublicKey: pub, IP: ip.String(), RateMbit: rateMbit})
	return ip, writeJSON(path, doc)
}

func removeDevice(path, name string) error {
	var doc peerDoc
	if err := readJSON(path, &doc); err != nil {
		return err
	}
	kept := doc.Peers[:0]
	for _, p := range doc.Peers {
		if p.Name != name {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(doc.Peers) {
		return fmt.Errorf("no device named %q (see: wavex-gateway list)", name)
	}
	doc.Peers = kept
	return writeJSON(path, doc)
}

// nextFree: the first address in the network that isn't the network address, the node (.1), the broadcast
// address or already used.
func nextFree(network netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	for ip := network.Addr().Next().Next(); network.Contains(ip.Next()); ip = ip.Next() {
		if !used[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free addresses left in %s", network)
}

// reload asks the running service to apply the device list now; if it isn't running it reads the list at start.
func reload() {
	if rep, err := ask(defaultControl, controlRequest{Cmd: "reload"}); err == nil && rep.Error != "" {
		fmt.Fprintln(os.Stderr, "wavex-gateway: reload:", rep.Error)
	}
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	return writeFileAtomic(path, append(b, '\n'), 0o600)
}

// writeFileAtomic: the service never reads a half-written file.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func has(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

func run1(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %v\n%s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installSelf returns the path the service runs. A packaged binary (/usr/bin, kept current by apt) runs where it
// is; any other copy, such as one install.sh downloaded, is copied to /usr/local/bin first.
func installSelf() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return "", err
	}
	if self == packagedBin || self == installBin {
		return self, nil
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	return installBin, writeFileAtomic(installBin, b, 0o755)
}

func uninstallCmd(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	purge := fs.Bool("purge", false, "also delete /etc/wavex: the node key and the device list (devices can't connect again)")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		fail(errors.New("uninstall must run as root"))
	}
	uninstall(*purge)
	fmt.Println("WAVEX gateway removed.")
	if !*purge {
		fmt.Println("Kept " + etcDir + " (node key and devices); wavex-gateway uninstall -purge deletes it too.")
	}
}

// uninstall stops the service and removes what setup added; stopping wavex-nat takes its firewall rules with it.
// IP forwarding stays on until the next reboot, since other software may rely on it.
func uninstall(purge bool) {
	_ = run1("systemctl", "disable", "--now", "wavex-gateway", "wavex-nat")
	for _, f := range []string{gatewayUnit, natUnit, "/etc/sysctl.d/90-wavex.conf", installBin} {
		_ = os.Remove(f) // installBin only exists for script installs; apt removes its own binary
	}
	_ = run1("systemctl", "daemon-reload")
	if purge {
		_ = os.RemoveAll(etcDir)
		_ = os.RemoveAll("/var/lib/wavex") // handshake timestamps
	}
}

// defaultRoute6 reports whether this server has an IPv6 default route, and through which interface.
func defaultRoute6() (string, bool) {
	out, _ := exec.Command("ip", "-6", "-o", "route", "show", "default").Output()
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1], true
		}
	}
	return "", false
}

// randomULA is a fresh unique local IPv6 /64 (RFC 4193: fd00::/8 with a random 40-bit global ID), so two WAVEX
// servers never hand out the same IPv6 addresses.
func randomULA() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return fmt.Sprintf("fd%02x:%02x%02x:%02x%02x::/64", b[0], b[1], b[2], b[3], b[4])
}

func defaultInterface() string {
	out, _ := exec.Command("ip", "-o", "route", "show", "default").Output()
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return "eth0"
}

// publicIP asks an HTTPS echo service, then falls back to the first public address on an interface.
func publicIP() (string, error) {
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	if resp, err := hc.Get("https://api.ipify.org"); err == nil {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		if ip, err := netip.ParseAddr(strings.TrimSpace(string(b))); err == nil {
			return ip.String(), nil
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			return n.IP.String(), nil
		}
	}
	return "", errors.New("couldn't find this server's public IP address")
}
