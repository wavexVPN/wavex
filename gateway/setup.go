//go:build linux

package main

// Running your own WAVEX server. `setup` turns a Linux machine into a WAVEX server (service, NAT, firewall port,
// node key); `add`, `remove` and `list` manage the devices allowed to connect, and `add` writes the file a device
// connects with: `wavex up -config NAME.wavex`.

import (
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

type setupInfo struct {
	Endpoint string `json:"endpoint"` // host:port devices connect to
}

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
}

type peerDoc struct {
	Peers []peerEntry `json:"peers"`
}

func setupCmd(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "public address devices connect to, host or host:port (default: this server's public IP)")
	port := fs.Int("port", 51900, "UDP port")
	dns := fs.String("dns", "1.1.1.1,9.9.9.9", "DNS servers sent to devices (IPv4, comma-separated)")
	allowLAN := fs.Bool("allow-lan", false, "let devices reach private networks behind this server (10/8, 172.16/12, 192.168/16, 100.64/10)")
	_ = fs.Parse(args)
	if err := setup(*endpoint, *port, *dns, *allowLAN); err != nil {
		fail(err)
	}
}

func setup(endpoint string, port int, dns string, allowLAN bool) error {
	if os.Geteuid() != 0 {
		return errors.New("setup must run as root (sudo wavex-gateway setup)")
	}
	for _, bin := range []string{"systemctl", "iptables", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("%s not found: WAVEX setup needs systemd, iptables and iproute2 (Debian/Ubuntu: apt install iptables iproute2)", bin)
		}
	}
	if _, err := parseDNS(dns); err != nil {
		return err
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
	if endpoint == "" {
		if endpoint, err = publicIP(); err != nil {
			return fmt.Errorf("%w; pass -endpoint with this server's public IP or domain", err)
		}
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		endpoint = net.JoinHostPort(endpoint, fmt.Sprint(port))
	}
	b, _ := json.MarshalIndent(setupInfo{Endpoint: endpoint}, "", "  ")
	if err := writeFileAtomic(setupFile, append(b, '\n'), 0o600); err != nil {
		return err
	}

	if err := os.WriteFile("/etc/sysctl.d/90-wavex.conf", []byte("net.ipv4.ip_forward=1\n"), 0o644); err != nil {
		return err
	}
	// now, without the sysctl command (minimal Debian has none); the file above applies it at every boot
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enable IP forwarding: %w", err)
	}
	if err := os.WriteFile(natUnit, []byte(natUnitContent(defaultInterface(), allowLAN)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(gatewayUnit, []byte(gatewayUnitContent(bin, port, dns)), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(string(out), "Status: active") {
		_ = run1("ufw", "allow", fmt.Sprintf("%d/udp", port))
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

	fmt.Printf(`
  WAVEX server is running.

  endpoint   %s (UDP; open it in your cloud firewall too)
  node key   %s

  Add a device:      sudo wavex-gateway add phone
  Then on it:        sudo wavex up -config phone.wavex -route-all
  Check the server:  sudo wavex-gateway status

`, endpoint, core.EncodeKey(kp.Public))
	return nil
}

func gatewayUnitContent(bin string, port int, dns string) string {
	return `[Unit]
Description=WAVEX gateway
After=network-online.target wavex-nat.service
Wants=network-online.target

[Service]
ExecStart=` + bin + ` run -key ` + serverKey + ` -peers ` + peersFile + ` -listen :` + fmt.Sprint(port) + ` -dns ` + dns + `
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

// natUnitContent: devices reach the internet through this server (masquerade), TCP MSS is clamped so TCP doesn't
// stall on low-MTU paths, and the forwarding rules go first so a host firewall's DROP policy (Docker, ufw) can't
// swallow tunnel traffic. Each rule is checked before it's added, so restarting the unit never duplicates one.
//
// Devices never reach link-local addresses (169.254.0.0/16: the cloud metadata service, which can hand out the
// server's credentials) and, unless allowLAN, not the private networks behind the server either: a device gets the
// internet, not the operator's LAN. The DROPs are inserted last, so they sit above the ACCEPT.
func natUnitContent(iface string, allowLAN bool) string {
	rules := []string{
		"-t nat %s POSTROUTING -s " + tunnelNet + " -o " + iface + " -j MASQUERADE",
		"%s FORWARD -s " + tunnelNet + " -j ACCEPT",
		"%s FORWARD -d " + tunnelNet + " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-t mangle %s FORWARD -s " + tunnelNet + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"-t mangle %s FORWARD -d " + tunnelNet + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
	}
	blocked := []string{"169.254.0.0/16"}
	if !allowLAN {
		blocked = append(blocked, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
	}
	for _, n := range blocked {
		rules = append(rules, "%s FORWARD -s "+tunnelNet+" -d "+n+" -j DROP")
	}
	var up, down []string
	for _, r := range rules {
		add := "-I"
		if strings.HasPrefix(r, "-t nat") || strings.HasPrefix(r, "-t mangle") {
			add = "-A"
		}
		up = append(up, fmt.Sprintf("iptables "+r+" 2>/dev/null || iptables "+r, "-C", add))
		down = append(down, fmt.Sprintf("iptables "+r+" 2>/dev/null; true", "-D"))
	}
	return "[Unit]\nDescription=WAVEX NAT and forwarding\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
		"ExecStart=/bin/sh -c '" + strings.Join(up, "; ") + "'\n" +
		"ExecStop=/bin/sh -c '" + strings.Join(down, "; ") + "'\n\n[Install]\nWantedBy=multi-user.target\n"
}

func addCmd(args []string) {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	pub := fs.String("key", "", "the device's public key, if it made its own (wavex genkey); otherwise one is created")
	out := fs.String("o", "", "where to write the device file (default NAME.wavex; - for stdout)")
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
	ip, err := addDevice(peersFile, name, *pub)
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
	fmt.Printf("%-20s %-15s %s\n", "NAME", "TUNNEL IP", "PUBLIC KEY")
	for _, p := range doc.Peers {
		fmt.Printf("%-20s %-15s %s\n", p.Name, p.IP, p.PublicKey)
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
func addDevice(path, name, pub string) (netip.Addr, error) {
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
	doc.Peers = append(doc.Peers, peerEntry{Name: name, PublicKey: pub, IP: ip.String()})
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
