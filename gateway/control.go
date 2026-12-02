//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// defaultControl is the root-only socket the `wavex` command talks to. It lives in the service's own runtime
// directory, so nothing else on the node (and nothing on the network) can reach it.
const defaultControl = "/run/wavex/control.sock"

// ── logging switches ───────────────────────────────────────────────────────────────────────────────────

// logSwitches decides what the server writes to its log. Both switches are off by default, so per-device lines
// (keys, real addresses) appear only while an operator has turned them on to troubleshoot.
//
//   - logging.json, written by the operator or their control plane
//   - `wavex-gateway debug on`: both switches on for a limited time, then back to logging.json
type logSwitches struct {
	mu         sync.Mutex
	fileServer bool
	fileHS     bool
	debugUntil time.Time
	wasDebug   bool
	srv, hs    atomic.Bool // effective, read on the hot path
}

// LogState is what `wavex status` and the control socket report.
type LogState struct {
	Server     bool      `json:"server"`
	Handshakes bool      `json:"handshakes"`
	Config     bool      `json:"config"` // switched on in logging.json
	DebugUntil time.Time `json:"debug_until,omitempty"`
}

func (l *logSwitches) load(path string) {
	var doc loggingFile
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &doc) // a broken file means off, the safe default
	}
	l.mu.Lock()
	l.fileServer, l.fileHS, l.debugUntil = doc.Server, doc.Handshakes, doc.DebugUntil
	l.applyLocked()
	l.mu.Unlock()
}

// loggingFile is /etc/wavex/logging.json: the two switches, and debug_until, written by `wavex-gateway debug on`
// (the service can't write /etc, so the command does) so debug logging outlives restarts and reboots until it
// expires.
type loggingFile struct {
	Server     bool      `json:"server"`
	Handshakes bool      `json:"handshakes"`
	DebugUntil time.Time `json:"debug_until,omitzero"`
}

func (l *logSwitches) applyLocked() {
	debug := time.Now().Before(l.debugUntil)
	if l.wasDebug && !debug {
		log.Printf("debug logging ended")
	}
	l.wasDebug = debug
	l.srv.Store(l.fileServer || debug)
	l.hs.Store(l.fileHS || debug)
}

func (l *logSwitches) state() LogState {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LogState{Server: l.srv.Load(), Handshakes: l.hs.Load(), Config: l.fileServer || l.fileHS}
	if time.Now().Before(l.debugUntil) {
		st.DebugUntil = l.debugUntil
	}
	return st
}

func (l *logSwitches) describe() string {
	st := l.state()
	switch {
	case !st.Server && !st.Handshakes:
		return "off (no per-device logs)"
	case !st.DebugUntil.IsZero():
		return "debug, until " + st.DebugUntil.Format("15:04:05")
	default:
		return fmt.Sprintf("server=%v handshakes=%v (from logging.json)", st.Server, st.Handshakes)
	}
}

func (l *logSwitches) server(format string, args ...any) {
	if l.srv.Load() {
		log.Printf(format, args...)
	}
}

func (l *logSwitches) handshake(format string, args ...any) {
	if l.hs.Load() {
		log.Printf("handshake "+format, args...)
	}
}

// ── control socket ─────────────────────────────────────────────────────────────────────────────────────

type controlRequest struct {
	Cmd string `json:"cmd"` // status | users | debug | reload
}

type controlReply struct {
	Error   string    `json:"error,omitempty"`
	Status  *Status   `json:"status,omitempty"`
	Users   []User    `json:"users,omitempty"`
	Logging *LogState `json:"logging,omitempty"`
}

// Status is the node at a glance.
type Status struct {
	PublicKey  string    `json:"public_key"`
	Listen     string    `json:"listen"`
	Interface  string    `json:"interface"`
	Address    string    `json:"address"`
	DNS        []string  `json:"dns"`
	Workers    int       `json:"workers"`
	Started    time.Time `json:"started"`
	Authorized int       `json:"authorized"`
	Connected  int       `json:"connected"`
	Handshakes uint64    `json:"handshakes"`
	Rejected   uint64    `json:"rejected"`
	Dropped    uint64    `json:"dropped"` // handshakes shed while the workers were saturated
	Cookies    uint64    `json:"cookies"`
	RxBytes    uint64    `json:"rx_bytes"`
	TxBytes    uint64    `json:"tx_bytes"`
	RxPackets  uint64    `json:"rx_packets"`
	TxPackets  uint64    `json:"tx_packets"`
	Goroutines int       `json:"goroutines"`
	HeapMB     float64   `json:"heap_mb"`
	Logging    LogState  `json:"logging"`
}

// User is one connected device. Its real address is shown live only; it's never written anywhere.
type User struct {
	Key           string    `json:"key"`
	Name          string    `json:"name,omitempty"`
	Device        string    `json:"device,omitempty"` // OS and client, as the device reports it
	TunnelIP      string    `json:"tunnel_ip"`
	Endpoint      string    `json:"endpoint"`
	Since         time.Time `json:"since"`
	LastHandshake time.Time `json:"last_handshake"`
	LastSeen      time.Time `json:"last_seen"`
	RxBytes       uint64    `json:"rx_bytes"`
	TxBytes       uint64    `json:"tx_bytes"`
}

func (s *server) serveControl() {
	path := s.cfg.control
	_ = os.MkdirAll(dirOf(path), 0o700)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		log.Printf("control socket: %v (the wavex command won't reach this server)", err)
		return
	}
	_ = os.Chmod(path, 0o600)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go s.answer(c)
	}
}

func (s *server) answer(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var req controlRequest
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		return
	}
	var rep controlReply
	switch req.Cmd {
	case "status":
		st := s.status()
		rep.Status = &st
	case "users":
		rep.Users = s.users()
	case "debug": // logging.json changed: apply it now rather than at the next 10 s poll
		s.logs.load(s.cfg.logging)
		st := s.logs.state()
		if !st.DebugUntil.IsZero() {
			log.Printf("debug logging on until %s (wavex-gateway debug)", st.DebugUntil.Format("15:04"))
		}
		rep.Logging = &st
	case "reload": // wavex-gateway add/remove: the change applies now, not at the next 10 s poll
		if err := s.loadPeers(s.cfg.peers); err != nil {
			rep.Error = err.Error()
		}
	default:
		rep.Error = "unknown command " + req.Cmd
	}
	_ = json.NewEncoder(c).Encode(rep)
}

func (s *server) status() Status {
	var ms runtimeMem
	ms.read()
	s.mu.Lock()
	authorized := len(s.allowed)
	s.mu.Unlock()
	dns := make([]string, len(s.cfg.dns))
	for i, d := range s.cfg.dns {
		dns[i] = d.String()
	}
	return Status{
		PublicKey: s.pub, Listen: s.cfg.listen, Interface: s.cfg.ifname, Address: s.cfg.addr, DNS: dns, Workers: s.cfg.workers,
		Started: s.started, Authorized: authorized, Connected: len(s.users()),
		Handshakes: s.hsOK.Load(), Rejected: s.hsRejected.Load(), Dropped: s.hsDropped.Load(), Cookies: s.cookies.Load(),
		RxBytes: s.rxBytes.Load(), TxBytes: s.txBytes.Load(), RxPackets: s.rxPkts.Load(), TxPackets: s.txPkts.Load(),
		Goroutines: ms.goroutines, HeapMB: ms.heapMB, Logging: s.logs.state(),
	}
}

// users lists devices with a confirmed session, most recently active first.
func (s *server) users() []User {
	s.mu.Lock()
	peers := make([]*peer, 0, len(s.byKey))
	for _, p := range s.byKey {
		peers = append(peers, p)
	}
	names := s.names
	s.mu.Unlock()
	out := make([]User, 0, len(peers))
	for _, p := range peers {
		p.mu.Lock()
		cur, ep, info := p.current, p.endpoint, p.info
		p.mu.Unlock()
		if cur == nil {
			continue
		}
		u := User{Key: shortKey(p.key), Name: names[p.key], Device: info, TunnelIP: p.ip.String(), Since: p.since, LastHandshake: time.Unix(p.lastHandshake.Load(), 0),
			LastSeen: cur.LastReceive(), RxBytes: p.rx.Load(), TxBytes: p.tx.Load()}
		if ep != nil {
			u.Endpoint = ep.String()
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// ask sends one request to the running server's control socket (used by the wavex command).
func ask(path string, req controlRequest) (controlReply, error) {
	var rep controlReply
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return rep, fmt.Errorf("can't reach wavex-gateway at %s (is it running? are you root?): %w", path, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return rep, err
	}
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return rep, err
	}
	if rep.Error != "" {
		return rep, fmt.Errorf("%s", rep.Error)
	}
	return rep, nil
}
