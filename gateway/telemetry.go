//go:build linux

package main

// An anonymous ping to the WAVEX project, a few minutes after the server starts and then once a day, so the project
// can see how WAVEX is used (how many servers, which versions and systems, roughly how big).
//
// Sent, and nothing else: a random install id (made on first start in the state directory, not derived from any
// key), the version, the OS name, the CPU architecture, how many devices are authorized and connected, hours since
// start, and whether the server runs in a container or with IPv6. Never addresses, keys, device names or traffic.
// The receiving end keeps the country the request came from, not the address.
//
// Off: `wavex-gateway setup -telemetry off` (kept across setups), `run -telemetry=false`, or WAVEX_TELEMETRY=off.

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const telemetryURL = "https://telemetry.wavevpn.me/v1/ping" // its own name, so the service behind it can move

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// stateDirOf: the directory of the -state file (/var/lib/wavex), where the install id is kept.
func stateDirOf(state string) string { return filepath.Dir(state) }

// telemetryOn: the -telemetry flag, unless WAVEX_TELEMETRY switches it off.
func telemetryOn(flag bool) bool {
	switch strings.ToLower(os.Getenv("WAVEX_TELEMETRY")) {
	case "off", "0", "false", "no":
		return false
	}
	return flag
}

// installID is this server's random id, kept in dir (made on first use); "" if it can't be kept.
func installID(dir string) string {
	path := filepath.Join(dir, "install-id")
	if b, err := os.ReadFile(path); err == nil && uuidRE.MatchString(strings.TrimSpace(string(b))) {
		return strings.TrimSpace(string(b))
	}
	var r [16]byte
	if _, err := rand.Read(r[:]); err != nil {
		return ""
	}
	r[6] = r[6]&0x0f | 0x40 // version 4
	r[8] = r[8]&0x3f | 0x80 // RFC 4122 variant
	id := fmt.Sprintf("%x-%x-%x-%x-%x", r[0:4], r[4:6], r[6:8], r[8:10], r[10:16])
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(path, []byte(id+"\n"), 0o600) != nil {
		return ""
	}
	return id
}

func osName() string {
	b, _ := os.ReadFile("/etc/os-release")
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func inContainer() bool {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

// telemetryPayload is exactly what a ping sends.
func telemetryPayload(id string, st Status, ipv6 bool, now time.Time) map[string]any {
	return map[string]any{
		"id": id, "version": version, "os": osName(), "arch": runtime.GOARCH,
		"devices": st.Authorized, "connected": st.Connected, "uptime_h": int(now.Sub(st.Started).Hours()),
		"container": inContainer(), "ipv6": ipv6,
	}
}

// telemetryLoop pings a few minutes after start and then every day; failures are silent and never retried sooner.
func (s *server) telemetryLoop(stateDir string, ipv6 bool) {
	id := installID(stateDir)
	if id == "" {
		return
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	time.Sleep(3 * time.Minute) // not on every restart while someone is still setting up
	for {
		body, _ := json.Marshal(telemetryPayload(id, s.status(), ipv6, time.Now()))
		if req, err := http.NewRequest(http.MethodPost, telemetryURL, strings.NewReader(string(body))); err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "wavex-gateway/"+version)
			if resp, err := hc.Do(req); err == nil {
				resp.Body.Close()
			}
		}
		time.Sleep(24 * time.Hour)
	}
}
