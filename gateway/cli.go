//go:build linux

package main

import (
	"cmp"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// The wavex-gateway command manages the node service:
//
//	wavex-gateway status                 the service, the node and its traffic at a glance
//	wavex-gateway users                  connected devices: tunnel IP, real address, since, last seen, traffic
//	wavex-gateway monitor                live view, refreshed every second (Ctrl+C to leave)
//	wavex-gateway logs [-f] [-n 100]     the service log (journald)
//	wavex-gateway start|stop|restart     the systemd service
//	wavex-gateway debug on [-for 60m]    log server events and every handshake for a while, then back to normal
//	wavex-gateway debug off | debug      switch debug logging off, or show what is logged now
func usage() {
	fmt.Fprint(os.Stderr, `usage: wavex-gateway <command>

  setup [-endpoint HOST] [-port 51900]   make this Linux server a WAVEX server (run once, as root)
  add NAME [-key PUBKEY] [-o FILE]       allow a device; writes NAME.wavex for it to connect with
  remove NAME                            disconnect a device and revoke it
  list                                   devices allowed on this server
  uninstall [-purge]                     stop and remove the server (-purge: also the key and devices)

  status                 the service, the node and its traffic at a glance
  users                  connected devices (tunnel IP, real address, traffic)
  monitor                live view, refreshed every second
  logs [-f] [-n 100]     the service log
  start | stop | restart the systemd service
  debug on [-for 60m]    log server events and every handshake for a while
  debug off | debug      switch debug logging off, or show what is logged

  genkey -key FILE       create the node key
  run [flags]            run the server (systemd does this)
  version                print the version
`)
}

const service = "wavex-gateway" // the systemd unit, named after the binary

func cli(cmd string, args []string) bool {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	control := fs.String("control", defaultControl, "control socket of the running server")
	switch cmd {
	case "status":
		_ = fs.Parse(args)
		active := systemd("is-active", "--quiet", service) == nil
		fmt.Printf("service   %s\n", map[bool]string{true: "active (running)", false: "not running"}[active])
		rep, err := ask(*control, controlRequest{Cmd: "status"})
		if err != nil {
			fail(err)
		}
		printStatus(*rep.Status)
	case "users", "peers":
		_ = fs.Parse(args)
		rep, err := ask(*control, controlRequest{Cmd: "users"})
		if err != nil {
			fail(err)
		}
		printUsers(rep.Users, nil, 0)
	case "monitor", "top":
		every := fs.Duration("every", time.Second, "refresh interval")
		_ = fs.Parse(args)
		monitor(*control, *every)
	case "logs":
		follow := fs.Bool("f", false, "keep following new lines")
		n := fs.Int("n", 100, "lines to show")
		_ = fs.Parse(args)
		a := []string{"-u", service, "-n", fmt.Sprint(*n), "--no-pager", "-o", "short-iso"}
		if *follow {
			a = append(a, "-f")
		}
		passthrough("journalctl", a...)
	case "start", "stop", "restart":
		_ = fs.Parse(args)
		if err := systemd(cmd, service); err != nil {
			fail(fmt.Errorf("systemctl %s %s: %w", cmd, service, err))
		}
		fmt.Printf("%s %sed\n", service, strings.TrimSuffix(cmd, "e"))
		if cmd != "stop" {
			time.Sleep(time.Second)
			passthrough("systemctl", "--no-pager", "--lines=5", "status", service)
		}
	case "debug":
		dur := fs.Duration("for", time.Hour, "how long debug logging stays on (max 24h)")
		logging := fs.String("logging", "/etc/wavex/logging.json", "log switches file the service reads")
		if len(args) > 0 && (args[0] == "on" || args[0] == "off") {
			_ = fs.Parse(args[1:])
		} else {
			_ = fs.Parse(args)
		}
		var rep controlReply
		var err error
		switch {
		case len(args) > 0 && (args[0] == "on" || args[0] == "off"):
			var f loggingFile
			_ = readJSON(*logging, &f) // missing: both switches off
			f.DebugUntil = time.Time{}
			if args[0] == "on" {
				f.DebugUntil = time.Now().Add(min(max(*dur, time.Minute), 24*time.Hour)).Truncate(time.Second)
			}
			if err := writeJSON(*logging, f); err != nil {
				fail(err)
			}
			rep, err = ask(*control, controlRequest{Cmd: "debug"})
			if err != nil { // not running: it reads the file when it starts
				fmt.Printf("logging   debug %s (saved; applies when the service starts)\n", args[0])
				return true
			}
		default:
			var st controlReply
			st, err = ask(*control, controlRequest{Cmd: "status"})
			if err == nil {
				rep.Logging = &st.Status.Logging
			}
		}
		if err != nil {
			fail(err)
		}
		fmt.Println("logging  ", describeLogs(*rep.Logging))
		if rep.Logging.Handshakes {
			fmt.Println("          follow it with: wavex-gateway logs -f")
		}
	case "setup":
		setupCmd(args)
	case "add":
		addCmd(args)
	case "remove", "rm":
		removeCmd(args)
	case "list", "ls":
		listCmd(args)
	case "uninstall":
		uninstallCmd(args)
	case "firewall":
		firewallCmd(args)
	case "container":
		containerCmd()
	default:
		return false
	}
	return true
}

func printStatus(st Status) {
	up := time.Since(st.Started).Round(time.Second)
	fmt.Printf("uptime    %s (since %s)\n", up, st.Started.Format("2006-01-02 15:04"))
	fmt.Printf("node key  %s\n", st.PublicKey)
	fmt.Printf("listen    %s   interface %s %s   DNS %s\n", st.Listen, st.Interface, st.Address, strings.Join(st.DNS, ", "))
	fmt.Printf("devices   %d connected of %d authorized\n", st.Connected, st.Authorized)
	fmt.Printf("handshakes %d ok, %d rejected, %d shed under load, %d cookies sent\n", st.Handshakes, st.Rejected, st.Dropped, st.Cookies)
	fmt.Printf("traffic   in %s (%d packets)   out %s (%d packets)\n", bytes(st.RxBytes), st.RxPackets, bytes(st.TxBytes), st.TxPackets)
	fmt.Printf("process   %d workers, %d goroutines, %.1f MB heap\n", st.Workers, st.Goroutines, st.HeapMB)
	fmt.Printf("logging   %s\n", describeLogs(st.Logging))
}

func describeLogs(l LogState) string {
	switch {
	case !l.Server && !l.Handshakes:
		return "off (no per-device logs)"
	case !l.DebugUntil.IsZero():
		return fmt.Sprintf("DEBUG: server and handshakes, until %s (%s left)", l.DebugUntil.Format("15:04"), time.Until(l.DebugUntil).Round(time.Minute))
	default:
		return fmt.Sprintf("server %s, handshakes %s (switched on in logging.json)", onOff(l.Server), onOff(l.Handshakes))
	}
}

func onOff(b bool) string { return map[bool]string{true: "on", false: "off"}[b] }

// printUsers prints the device table; with prev and dt it adds live rates per device.
func printUsers(users []User, prev map[string]User, dt time.Duration) {
	if len(users) == 0 {
		fmt.Println("no devices connected")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if prev != nil {
		fmt.Fprintln(w, "DEVICE\tSYSTEM\tTUNNEL IP\tREAL ADDRESS\tCONNECTED\tLAST SEEN\tIN/s\tOUT/s\tIN\tOUT")
	} else {
		fmt.Fprintln(w, "DEVICE\tSYSTEM\tTUNNEL IP\tREAL ADDRESS\tCONNECTED\tLAST SEEN\tLAST HANDSHAKE\tIN\tOUT")
	}
	for _, u := range users {
		label := cmp.Or(u.Name, u.Key) // what the operator called it in wavex-gateway add
		if prev != nil {
			p := prev[u.Key]
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", label, cmp.Or(u.Device, "-"), u.TunnelIP, u.Endpoint, ago(u.Since), ago(u.LastSeen),
				rate(u.RxBytes, p.RxBytes, dt), rate(u.TxBytes, p.TxBytes, dt), bytes(u.RxBytes), bytes(u.TxBytes))
		} else {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", label, cmp.Or(u.Device, "-"), u.TunnelIP, u.Endpoint, ago(u.Since), ago(u.LastSeen), ago(u.LastHandshake), bytes(u.RxBytes), bytes(u.TxBytes))
		}
	}
	_ = w.Flush()
}

// monitor redraws status and the busiest devices every interval, with live rates.
func monitor(control string, every time.Duration) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	var prevSt Status
	prev := map[string]User{}
	var at time.Time
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		st, err1 := ask(control, controlRequest{Cmd: "status"})
		us, err2 := ask(control, controlRequest{Cmd: "users"})
		now := time.Now()
		fmt.Print("\033[H\033[2J") // clear the screen
		if err1 != nil || err2 != nil {
			fmt.Println("wavex-gateway monitor:", firstErr(err1, err2))
		} else {
			s := *st.Status
			dt := now.Sub(at)
			fmt.Printf("WAVEX  %s   %d connected of %d   uptime %s   %s\n", now.Format("15:04:05"), s.Connected, s.Authorized, time.Since(s.Started).Round(time.Second), describeLogs(s.Logging))
			if !at.IsZero() {
				fmt.Printf("traffic   in %s  out %s   %s pkt/s   handshakes %d/s   rejected %d   shed %d\n",
					rate(s.RxBytes, prevSt.RxBytes, dt), rate(s.TxBytes, prevSt.TxBytes, dt),
					fmt.Sprint(uint64(float64(s.RxPackets+s.TxPackets-prevSt.RxPackets-prevSt.TxPackets)/dt.Seconds())),
					uint64(float64(s.Handshakes-prevSt.Handshakes)/dt.Seconds()), s.Rejected, s.Dropped)
			}
			fmt.Printf("process   %d goroutines, %.1f MB heap, %d CPUs\n\n", s.Goroutines, s.HeapMB, runtime.NumCPU())
			users := us.Users
			if !at.IsZero() { // busiest first
				sort.Slice(users, func(i, j int) bool {
					return users[i].RxBytes+users[i].TxBytes-prev[users[i].Key].RxBytes-prev[users[i].Key].TxBytes >
						users[j].RxBytes+users[j].TxBytes-prev[users[j].Key].RxBytes-prev[users[j].Key].TxBytes
				})
			}
			shown := users
			if len(shown) > 20 {
				shown = shown[:20]
			}
			printUsers(shown, prev, dt)
			if len(users) > len(shown) {
				fmt.Printf("… and %d more (wavex users lists all)\n", len(users)-len(shown))
			}
			prevSt, at = s, now
			prev = make(map[string]User, len(users))
			for _, u := range users {
				prev[u.Key] = u
			}
		}
		fmt.Println("\nCtrl+C to leave")
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

func rate(now, before uint64, dt time.Duration) string {
	if dt <= 0 || now < before {
		return "-"
	}
	return bytes(uint64(float64(now-before)/dt.Seconds())) + "/s"
}

func bytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func ago(t time.Time) string {
	if t.IsZero() || t.Unix() <= 0 {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm ago", int(d.Hours()), int(d.Minutes())%60)
	}
	return t.Format("Jan 2 15:04")
}

func systemd(args ...string) error { return exec.Command("systemctl", args...).Run() }

func passthrough(name string, args ...string) {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	_ = c.Run()
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "wavex-gateway:", err)
	os.Exit(1)
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

type runtimeMem struct {
	goroutines int
	heapMB     float64
}

func (m *runtimeMem) read() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.goroutines, m.heapMB = runtime.NumGoroutine(), float64(ms.HeapAlloc)/1e6
}
