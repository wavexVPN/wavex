//go:build linux

package main

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// `wavex-gateway firewall up|down` adds or removes the NAT and forwarding rules for the current setup
// (gateway.json). systemd runs it as wavex-nat.service; the Docker image runs it before the server starts.
//
// Devices reach the internet through this server (masquerade); TCP MSS is clamped so TCP doesn't stall on low-MTU
// paths; the forwarding rules go first, so a host firewall's DROP policy (Docker, ufw) can't swallow tunnel
// traffic. Devices never reach link-local addresses (169.254.0.0/16: the cloud metadata service, which can hand out
// the server's credentials) and, unless allow_lan, not the private networks behind the server either: a device gets
// the internet, not the operator's LAN. The DROPs are inserted last, so they sit above the ACCEPT. Each rule is
// checked before it's added, so running `up` again never duplicates one.
func firewallCmd(args []string) {
	if len(args) != 1 || (args[0] != "up" && args[0] != "down") {
		fail(fmt.Errorf("usage: wavex-gateway firewall up|down"))
	}
	var info setupInfo
	_ = readJSON(setupFile, &info) // missing: IPv4 only, LAN blocked
	if err := applyFirewall(info, args[0] == "up"); err != nil {
		fail(err)
	}
}

// applyFirewall adds (up) or removes the rules for a setup. Setup removes the rules of the previous settings this
// way before applying new ones, so switching -allow-lan or the IPv6 prefix never leaves old rules behind.
func applyFirewall(info setupInfo, up bool) error {
	iface := defaultInterface()
	iface6, _ := defaultRoute6()
	failed := 0
	for _, r := range firewallRules(iface, info.AllowLAN, info.IPv6Prefix, cmp.Or(iface6, iface)) {
		if !up {
			_ = exec.Command(r[0], ruleArgs(r[1], "-D")...).Run()
			continue
		}
		if exec.Command(r[0], ruleArgs(r[1], "-C")...).Run() == nil {
			continue // already there
		}
		add := "-I"
		if strings.HasPrefix(r[1], "-t nat") || strings.HasPrefix(r[1], "-t mangle") {
			add = "-A"
		}
		if out, err := exec.Command(r[0], ruleArgs(r[1], add)...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "wavex-gateway: %s %s: %v %s\n", r[0], strings.Join(ruleArgs(r[1], add), " "), err, out)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d firewall rules could not be added", failed)
	}
	return nil
}

func ruleArgs(rule, action string) []string { return strings.Fields(fmt.Sprintf(rule, action)) }

// firewallRules lists [command, rule] pairs; a rule has %s where the action (-C, -I, -A, -D) goes.
func firewallRules(iface string, allowLAN bool, prefix6, iface6 string) [][2]string {
	family := func(cmd, net, out string, blocked []string) (rules [][2]string) {
		for _, r := range []string{
			"-t nat %s POSTROUTING -s " + net + " -o " + out + " -j MASQUERADE",
			"%s FORWARD -s " + net + " -j ACCEPT",
			"%s FORWARD -d " + net + " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-t mangle %s FORWARD -s " + net + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"-t mangle %s FORWARD -d " + net + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		} {
			rules = append(rules, [2]string{cmd, r})
		}
		for _, n := range blocked {
			rules = append(rules, [2]string{cmd, "%s FORWARD -s " + net + " -d " + n + " -j DROP"})
		}
		return rules
	}
	blocked4 := []string{"169.254.0.0/16"}
	blocked6 := []string{"fd00:ec2::254/128"} // the AWS metadata service over IPv6
	if !allowLAN {
		blocked4 = append(blocked4, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
		blocked6 = append(blocked6, "fc00::/7", "fe80::/10")
	}
	rules := family("iptables", tunnelNet, iface, blocked4)
	if prefix6 != "" {
		rules = append(rules, family("ip6tables", prefix6, iface6, blocked6)...)
	}
	return rules
}
