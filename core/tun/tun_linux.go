//go:build linux

// Package tun opens a Linux TUN interface (layer-3, no packet info header).
package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Open creates (or attaches to) the TUN interface name and returns it as a file of raw IP packets.
func Open(name string) (*os.File, error) { return open(name, 0) }

// OpenQueues opens n queues of a multi-queue TUN: the kernel spreads flows across them, so n goroutines can
// read packets on n cores (each flow stays on one queue, so its packets keep their order).
func OpenQueues(name string, n int) ([]*os.File, error) {
	qs := make([]*os.File, 0, n)
	for i := 0; i < n; i++ {
		f, err := open(name, unix.IFF_MULTI_QUEUE)
		if err != nil {
			for _, q := range qs {
				q.Close()
			}
			return nil, err
		}
		qs = append(qs, f)
	}
	return qs, nil
}

func open(name string, extra uint16) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var ifr [unix.IFNAMSIZ + 64]byte
	copy(ifr[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = unix.IFF_TUN | unix.IFF_NO_PI | extra
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun:"+name), nil
}

// Configure gives the interface its address (CIDR) and MTU, and brings it up.
func Configure(name, cidr string, mtu int) error {
	for _, args := range [][]string{
		{"addr", "replace", cidr, "dev", name},
		{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %v: %v: %s", args, err, out)
		}
	}
	return nil
}
