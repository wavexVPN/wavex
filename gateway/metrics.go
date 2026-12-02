//go:build linux

package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// serveMetrics answers Prometheus on addr (-metrics, off by default). Counts only: no device keys, addresses or
// anything else that identifies a device.
func (s *server) serveMetrics(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		writeMetrics(w, s.status())
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("metrics on http://%s/metrics", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("metrics: %v", err)
	}
}

func writeMetrics(w io.Writer, st Status) {
	m := func(name, kind, help string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, kind, name, v)
	}
	m("wavex_devices_connected", "gauge", "Devices with a live session.", st.Connected)
	m("wavex_devices_authorized", "gauge", "Devices allowed to connect.", st.Authorized)
	fmt.Fprintf(w, "# HELP wavex_handshakes_total Handshakes by result.\n# TYPE wavex_handshakes_total counter\n"+
		"wavex_handshakes_total{result=\"ok\"} %d\nwavex_handshakes_total{result=\"rejected\"} %d\nwavex_handshakes_total{result=\"shed\"} %d\n",
		st.Handshakes, st.Rejected, st.Dropped)
	m("wavex_cookies_sent_total", "counter", "Cookie replies sent while under load.", st.Cookies)
	m("wavex_receive_bytes_total", "counter", "Bytes received from devices.", st.RxBytes)
	m("wavex_transmit_bytes_total", "counter", "Bytes sent to devices.", st.TxBytes)
	m("wavex_receive_packets_total", "counter", "Packets received from devices.", st.RxPackets)
	m("wavex_transmit_packets_total", "counter", "Packets sent to devices.", st.TxPackets)
	m("wavex_start_time_seconds", "gauge", "When the server started (unix time).", st.Started.Unix())
	m("wavex_goroutines", "gauge", "Goroutines in the server.", st.Goroutines)
	m("wavex_heap_bytes", "gauge", "Heap in use.", int64(st.HeapMB*1e6))
}
