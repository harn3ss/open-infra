// Command network-firewall-engine carries a Network Firewall's traffic: the subnets whose route table
// sends traffic to the firewall's endpoint reach the internet only through this process, which decides
// each flow with the firewall's compiled policy (internal/netfirewall) and relays the flows it passes.
//
// The pod it runs in receives the routed packets with their original destinations. Its init container
// diverts them to this process (iptables TPROXY: TCP to -tcp, UDP to -udp), so every connection arrives on
// a transparent socket whose local address is where the client meant to go. A TCP flow is decided when
// it starts and, if no layer 3 or 4 rule decided it, again once the client's first bytes show a TLS
// server name or HTTP Host. A flow that passes is relayed from the pod's own address; the reply reaches
// the client from the address it connected to.
//
// The policy is a JSON file (a ConfigMap the aws-shim writes), read again whenever it changes: new flows
// follow the new policy, flows already passed keep going. GET /ready answers 200 once a policy is loaded;
// GET /status reports the loaded policy's hash, which the aws-shim reads to report the firewall in sync.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/harn3ss/open-infra/console-api/internal/netfirewall"
)

type engine struct {
	cfg    atomic.Pointer[netfirewall.Config]
	hash   atomic.Value // string
	loaded atomic.Value // time.Time
	log    *slog.Logger

	passed, dropped, rejected atomic.Int64
}

// private are destinations the engine never relays to, whatever the policy says: a firewall carries a
// VPC's traffic to the internet, not into the cluster or the site's own networks.
var private = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range private {
		if p.Contains(a) {
			return true
		}
	}
	return !a.Is4()
}

func main() {
	cfgPath := flag.String("config", "/etc/network-firewall/config.json", "the firewall's compiled policy")
	tcpAddr := flag.String("tcp", ":15001", "transparent TCP listener (the TPROXY port)")
	udpAddr := flag.String("udp", ":15002", "transparent UDP listener (the TPROXY port)")
	statusAddr := flag.String("status", ":15090", "readiness and status")
	flag.Parse()

	e := &engine{log: slog.New(slog.NewJSONHandler(os.Stdout, nil))}
	e.hash.Store("")
	e.loaded.Store(time.Time{})
	go e.watch(*cfgPath)

	mux := http.NewServeMux()
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		if e.cfg.Load() == nil {
			http.Error(w, "no policy loaded", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"configHash": e.hash.Load(), "loadedAt": e.loaded.Load(),
			"passed": e.passed.Load(), "dropped": e.dropped.Load(), "rejected": e.rejected.Load(),
		})
	})
	go func() {
		srv := &http.Server{Addr: *statusAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		if err := srv.ListenAndServe(); err != nil {
			e.log.Error("status listener", "err", err)
			os.Exit(1)
		}
	}()
	go func() {
		if err := e.serveTCP(*tcpAddr); err != nil {
			e.log.Error("tcp listener", "err", err)
			os.Exit(1)
		}
	}()
	if err := e.serveUDP(*udpAddr); err != nil {
		e.log.Error("udp listener", "err", err)
		os.Exit(1)
	}
}

// watch loads the policy file and loads it again whenever its content changes.
func (e *engine) watch(path string) {
	for {
		b, err := os.ReadFile(path)
		if err == nil {
			sum := sha256.Sum256(b)
			h := hex.EncodeToString(sum[:])
			if h != e.hash.Load().(string) {
				var c netfirewall.Config
				if err := json.Unmarshal(b, &c); err != nil {
					e.log.Error("policy unreadable; keeping the last one", "err", err)
				} else if err := c.Prepare(); err != nil {
					e.log.Error("policy invalid; keeping the last one", "err", err)
				} else {
					e.cfg.Store(&c)
					e.hash.Store(h)
					e.loaded.Store(time.Now().UTC())
					e.log.Info("policy loaded", "firewall", c.Firewall, "rules", len(c.Rules), "hash", h[:12])
				}
			}
		} else if e.cfg.Load() == nil {
			e.log.Warn("waiting for the policy", "err", err)
		}
		time.Sleep(2 * time.Second)
	}
}

func (e *engine) record(f netfirewall.Flow, d netfirewall.Decision) {
	switch d.Verdict {
	case netfirewall.Pass:
		e.passed.Add(1)
	case netfirewall.Drop:
		e.dropped.Add(1)
	case netfirewall.Reject:
		e.rejected.Add(1)
	}
	for _, a := range d.Alerts {
		e.log.Info("alert", flowAttrs(f, a)...)
	}
	if d.DefaultAlert {
		e.log.Info("alert", flowAttrs(f, nil)...)
	}
	if d.Verdict == netfirewall.Drop || d.Verdict == netfirewall.Reject {
		e.log.Info(d.Verdict.String(), flowAttrs(f, d.Rule)...)
	}
}

func flowAttrs(f netfirewall.Flow, r *netfirewall.Rule) []any {
	attrs := []any{"proto", f.Proto, "src", f.Src.String(), "srcPort", f.SrcPort, "dst", f.Dst.String(), "dstPort", f.DstPort}
	if f.App != "" {
		attrs = append(attrs, "app", f.App, "host", f.Host)
	}
	if r != nil {
		attrs = append(attrs, "ruleGroup", r.Group, "sid", r.SID, "msg", r.Msg)
	} else {
		attrs = append(attrs, "rule", "stateful default action")
	}
	return attrs
}
