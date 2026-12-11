//go:build linux && !rawsock

package arp

import (
	"fmt"
	"net"
	"time"

	"github.com/smallnest/goscapy/pkg/arping"
	"github.com/smallnest/goscapy/pkg/packet"
	"github.com/smallnest/goscapy/pkg/sendrecv"
	"github.com/smallnest/goscapy/pkg/sniff"
)

// Linux + goscapy: skan przez arping.Arping, nasłuch pasywny przez sniff.Sniff
// z filtrem BPF "tylko ARP" założonym w jądrze (bez tcpdump). Wymaga CAP_NET_RAW.
type gsScanner struct {
	ifc  *net.Interface
	cidr string
}

// Open przygotowuje skaner; mask służy do wyznaczenia skanowanego bloku (max /MaxPrefix).
func Open(ifc *net.Interface, ownIP net.IP, mask net.IPMask) (Scanner, error) {
	ones, _ := mask.Size()
	if ones < MaxPrefix {
		ones = MaxPrefix
	}
	base := ownIP.To4().Mask(net.CIDRMask(ones, 32))
	return &gsScanner{ifc: ifc, cidr: fmt.Sprintf("%s/%d", base, ones)}, nil
}

// Sweep: goscapy wysyła zapytania ARP równolegle (50 naraz) i czeka na odpowiedzi.
func (s *gsScanner) Sweep(_ []net.IP, observe Observer, stop <-chan struct{}) error {
	select {
	case <-stop:
		return nil
	default:
	}
	opts := arping.DefaultOptions()
	opts.Interface = s.ifc.Name
	opts.Timeout = 2 * time.Second
	res, err := arping.Arping(s.cidr, opts)
	if err != nil {
		return fmt.Errorf("arping %s: %w", s.cidr, err)
	}
	for _, h := range res.Hosts {
		mac, err1 := net.ParseMAC(h.MAC)
		ip := net.ParseIP(h.IP)
		if err1 == nil && ip != nil {
			observe(mac, ip.To4())
		}
	}
	return nil
}

// arpOnly: klasyczny BPF "ldh [12]; jeq 0x0806; ret 262144; ret 0".
// arpOnly: klasyczny BPF "ldh [12]; jeq 0x0806; ret 262144; ret 0".
var arpOnly = []sendrecv.BPFInstruction{
	{Code: 0x28, K: 12},
	{Code: 0x15, Jf: 1, K: 0x0806},
	{Code: 0x06, K: 262144},
	{Code: 0x06, K: 0},
}

func asIP(v any) net.IP {
	switch x := v.(type) {
	case net.IP:
		return x
	case string:
		return net.ParseIP(x)
	}
	return nil
}

// Listen: pasywnie obserwuje każdą ramkę ARP. Sniff działa w oknach 2 s, żeby szybko reagować na stop.
func (s *gsScanner) Listen(observe Observer, stop <-chan struct{}, logErr func(string, ...any)) {
	handler := func(pkt *packet.Packet) bool {
		select {
		case <-stop:
			return false
		default:
		}
		l := pkt.GetLayer("ARP")
		if l == nil {
			return true
		}
		hw, _ := l.Get("hwsrc")
		pr, _ := l.Get("psrc")
		if mac, ok := hw.(net.HardwareAddr); ok {
			if ip := asIP(pr); ip != nil {
				observe(mac, ip.To4())
			}
		}
		return true
	}
	for {
		select {
		case <-stop:
			return
		default:
		}
		err := sniff.Sniff(sniff.SniffConfig{Iface: s.ifc.Name, Instructions: arpOnly, Timeout: 2 * time.Second}, handler)
		if err != nil {
			logErr("sniff: %v", err)
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}
}

func (s *gsScanner) Close() error { return nil }
