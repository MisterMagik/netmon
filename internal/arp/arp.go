// Package arp: ramki ARP, walidacja MAC, lista hostów oraz interfejs Scanner.
// Implementacje zależne od systemu: arp_linux.go (AF_PACKET) i arp_windows.go (SendARP).
package arp

import (
	"encoding/binary"
	"fmt"
	"net"
)

const (
	ethPARP = 0x0806
	// MaxPrefix: największy skanowany blok (/20 = 4094 hostów).
	MaxPrefix = 20
)

// Observer jest wołany dla każdego wykrytego urządzenia (MAC + IP).
type Observer func(mac net.HardwareAddr, ip net.IP)

// Scanner ukrywa różnice między systemami.
type Scanner interface {
	// Sweep aktywnie sprawdza wszystkie hosty.
	Sweep(hosts []net.IP, observe Observer, stop <-chan struct{}) error
	// Listen pasywnie nasłuchuje ARP; blokuje do zamknięcia stop (lub wraca od razu, jeśli system tego nie wspiera).
	Listen(observe Observer, stop <-chan struct{}, logErr func(string, ...any))
	Close() error
}

// BuildRequest buduje broadcastowe zapytanie ARP (ramka Ethernet 60 B).
func BuildRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	f := make([]byte, 60)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], ethPARP)
	binary.BigEndian.PutUint16(f[14:16], 1)      // HTYPE ethernet
	binary.BigEndian.PutUint16(f[16:18], 0x0800) // PTYPE IPv4
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], 1) // request
	copy(f[22:28], srcMAC)
	copy(f[28:32], srcIP.To4())
	copy(f[38:42], dstIP.To4())
	return f
}

// BuildReply buduje JEDNOSTKOWĄ (nie broadcast) odpowiedź ARP: "srcIP jest pod srcMAC",
// adresowaną wprost do dstMAC/dstIP. Używana m.in. przez pakiet quarantine.
func BuildReply(srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) []byte {
	f := make([]byte, 60)
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], ethPARP)
	binary.BigEndian.PutUint16(f[14:16], 1)      // HTYPE ethernet
	binary.BigEndian.PutUint16(f[16:18], 0x0800) // PTYPE IPv4
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], 2) // reply
	copy(f[22:28], srcMAC)
	copy(f[28:32], srcIP.To4())
	copy(f[32:38], dstMAC)
	copy(f[38:42], dstIP.To4())
	return f
}

// Parse zwraca MAC i IP nadawcy z ramki ARP (request lub reply).
func Parse(frame []byte) (net.HardwareAddr, net.IP, bool) {
	if len(frame) < 42 || binary.BigEndian.Uint16(frame[12:14]) != ethPARP {
		return nil, nil, false
	}
	if op := binary.BigEndian.Uint16(frame[20:22]); op != 1 && op != 2 {
		return nil, nil, false
	}
	return append(net.HardwareAddr(nil), frame[22:28]...), append(net.IP(nil), frame[28:32]...), true
}

// ValidMAC odrzuca adresy multicast/broadcast i zerowe.
func ValidMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 || mac[0]&1 == 1 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return true
		}
	}
	return false
}

// IsLocallyAdministered: true, gdy MAC wygląda na losowy/lokalnie nadany.
func IsLocallyAdministered(mac net.HardwareAddr) bool { return len(mac) == 6 && mac[0]&2 != 0 }

// HostList zwraca adresy hostów do przeskanowania (bez własnego IP, max blok /MaxPrefix).
func HostList(ip4 net.IP, mask net.IPMask) []net.IP {
	ones, _ := mask.Size()
	if ones < MaxPrefix {
		ones = MaxPrefix
		mask = net.CIDRMask(ones, 32)
	}
	base := binary.BigEndian.Uint32(ip4.Mask(mask))
	n := uint32(1) << (32 - ones)
	var out []net.IP
	for i := uint32(1); i+1 < n; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+i)
		if !ip.Equal(ip4) {
			out = append(out, ip)
		}
	}
	return out
}

// PickInterface wybiera interfejs (po nazwie lub pierwszy aktywny z IPv4).
func PickInterface(name string) (*net.Interface, net.IP, net.IPMask, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, nil, nil, err
	}
	for i := range ifs {
		ifc := &ifs[i]
		if name != "" && ifc.Name != name {
			continue
		}
		if name == "" && (ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0) {
			continue
		}
		if len(ifc.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() {
				return ifc, ipn.IP.To4(), ipn.Mask, nil
			}
		}
	}
	return nil, nil, nil, fmt.Errorf("nie znaleziono interfejsu z IPv4 (iface=%q)", name)
}
