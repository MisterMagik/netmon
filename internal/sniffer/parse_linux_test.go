//go:build linux

package sniffer

import (
	"net"
	"testing"
)

// buildIPv4Frame tworzy syntetyczną ramkę Ethernet+IPv4 (bez prawdziwej sieci),
// żeby sprawdzić, czy parse() poprawnie wyciąga dane z ruchu INNEGO niż ARP.
func buildIPv4Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, proto byte) []byte {
	f := make([]byte, 34)
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	f[12], f[13] = 0x08, 0x00 // EtherType = IPv4
	f[14] = 0x45              // wersja 4, IHL=5 (20 B, bez opcji)
	f[23] = proto             // pole "Protocol" w nagłówku IP
	copy(f[26:30], srcIP.To4())
	copy(f[30:34], dstIP.To4())
	return f
}

func TestParse_IPv4_TCP_NieARP(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	dstMAC, _ := net.ParseMAC("11:22:33:44:55:66")
	srcIP := net.ParseIP("192.168.1.50")
	dstIP := net.ParseIP("192.168.1.1")
	frame := buildIPv4Frame(srcMAC, dstMAC, srcIP, dstIP, 6) // 6 = TCP

	mac, proto, gotSrc, gotDst := parse(frame)

	if mac.String() != srcMAC.String() {
		t.Fatalf("mac = %v, chcę %v", mac, srcMAC)
	}
	if proto != "TCP" {
		t.Fatalf("proto = %q, chcę TCP (to NIE jest ARP - dowód, że wykrywanie nie zależy od ARP)", proto)
	}
	if !gotSrc.Equal(srcIP) {
		t.Fatalf("srcIP = %v, chcę %v", gotSrc, srcIP)
	}
	if !gotDst.Equal(dstIP) {
		t.Fatalf("dstIP = %v, chcę %v", gotDst, dstIP)
	}
	t.Logf("OK: ramka TCP (nie ARP) poprawnie rozpoznana: mac=%s proto=%s srcIP=%s", mac, proto, gotSrc)
}

func TestParse_ARP_WciazRozpoznawane(t *testing.T) {
	// kontrola: ARP nadal powinien być rozpoznany jako "ARP" (proto), ale bez IP
	// (sniffer nie dubluje parsowania ciała ARP - tym zajmuje się pakiet arp)
	frame := make([]byte, 42)
	frame[12], frame[13] = 0x08, 0x06
	mac, proto, srcIP, _ := parse(frame)
	if proto != "ARP" {
		t.Fatalf("proto = %q, chcę ARP", proto)
	}
	if srcIP != nil {
		t.Fatalf("srcIP powinno być nil dla ARP (main.go pomija wtedy wywołanie Observe), dostałem %v", srcIP)
	}
	t.Logf("OK: ARP rozpoznany jako %s, mac=%s, srcIP=nil (main.go NIE wywoła Observe dla tej ramki)", proto, mac)
}
