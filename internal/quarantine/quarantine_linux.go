//go:build linux

package quarantine

import (
	"fmt"
	"net"
	"syscall"

	"netmon/internal/arp"
)

func htons(i uint16) uint16 { return i<<8 | i>>8 }

// linuxSender: własne gniazdo raw AF_PACKET, niezależne od wybranego backendu skanera
// (goscapy czy rawsock) - wymaga tylko CAP_NET_RAW, tak jak reszta programu.
type linuxSender struct {
	fd      int
	ifindex int
	ownMAC  net.HardwareAddr
}

func NewSender(ifc *net.Interface) (Sender, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0806)))
	if err != nil {
		return nil, fmt.Errorf("quarantine socket (brak CAP_NET_RAW?): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("quarantine bind: %w", err)
	}
	return &linuxSender{fd: fd, ifindex: ifc.Index, ownMAC: ifc.HardwareAddr}, nil
}

// SpoofGateway wysyła JEDNOSTKOWĄ (nie broadcast) odpowiedź ARP: "brama jest pod naszym
// MAC-iem". Trafia tylko do targetMAC, więc nie zakłóca pracy innych urządzeń w sieci.
func (s *linuxSender) SpoofGateway(targetMAC net.HardwareAddr, targetIP, gatewayIP net.IP) error {
	frame := arp.BuildReply(s.ownMAC, gatewayIP, targetMAC, targetIP)
	to := &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: s.ifindex, Halen: 6}
	copy(to.Addr[:6], targetMAC)
	return syscall.Sendto(s.fd, frame, 0, to)
}

func (s *linuxSender) Close() error { return syscall.Close(s.fd) }
