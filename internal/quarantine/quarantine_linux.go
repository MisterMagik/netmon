//go:build linux

package quarantine

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"netmon/internal/arp"
)

func htons(i uint16) uint16 { return i<<8 | i>>8 }

// linuxSender: własne gniazdo raw AF_PACKET, niezależne od wybranego backendu skanera
// (goscapy czy rawsock) - wymaga tylko CAP_NET_RAW, tak jak reszta programu.
type linuxSender struct {
	fd      int
	ifindex int
	ownMAC  net.HardwareAddr
	ownIP   net.IP
}

func NewSender(ifc *net.Interface, ownIP net.IP) (Sender, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0806)))
	if err != nil {
		return nil, fmt.Errorf("quarantine socket (brak CAP_NET_RAW?): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("quarantine bind: %w", err)
	}
	return &linuxSender{fd: fd, ifindex: ifc.Index, ownMAC: ifc.HardwareAddr, ownIP: ownIP.To4()}, nil
}

// Send wysyła JEDNOSTKOWĄ (nie broadcast) odpowiedź ARP: "srcIP jest pod srcMAC",
// wprost do dstMAC. Trafia tylko do dstMAC, więc nie zakłóca pracy innych urządzeń.
// Używana zarówno do fałszowania (srcMAC=nasz adres), jak i do naprawy po zatwierdzeniu
// (srcMAC=prawdziwy adres bramy).
func (s *linuxSender) Send(srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) error {
	frame := arp.BuildReply(srcMAC, srcIP, dstMAC, dstIP)
	to := &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: s.ifindex, Halen: 6}
	copy(to.Addr[:6], dstMAC)
	return syscall.Sendto(s.fd, frame, 0, to)
}

// ResolveMAC wysyła zwykłe (niesfałszowane) zapytanie ARP o dany adres IP i czeka na
// odpowiedź maksymalnie timeout. Służy do poznania PRAWDZIWEGO adresu MAC bramy, żeby
// po zatwierdzeniu urządzenia móc naprawić jego pamięć podręczną ARP.
func (s *linuxSender) ResolveMAC(ip net.IP, timeout time.Duration) (net.HardwareAddr, error) {
	ip = ip.To4()
	req := arp.BuildRequest(s.ownMAC, s.ownIP, ip)
	bcast := &syscall.SockaddrLinklayer{
		Protocol: htons(0x0806), Ifindex: s.ifindex, Halen: 6,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	if err := syscall.Sendto(s.fd, req, 0, bcast); err != nil {
		return nil, fmt.Errorf("resolve: wysyłka zapytania: %w", err)
	}

	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(s.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("resolve: SO_RCVTIMEO: %w", err)
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 128)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				break // upłynął SO_RCVTIMEO
			}
			return nil, fmt.Errorf("resolve: recv: %w", err)
		}
		mac, senderIP, ok := arp.Parse(buf[:n])
		if ok && senderIP.Equal(ip) {
			return mac, nil
		}
	}
	return nil, fmt.Errorf("resolve: brak odpowiedzi od %s w ciągu %s", ip, timeout)
}

func (s *linuxSender) Close() error { return syscall.Close(s.fd) }
