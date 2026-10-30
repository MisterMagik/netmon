//go:build linux && rawsock

package arp

import (
	"fmt"
	"net"
	"syscall"
	"time"
)

func htons(i uint16) uint16 { return i<<8 | i>>8 }

// linuxScanner: gniazdo raw AF_PACKET (wymaga CAP_NET_RAW).
type linuxScanner struct {
	fd    int
	ifc   *net.Interface
	ownIP net.IP
}

// Open otwiera skaner dla interfejsu.
func Open(ifc *net.Interface, ownIP net.IP, _ net.IPMask) (Scanner, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPARP)))
	if err != nil {
		return nil, fmt.Errorf("socket (brak CAP_NET_RAW?): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPARP), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind: %w", err)
	}
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("SO_RCVTIMEO: %w", err)
	}
	return &linuxScanner{fd: fd, ifc: ifc, ownIP: ownIP}, nil
}

func (s *linuxScanner) send(frame []byte) error {
	to := &syscall.SockaddrLinklayer{
		Protocol: htons(ethPARP), Ifindex: s.ifc.Index, Halen: 6,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	return syscall.Sendto(s.fd, frame, 0, to)
}

// Sweep wysyła zapytania; odpowiedzi trafiają do Listen.
func (s *linuxScanner) Sweep(hosts []net.IP, _ Observer, stop <-chan struct{}) error {
	for pass := 0; pass < 2; pass++ { // dwa przebiegi: gubienie pakietów
		for _, h := range hosts {
			if err := s.send(BuildRequest(s.ifc.HardwareAddr, s.ownIP, h)); err != nil {
				return fmt.Errorf("send: %w", err)
			}
			time.Sleep(200 * time.Microsecond)
		}
		select {
		case <-stop:
			return nil
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return nil
}

// Listen przetwarza każdą ramkę ARP (request i reply) w segmencie.
func (s *linuxScanner) Listen(observe Observer, stop <-chan struct{}, logErr func(string, ...any)) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			logErr("recv: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if mac, ip, ok := Parse(buf[:n]); ok {
			observe(mac, ip)
		}
	}
}

func (s *linuxScanner) Close() error { return syscall.Close(s.fd) }
