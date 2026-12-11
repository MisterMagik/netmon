//go:build linux

package sniffer

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

func htons(i uint16) uint16 { return i<<8 | i>>8 }

const (
	ethPALL = 0x0003 // ETH_P_ALL: wszystkie protokoły, nie tylko ARP
	ethPIP4 = 0x0800
	ethPIP6 = 0x86DD
)

type linuxSniffer struct{ fd int }

// Open otwiera gniazdo raw na WSZYSTKIE protokoły (ETH_P_ALL) i włącza tryb promiscuous -
// to maksimum, co widać z poziomu zwykłego hosta (patrz ograniczenie w sniffer.go).
func Open(ifc *net.Interface) (Sniffer, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPALL)))
	if err != nil {
		return nil, fmt.Errorf("sniffer socket (brak CAP_NET_RAW?): %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPALL), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sniffer bind: %w", err)
	}
	// struct packet_mreq (linux/if_packet.h): mr_ifindex int32, mr_type uint16,
	// mr_alen uint16, mr_address [8]byte - włącza tryb promiscuous na interfejsie.
	type packetMreq struct {
		Ifindex int32
		Type    uint16
		Alen    uint16
		Address [8]byte
	}
	mreq := packetMreq{Ifindex: int32(ifc.Index), Type: 1 /* PACKET_MR_PROMISC */}
	const (
		solPacket           = 263
		packetAddMembership = 1
	)
	_, _, _ = syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd),
		uintptr(solPacket), uintptr(packetAddMembership),
		uintptr(unsafe.Pointer(&mreq)), unsafe.Sizeof(mreq), 0)
	// Błąd tu celowo ignorujemy: promiscuous to tylko rozszerzenie zasięgu (patrz komentarz
	// pakietu), a bez niego program i tak działa - widzi broadcast, własny i kwarantannowy ruch.
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sniffer SO_RCVTIMEO: %w", err)
	}
	return &linuxSniffer{fd: fd}, nil
}

func ipProtoName(p byte) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return "IP"
	}
}

// parse rozbiera WYŁĄCZNIE nagłówki (Ethernet + IPv4/IPv6) - nigdy nie dotyka payloadu.
func parse(frame []byte) (mac net.HardwareAddr, proto string, srcIP, dstIP net.IP) {
	if len(frame) < 14 {
		return nil, "", nil, nil
	}
	mac = net.HardwareAddr(append([]byte(nil), frame[6:12]...)) // źródłowy MAC (nadawca ramki)
	ethType := binary.BigEndian.Uint16(frame[12:14])
	switch ethType {
	case ethPIP4:
		if len(frame) < 34 {
			return mac, "IPv4", nil, nil
		}
		ihl := int(frame[14]&0x0f) * 4
		if len(frame) < 14+ihl {
			return mac, "IPv4", nil, nil
		}
		proto = ipProtoName(frame[14+9])
		srcIP = net.IP(append([]byte(nil), frame[14+12:14+16]...))
		dstIP = net.IP(append([]byte(nil), frame[14+16:14+20]...))
	case ethPIP6:
		if len(frame) < 54 {
			return mac, "IPv6", nil, nil
		}
		proto = ipProtoName(frame[14+6])
		srcIP = net.IP(append([]byte(nil), frame[14+8:14+24]...))
		dstIP = net.IP(append([]byte(nil), frame[14+24:14+40]...))
	case 0x0806:
		proto = "ARP"
	default:
		proto = fmt.Sprintf("0x%04x", ethType)
	}
	return mac, proto, srcIP, dstIP
}

func (s *linuxSniffer) Run(observe Observer, stop <-chan struct{}, logErr func(string, ...any)) {
	buf := make([]byte, 65536)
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
			logErr("sniffer: recv: %v", err)
			continue
		}
		mac, proto, srcIP, dstIP := parse(buf[:n])
		if mac != nil {
			observe(mac, n, proto, srcIP, dstIP)
		}
	}
}

func (s *linuxSniffer) Close() error { return syscall.Close(s.fd) }
