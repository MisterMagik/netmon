//go:build windows

package arp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"syscall"
	"unsafe"
)

// Windows: SendARP z iphlpapi.dll. Bez Npcap i bez uprawnień administratora.
// Ograniczenie: brak pasywnego nasłuchu – wykrywanie tylko podczas skanu okresowego.
var (
	iphlpapi    = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP = iphlpapi.NewProc("SendARP")
)

const workers = 128 // SendARP jest synchroniczne (kilka sekund dla nieobecnych hostów)

type windowsScanner struct{ ownIP net.IP }

func Open(_ *net.Interface, ownIP net.IP, _ net.IPMask) (Scanner, error) {
	if err := procSendARP.Find(); err != nil {
		return nil, fmt.Errorf("iphlpapi.dll/SendARP: %w", err)
	}
	return &windowsScanner{ownIP: ownIP}, nil
}

func sendARP(dst, src net.IP) (net.HardwareAddr, error) {
	d := binary.LittleEndian.Uint32(dst.To4()) // bajty w pamięci = a.b.c.d (kolejność sieciowa)
	s := binary.LittleEndian.Uint32(src.To4())
	mac := make([]byte, 8)
	l := uint32(len(mac))
	r, _, _ := procSendARP.Call(uintptr(d), uintptr(s), uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&l)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return net.HardwareAddr(mac[:l]), nil
}

func (w *windowsScanner) Sweep(hosts []net.IP, observe Observer, stop <-chan struct{}) error {
	jobs := make(chan net.IP)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if mac, err := sendARP(ip, w.ownIP); err == nil && len(mac) == 6 {
					observe(mac, ip)
				}
			}
		}()
	}
loop:
	for _, h := range hosts {
		select {
		case <-stop:
			break loop
		case jobs <- h:
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// Listen: brak pasywnego nasłuchu na Windowsie – wraca od razu.
func (w *windowsScanner) Listen(Observer, <-chan struct{}, func(string, ...any)) {}

func (w *windowsScanner) Close() error { return nil }
