//go:build linux

package quarantine

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// DetectGateway czyta domyślną trasę z /proc/net/route (Linux) i zwraca adres bramy.
func DetectGateway() (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("/proc/net/route: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // nagłówek
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		dest, gw := fields[1], fields[2]
		if dest != "00000000" { // tylko trasa domyślna
			continue
		}
		v, err := strconv.ParseUint(gw, 16, 32)
		if err != nil {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, uint32(v)) // kolejność bajtów jak w /proc/net/route
		return ip, nil
	}
	return nil, fmt.Errorf("brak trasy domyślnej w /proc/net/route")
}
