package logging

import "testing"

func TestParseMsg(t *testing.T) {
	cases := []struct{ msg, kind, mac, ip, detail string }{
		{`NEW DEVICE mac=AA:BB:CC:DD:EE:FF ip=192.168.1.5 vendor="Apple" name="Laptop"`, "NEW DEVICE", "aa:bb:cc:dd:ee:ff", "192.168.1.5", `ip=192.168.1.5 vendor="Apple" name="Laptop"`},
		{"DEVICE OFFLINE mac=aa:bb:cc:dd:ee:ff ip=10.0.0.2 last_seen=2026-11-27T10:00:00Z", "DEVICE OFFLINE", "aa:bb:cc:dd:ee:ff", "10.0.0.2", "ip=10.0.0.2 last_seen=2026-11-27T10:00:00Z"},
		{"quarantine: naprawiam pamięć ARP mac=aa:bb:cc:dd:ee:ff ip=1.2.3.4 (6 razy)", "quarantine", "aa:bb:cc:dd:ee:ff", "1.2.3.4", "naprawiam pamięć ARP ip=1.2.3.4 (6 razy)"},
		{"start: iface=eth0 mac=02:00:00:00:00:01 ip=10.0.0.1", "start", "02:00:00:00:00:01", "10.0.0.1", "iface=eth0 ip=10.0.0.1"},
		{"baseline zapisany: 5 urządzeń", "", "", "", "baseline zapisany: 5 urządzeń"},
	}
	for _, c := range cases {
		k, m, ip, d := parseMsg(c.msg)
		if k != c.kind || m != c.mac || ip != c.ip || d != c.detail {
			t.Errorf("%q\n got  %q %q %q %q\n want %q %q %q %q", c.msg, k, m, ip, d, c.kind, c.mac, c.ip, c.detail)
		}
	}
}
