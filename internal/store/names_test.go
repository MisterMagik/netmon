package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormMAC(t *testing.T) {
	for _, in := range []string{"AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "AABBCCDDEEFF", " aabb.ccdd.eeff "} {
		if got, err := NormMAC(in); err != nil || got != "aa:bb:cc:dd:ee:ff" {
			t.Errorf("NormMAC(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := NormMAC("nie-mac"); err == nil {
		t.Error("oczekiwano błędu")
	}
}

func TestLoadNames(t *testing.T) {
	p := filepath.Join(t.TempDir(), "names.csv")
	data := "\xef\xbb\xbfmac;name\n# komentarz\n\nAA:BB:CC:DD:EE:01;Laptop Ani\naa-bb-cc-dd-ee-02,\"Drukarka, biuro\"\nAABBCCDDEE03\tTV\nzly;x\nbrak separatora\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got, warns, err := LoadNames(p)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"aa:bb:cc:dd:ee:01": "Laptop Ani", "aa:bb:cc:dd:ee:02": "Drukarka, biuro", "aa:bb:cc:dd:ee:03": "TV"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, chcę %q", k, got[k], v)
		}
	}
	if len(warns) != 2 {
		t.Errorf("ostrzeżenia: %v (chcę 2: zły MAC, brak separatora)", warns)
	}
}
