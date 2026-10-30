//go:build windows

package logging

import "errors"

// Windows nie ma syslog: logi idą na konsolę i (opcjonalnie) do pliku (-logfile).
func openLocal(string) (sink, error) { return nil, nil }

func dialRemote(string, string) (sink, error) {
	return nil, errors.New("-syslog-remote nie jest dostępne na Windows (użyj -logfile)")
}
