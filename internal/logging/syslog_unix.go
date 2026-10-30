//go:build !windows

package logging

import (
	"fmt"
	"log/syslog"
	"strings"
)

func openLocal(tag string) (sink, error) {
	w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, tag)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func dialRemote(tag, remote string) (sink, error) {
	u := strings.SplitN(remote, "://", 2)
	if len(u) != 2 {
		return nil, fmt.Errorf("zły format -syslog-remote: %q", remote)
	}
	w, err := syslog.Dial(u[0], u[1], syslog.LOG_DAEMON|syslog.LOG_INFO, tag)
	if err != nil {
		return nil, fmt.Errorf("zdalny syslog: %w", err)
	}
	return w, nil
}
