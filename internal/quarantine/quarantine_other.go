//go:build !linux

package quarantine

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("quarantine: dostępne tylko na Linuksie")

func NewSender(*net.Interface) (Sender, error) { return nil, errUnsupported }
func DetectGateway() (net.IP, error)           { return nil, errUnsupported }
