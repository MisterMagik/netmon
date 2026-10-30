# Wymaga Go 1.26+ (tak samo jak goscapy) i dostępu do internetu przy pierwszej budowie.
FLAGS = -trimpath -ldflags="-s -w"

tidy:
	go get github.com/smallnest/goscapy@latest
	go mod tidy

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(FLAGS) -o netmon .

# wersja Linux bez goscapy (tylko stdlib, gniazdo AF_PACKET)
build-rawsock:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags rawsock $(FLAGS) -o netmon .

windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(FLAGS) -o netmon.exe .

install: build
	install -m 755 netmon /usr/local/bin/netmon
	install -m 644 netmon.service /etc/systemd/system/netmon.service
	systemctl daemon-reload
