.PHONY: build test install clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o pkgjail ./cmd/pkgjail

test:
	go test -v ./...

install: build
	install -Dm755 pkgjail "$(HOME)/.local/bin/pkgjail"

clean:
	rm -f pkgjail
