BINARY := v6beam
DIST   := dist

.PHONY: build test audit clean cross

build:
	go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY) ./cmd/v6beam

cross:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY)-linux-amd64 ./cmd/v6beam
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY)-linux-arm64 ./cmd/v6beam
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/$(BINARY)-darwin-arm64 ./cmd/v6beam

test:
	go test -v -race ./...

audit:
	bash scripts/anonymity_audit.sh

clean:
	rm -rf $(DIST)
