.PHONY: build test check

build:
	go build -o pipehawk ./cmd/pipehawk

test:
	go test -race -cover ./...

check: test
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run ./cmd/pipehawk scan .
