.PHONY: build test check

build:
	go build -o ghawk .

test:
	go test -race -cover ./...

check: test
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run . scan .
