//go:build ignore

// Command serve runs web.Handler on a free local port, for the browser test
// (scripts/browser-test.mjs). It prints the address on the first line of its output and
// stops when its standard input is closed.
//
//	go run ./scripts/serve.go
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/patrickbrandao/udns-server/web"
)

func main() {
	if !web.Built() {
		log.Fatal("web/dist is not built: run npm run build first")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: web.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
	fmt.Printf("http://%s\n", ln.Addr())
	if err := srv.Serve(ln); err != nil {
		log.Fatal(err)
	}
}
