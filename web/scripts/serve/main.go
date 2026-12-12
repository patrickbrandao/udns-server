// Command serve runs web.Handler on a free local port, for the browser test
// (web/scripts/browser-test.mjs). It prints the address on the first line of its output and
// stops when its standard input is closed. From web/:
//
//	go run ./scripts/serve
//
// It is a development tool: no package of the product imports it, so it is not part of the
// udns-server binary.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/patrickbrandao/udns-server/web"
)

var errNotBuilt = errors.New("web/dist is not built: run npm run build first")

func main() {
	if err := run(context.Background(), web.Built(), web.Handler(), os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// run serves h on a free port of 127.0.0.1, writes its address to stdout, and returns when
// stdin reaches its end. built tells whether the compiled interface is embedded: the
// browser test has no use for the page that explains how to build it.
func run(ctx context.Context, built bool, h http.Handler, stdin io.Reader, stdout io.Writer) error {
	if !built {
		return errNotBuilt
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	if _, err := fmt.Fprintf(stdout, "http://%s\n", ln.Addr()); err != nil {
		_ = srv.Close()
		return fmt.Errorf("write address: %w", err)
	}
	_, _ = io.Copy(io.Discard, stdin)
	if err := srv.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
