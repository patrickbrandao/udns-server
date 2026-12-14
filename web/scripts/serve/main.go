// Command serve serves the interface, as the server does, on a free local port, for the browser
// test (web/scripts/browser-test.mjs). It prints the address on the first line of its output
// and stops when its standard input is closed. From web/:
//
//	go run ./scripts/serve [-dir folder] [-api address]
//
// Without -dir it serves the interface embedded in the binary, with web.Handler. With it, the
// one that another build wrote there. With -api, the requests under /api/ go to the server at
// this address, such as http://127.0.0.1:2080, so that the page and the API have one origin.
//
// It is a development tool: no package of the product imports it, so it is not part of the
// udns-server binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"

	"github.com/patrickbrandao/udns-server/web"
)

var (
	errNotBuilt = errors.New("web/dist is not built: run npm run build first")
	errAddress  = errors.New("the address of the API is not http://host:port")
)

func main() {
	dir := flag.String("dir", "", "folder of the interface, in place of the embedded one")
	api := flag.String("api", "", "address of the server that answers under /api/")
	flag.Parse()
	h, err := handler(web.Built(), *dir, *api)
	if err == nil {
		err = run(context.Background(), h, os.Stdin, os.Stdout)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// handler returns what serves the interface and, when api is an address, sends the requests of
// the API to it. built tells whether the compiled interface is embedded: the browser test has
// no use for the page that explains how to build it.
func handler(built bool, dir, api string) (http.Handler, error) {
	if dir == "" && !built {
		return nil, errNotBuilt
	}
	page := web.Handler()
	if dir != "" {
		var err error
		if page, err = web.NewHandler(os.DirFS(dir)); err != nil {
			return nil, fmt.Errorf("interface of %s: %w", dir, err)
		}
	}
	if api == "" {
		return page, nil
	}
	target, err := url.Parse(api)
	if err != nil || target.Scheme != "http" || target.Host == "" {
		return nil, errAddress
	}
	mux := http.NewServeMux()
	mux.Handle("/", page)
	// Nothing says who asks: the server sees a client of this same machine, as it is.
	mux.Handle("/api/", &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) },
	})
	return mux, nil
}

// run serves h on a free port of 127.0.0.1, writes its address to stdout, and returns when
// stdin reaches its end.
func run(ctx context.Context, h http.Handler, stdin io.Reader, stdout io.Writer) error {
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
