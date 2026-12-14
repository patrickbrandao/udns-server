package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// A single process uses a data folder at a time, so a command that changes something while the server runs asks the server
// to do it, over a Unix socket in the data folder. Whoever may open the socket is who runs the server, or the superuser: the
// same ones that could read and change the database. What goes over it is between two processes of the same version, and is
// not a public contract.
const (
	localSocket = "udns.sock"
	localReset  = "/reset-password"
	localTime   = 30 * time.Second
	maxLocal    = 16 << 10
)

// resetResult is the output of admin reset-password --json, whose field names are part of the command line contract. It is
// also the answer over the local socket.
type resetResult struct {
	User string `json:"user"`
	// Password is the temporary one, or "" when there was an error.
	Password string `json:"password"`
	// Active and Administrator are the ones of the account, which the command does not change.
	Active        bool `json:"active"`
	Administrator bool `json:"administrator"`
	// Error says why the password was not changed, or is "" when it was.
	Error string `json:"error"`
}

// resetPassword gives an account a temporary password.
func resetPassword(ctx context.Context, m *auth.Manager, user string) resetResult {
	password, account, err := m.ResetPassword(ctx, m.Operator(), user)
	switch {
	case err == nil:
		return resetResult{User: account.Name, Password: password.Reveal(), Active: account.Active, Administrator: account.Administrator}
	case errors.Is(err, auth.ErrNotFound):
		return resetResult{Error: "there is no account with this name"}
	case errors.Is(err, store.ErrCommitUnknown):
		return resetResult{Error: "the disk failed while the change was being confirmed; after the server restarts, try again"}
	}
	return resetResult{Error: err.Error()}
}

// startLocal opens the local socket. The server goes on without it: the command then asks for the server to be stopped.
func (s *server) startLocal(context.Context) error {
	ln, err := listenLocal(s.cfg.DataDir)
	if err != nil {
		s.logger.Warn("the local socket is off; \"admin reset-password\" will only work with the server stopped", ulog.String("error", s.reason(err)))
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+localReset, func(w http.ResponseWriter, r *http.Request) {
		var user string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&user); err != nil {
			http.Error(w, "this is not a request of admin reset-password", http.StatusBadRequest)
			return
		}
		result := resetPassword(r.Context(), s.auth, user)
		if result.Error == "" {
			s.logger.Security(ulog.LevelInfo, "temporary password given by the local operator", ulog.String("user", result.User))
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(result); err != nil { //nolint:gosec // G117: the temporary password is what the operator asked for
			s.logger.Warn("the answer did not reach admin reset-password; run it again", ulog.String("error", s.reason(err)))
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: localTime, ReadTimeout: localTime, WriteTimeout: localTime, MaxHeaderBytes: maxLocal,
		ErrorLog: stdlog.New(httpErrorLog{s.logger, "local socket"}, "", 0)}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("the local socket stopped", ulog.String("error", s.reason(err)))
		}
	}()
	s.listeners = append(s.listeners, listener{"local socket", func(ctx context.Context) error {
		_ = os.Remove(filepath.Join(s.cfg.DataDir, localSocket)) // first: another server may come as soon as the database closes
		err := srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
		return err
	}})
	return nil
}

// listenLocal opens the socket in a data folder that this process has the lock of, so that one that is there is of a process
// that ended. It is born in a folder of its own, which nobody else can enter, and takes its place once it has its permissions.
func listenLocal(dir string) (net.Listener, error) {
	own, err := os.MkdirTemp(dir, ".s")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(own) }()
	path := filepath.Join(own, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false) // it moves
	if err = os.Chmod(path, 0o600); err == nil {
		err = os.Rename(path, filepath.Join(dir, localSocket))
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func runResetPassword(sys *system, args []string) int {
	fs := newFlagSet("admin reset-password", "[--config <file>] [--json] <account>",
		"Give an account a temporary password, which has to be changed at the first access, and end its sessions.\n"+
			"It works with the server running and with it stopped. Run it as the user of the server.")
	fs.argument = "<account>"
	path := fs.configFlag()
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		printf(sys.stderr, "%s admin reset-password: %v\n", programName, err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), localTime)
	defer cancel()
	result := sys.resetPassword(ctx, cfg.DataDir, fs.value)
	if *asJSON {
		code := exitOK
		if result.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "admin reset-password", result, code)
	}
	if result.Error != "" {
		printf(sys.stderr, "%s admin reset-password: %s\n", programName, result.Error)
		return exitFailure
	}
	text := fmt.Sprintf("Temporary password of %s: %s\nIt has to be changed at the first access. The sessions of the account have ended.\n",
		result.User, result.Password)
	if !result.Active {
		text += "The account is not active: an administrator has to activate it before anybody can sign in with it.\n"
	}
	if _, err := io.WriteString(sys.stdout, text); err != nil {
		printf(sys.stderr, "%s admin reset-password: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}

// resetPassword asks the running server for the change, or makes it when there is none.
func (s *system) resetPassword(ctx context.Context, dir, user string) resetResult {
	result, askErr := askLocal(ctx, filepath.Join(dir, localSocket), user)
	if askErr == nil {
		return result
	}
	if !errors.Is(askErr, fs.ErrNotExist) && !errors.Is(askErr, syscall.ECONNREFUSED) && !errors.Is(askErr, syscall.EINVAL) {
		return resetResult{Error: fmt.Sprintf("the server did not answer in its data folder, so the password may have changed or not: %v", askErr)}
	}

	// Nothing is created in a folder that is not of a server, nor with an owner that the server could not use.
	file := filepath.Join(dir, "udns.db")
	info, err := os.Stat(file)
	if err != nil {
		return resetResult{Error: fmt.Sprintf("there is no database in the data folder: %v", err)}
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); ok && int64(owner.Uid) != int64(s.euid()) {
		return resetResult{Error: fmt.Sprintf("the database is of the user with the number %d: run this command as that user", owner.Uid)}
	}
	db, err := s.openStore(ctx, dir)
	if errors.Is(err, store.ErrInUse) {
		return resetResult{Error: fmt.Sprintf("the server is running and has no local socket (%v): stop it, and try again", askErr)}
	}
	if err != nil {
		return resetResult{Error: fmt.Sprintf("cannot open the database: %v", err)}
	}
	m := auth.New(db, auth.Options{})
	result = resetPassword(ctx, m, user)
	m.Close()
	if err := db.Close(); err != nil && result.Error == "" {
		printf(s.stderr, "%s admin reset-password: the database was not closed well; the next start recovers it: %v\n", programName, err)
	}
	return result
}

// askLocal asks the server that listens on a local socket.
func askLocal(ctx context.Context, socket, user string) (result resetResult, err error) {
	body, err := json.Marshal(user)
	if err != nil {
		return result, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+localReset, bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
	answer, err := client.Do(r)
	if err != nil {
		return result, err
	}
	defer func() { _ = answer.Body.Close() }()
	if answer.StatusCode != http.StatusOK {
		return result, fmt.Errorf("it answered %s", answer.Status)
	}
	err = json.NewDecoder(io.LimitReader(answer.Body, maxLocal)).Decode(&result)
	return result, err
}
