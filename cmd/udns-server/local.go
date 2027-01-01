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
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/backup"
	"github.com/patrickbrandao/udns-server/internal/cert"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/geoip"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/metrics"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// A single process uses a data folder at a time, so a command that changes something while the server runs asks the server
// to do it, over a Unix socket in the data folder. Whoever may open the socket is who runs the server, or the superuser: the
// same ones that could read and change the database. What goes over it is between two processes of the same version, and is
// not a public contract.
const (
	localSocket              = "udns.sock"
	localOperator            = "local operator"
	localReset               = "/reset-password"
	localHealthz             = "/healthz"
	localReadyz              = "/readyz"
	localStatus              = "/status"
	localServerRemove        = "/server/remove"
	localQueryLog            = "/query-log"
	localDebug               = "/debug"
	localBackupCreate        = "/backup/create"
	localBackupRestoreZone   = "/backup/restore-zone"
	localZoneResync          = "/zone/resync"
	localZoneNotify          = "/zone/notify"
	localZoneImport          = "/zone/import"
	localZoneExport          = "/zone/export"
	localZoneMem             = "/zone/mem"
	localZoneGenerateList    = "/zone/generate/list"
	localZoneGenerateAdd     = "/zone/generate/add"
	localZoneGenerateDelete  = "/zone/generate/delete"
	localZoneGeneratePreview = "/zone/generate/preview"
	localGroupList           = "/group/list"
	localGroupShow           = "/group/show"
	localGroupCreate         = "/group/create"
	localGroupDelete         = "/group/delete"
	localGroupAttach         = "/group/attach"
	localGroupDetach         = "/group/detach"
	localCertStatus          = "/cert/status"
	localCertRenew           = "/cert/renew"
	localTime                = 30 * time.Second
	backupLocalTime          = 5 * time.Minute
	maxZoneActionTimeout     = 10 * time.Minute
	maxLocal                 = 16 << 10
	maxZoneLocal             = 4 << 20
	maxLocalReply            = 4 << 20
	maxSwitchHours           = 72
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

// recordResetPasswordAudit writes a CLI audit entry for a password reset without logging any password or hash.
func recordResetPasswordAudit(ctx context.Context, db database, user string) {
	if db == nil {
		return
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "account.reset_password",
		Target: user,
		Detail: "temporary password set",
	})
}

// recordBackupCreateAudit writes a CLI audit entry for a manual backup without logging any secret or key.
func recordBackupCreateAudit(ctx context.Context, db database, created *backup.CreateResult) {
	if db == nil || created == nil {
		return
	}
	target := created.Filename
	if target == "" {
		target = filepath.Base(created.Path)
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "backup.create",
		Target: target,
		Detail: fmt.Sprintf("size_bytes=%d s3_uploaded=%t", created.SizeBytes, created.S3Uploaded),
	})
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

// startLocal opens the local socket. The server goes on without it: commands that talk to a
// running server then fall back to offline mode where supported or ask for the server to be stopped.
func (s *server) startLocal(context.Context) error {
	_ = os.Remove(filepath.Join(s.cfg.DataDir, localSocket)) // remove stale socket from a previous crash; this process already holds the database lock (specs/004)
	ln, err := listenLocal(s.cfg.DataDir)
	if err != nil {
		s.logger.Warn("the local socket is off; local CLI commands (status, healthcheck, admin reset-password, server remove, query-log, debug, backup) cannot reach the running server", ulog.String("error", s.reason(err)))
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+localHealthz, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, metrics.BodyOK+"\n")
	})
	mux.HandleFunc("GET "+localReadyz, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		status, body := http.StatusServiceUnavailable, metrics.BodyNotReady
		if s.health.Ready() {
			status, body = http.StatusOK, metrics.BodyReady
		}
		if s.health.WritesStopped() {
			body += "\n" + metrics.BodyWritesStopped
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body+"\n")
	})
	mux.HandleFunc("POST "+localReset, func(w http.ResponseWriter, r *http.Request) {
		var user string
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&user); err != nil {
			http.Error(w, "this is not a request of admin reset-password", http.StatusBadRequest)
			return
		}
		result := resetPassword(r.Context(), s.auth, user)
		if result.Error == "" {
			recordResetPasswordAudit(r.Context(), s.db, result.User)
			s.logger.Security(ulog.LevelInfo, "temporary password given by the local operator", ulog.String("user", result.User))
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(result); err != nil { //nolint:gosec // G117: the temporary password is what the operator asked for
			s.logger.Warn("the answer did not reach admin reset-password; run it again", ulog.String("error", s.reason(err)))
		}
	})
	mux.HandleFunc("GET "+localStatus, func(w http.ResponseWriter, r *http.Request) {
		res := s.buildCLIStatus(r.Context())
		writeLocalJSON(w, s.logger, "status", res)
	})
	mux.HandleFunc("POST "+localServerRemove, func(w http.ResponseWriter, r *http.Request) {
		var req serverRemoveRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid server remove request", http.StatusBadRequest)
			return
		}
		res := removeServerLocal(r.Context(), s.db, s.logger, req.Target)
		writeLocalJSON(w, s.logger, "server remove", res)
	})
	mux.HandleFunc("POST "+localQueryLog, func(w http.ResponseWriter, r *http.Request) {
		var req queryLogRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid query-log request", http.StatusBadRequest)
			return
		}
		res := applyQueryLogLocal(r.Context(), s.db, s.logger, s.cfg.Server.Name, s.sys.now, req, s.onSwitchChange)
		writeLocalJSON(w, s.logger, "query-log", res)
	})
	mux.HandleFunc("POST "+localDebug, func(w http.ResponseWriter, r *http.Request) {
		var req debugRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid debug request", http.StatusBadRequest)
			return
		}
		res := applyDebugLocal(r.Context(), s.db, s.logger, s.cfg.Server.Name, s.sys.now, req, s.onSwitchChange)
		writeLocalJSON(w, s.logger, "debug", res)
	})
	mux.HandleFunc("POST "+localBackupCreate, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(backupLocalTime))
		var res backupCreateResult
		if s.backup == nil || !s.backup.Enabled() {
			res.Error = backup.ErrKeyMissing.Error()
		} else {
			created, err := s.backup.Create(r.Context())
			if err != nil {
				res.Error = err.Error()
			} else {
				recordBackupCreateAudit(r.Context(), s.db, created)
				res.Result = created
			}
		}
		writeLocalJSON(w, s.logger, "backup create", res)
	})
	mux.HandleFunc("POST "+localBackupRestoreZone, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(backupLocalTime))
		var req backupRestoreZoneRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid backup restore request", http.StatusBadRequest)
			return
		}
		res := s.handleRestoreZoneLocal(r.Context(), req)
		writeLocalJSON(w, s.logger, "backup restore", res)
	})
	mux.HandleFunc("POST "+localZoneResync, func(w http.ResponseWriter, r *http.Request) {
		var req zoneActionRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone resync request", http.StatusBadRequest)
			return
		}
		reqTimeout := zoneActionTimeout(req.TimeoutMS)
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(reqTimeout + time.Second))
		actionCtx, cancel := context.WithTimeout(r.Context(), reqTimeout)
		defer cancel()
		res := s.handleZoneResyncLocal(actionCtx, req.Zone)
		writeLocalJSON(w, s.logger, "zone resync", res)
	})
	mux.HandleFunc("POST "+localZoneNotify, func(w http.ResponseWriter, r *http.Request) {
		var req zoneActionRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone notify request", http.StatusBadRequest)
			return
		}
		reqTimeout := zoneActionTimeout(req.TimeoutMS)
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(reqTimeout + time.Second))
		actionCtx, cancel := context.WithTimeout(r.Context(), reqTimeout)
		defer cancel()
		res := s.handleZoneNotifyLocal(actionCtx, req.Zone)
		writeLocalJSON(w, s.logger, "zone notify", res)
	})
	mux.HandleFunc("POST "+localZoneImport, func(w http.ResponseWriter, r *http.Request) {
		var req zoneImportRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxZoneLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone import request", http.StatusBadRequest)
			return
		}
		res := importZoneIntoStore(r.Context(), s.db, req)
		writeLocalJSON(w, s.logger, "zone import", res)
	})
	mux.HandleFunc("POST "+localZoneExport, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(backupLocalTime))
		var req zoneActionRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone export request", http.StatusBadRequest)
			return
		}
		zoneName, data, status, errMsg := exportZoneBytesFromStore(r.Context(), s.db, req.Zone)
		if errMsg != "" {
			http.Error(w, errMsg, status)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-UDNS-Zone", zoneName)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(data); err != nil && s.logger != nil {
			s.logger.Warn("the answer did not reach local CLI command", ulog.String("command", "zone export"), ulog.Err(err))
		}
	})
	mux.HandleFunc("POST "+localZoneMem, func(w http.ResponseWriter, r *http.Request) {
		var req zoneMemRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone mem request", http.StatusBadRequest)
			return
		}
		res := zoneMemFromStore(s.db, req)
		writeLocalJSON(w, s.logger, "zone mem", res)
	})
	mux.HandleFunc("POST "+localZoneGenerateList, func(w http.ResponseWriter, r *http.Request) {
		var req zoneGenerateListRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone generate list request", http.StatusBadRequest)
			return
		}
		res := listZoneGenerateLocal(r.Context(), s.db, s.cfg.Transfer.MaxXFRExpand, req)
		writeLocalJSON(w, s.logger, "zone generate list", res)
	})
	mux.HandleFunc("POST "+localZoneGenerateAdd, func(w http.ResponseWriter, r *http.Request) {
		var req zoneGenerateAddRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone generate add request", http.StatusBadRequest)
			return
		}
		res := addZoneGenerateLocal(r.Context(), s.db, s.logger, s.cfg.Transfer.MaxXFRExpand, req)
		writeLocalJSON(w, s.logger, "zone generate add", res)
	})
	mux.HandleFunc("POST "+localZoneGenerateDelete, func(w http.ResponseWriter, r *http.Request) {
		var req zoneGenerateDeleteRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone generate delete request", http.StatusBadRequest)
			return
		}
		res := deleteZoneGenerateLocal(r.Context(), s.db, s.logger, req)
		writeLocalJSON(w, s.logger, "zone generate delete", res)
	})
	mux.HandleFunc("POST "+localZoneGeneratePreview, func(w http.ResponseWriter, r *http.Request) {
		var req zoneGeneratePreviewRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid zone generate preview request", http.StatusBadRequest)
			return
		}
		res := previewZoneGenerateLocal(s.db, req)
		writeLocalJSON(w, s.logger, "zone generate preview", res)
	})
	mux.HandleFunc("POST "+localGroupList, func(w http.ResponseWriter, r *http.Request) {
		var req groupListRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group list request", http.StatusBadRequest)
			return
		}
		res := listRecordGroupsLocal(s.db, req)
		writeLocalJSON(w, s.logger, "group list", res)
	})
	mux.HandleFunc("POST "+localGroupShow, func(w http.ResponseWriter, r *http.Request) {
		var req groupShowRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group show request", http.StatusBadRequest)
			return
		}
		res := showRecordGroupLocal(r.Context(), s.db, req)
		writeLocalJSON(w, s.logger, "group show", res)
	})
	mux.HandleFunc("POST "+localGroupCreate, func(w http.ResponseWriter, r *http.Request) {
		var req groupCreateRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group create request", http.StatusBadRequest)
			return
		}
		res := createRecordGroupLocal(r.Context(), s.db, s.logger, req)
		writeLocalJSON(w, s.logger, "group create", res)
	})
	mux.HandleFunc("POST "+localGroupDelete, func(w http.ResponseWriter, r *http.Request) {
		var req groupDeleteRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group delete request", http.StatusBadRequest)
			return
		}
		res := deleteRecordGroupLocal(r.Context(), s.db, s.logger, req)
		writeLocalJSON(w, s.logger, "group delete", res)
	})
	mux.HandleFunc("POST "+localGroupAttach, func(w http.ResponseWriter, r *http.Request) {
		var req groupAttachRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group attach request", http.StatusBadRequest)
			return
		}
		res := attachRecordGroupLocal(r.Context(), s.db, s.logger, req)
		writeLocalJSON(w, s.logger, "group attach", res)
	})
	mux.HandleFunc("POST "+localGroupDetach, func(w http.ResponseWriter, r *http.Request) {
		var req groupDetachRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid group detach request", http.StatusBadRequest)
			return
		}
		res := detachRecordGroupLocal(r.Context(), s.db, s.logger, req)
		writeLocalJSON(w, s.logger, "group detach", res)
	})
	mux.HandleFunc("POST "+localCertStatus, func(w http.ResponseWriter, r *http.Request) {
		var req certLocalRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid cert status request", http.StatusBadRequest)
			return
		}
		res := s.handleCertStatusLocal(r.Context(), req)
		writeLocalJSON(w, s.logger, "cert status", res)
	})
	mux.HandleFunc("POST "+localCertRenew, func(w http.ResponseWriter, r *http.Request) {
		var req certLocalRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocal)).Decode(&req); err != nil {
			http.Error(w, "invalid cert renew request", http.StatusBadRequest)
			return
		}
		reqTimeout := zoneActionTimeout(req.TimeoutMS)
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(reqTimeout + time.Second))
		actionCtx, cancel := context.WithTimeout(r.Context(), reqTimeout)
		defer cancel()
		res := s.handleCertRenewLocal(actionCtx, req)
		writeLocalJSON(w, s.logger, "cert renew", res)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: localTime, ReadTimeout: localTime, WriteTimeout: localTime, MaxHeaderBytes: maxLocal,
		ErrorLog: stdlog.New(newHTTPErrorLog(s.logger, "local socket"), "", 0)}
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

func writeLocalJSON(w http.ResponseWriter, logger *ulog.Logger, action string, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil && logger != nil {
		logger.Warn("the answer did not reach local CLI command", ulog.String("command", action), ulog.Err(err))
	}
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
	if !isSocketUnavailable(askErr) {
		return resetResult{Error: fmt.Sprintf("the server did not answer in its data folder, so the password may have changed or not: %v", askErr)}
	}
	db, errMsg := s.openOfflineDatabase(ctx, dir, askErr)
	if errMsg != "" {
		return resetResult{Error: errMsg}
	}
	m := auth.New(db, auth.Options{})
	result = resetPassword(ctx, m, user)
	m.Close()
	if result.Error == "" {
		recordResetPasswordAudit(ctx, db, result.User)
	}
	if err := db.Close(); err != nil && result.Error == "" {
		printf(s.stderr, "%s admin reset-password: the database was not closed well; the next start recovers it: %v\n", programName, err)
	}
	return result
}

// isSocketUnavailable reports whether err means no live local socket is listening at the path.
func isSocketUnavailable(err error) bool {
	return errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENAMETOOLONG) ||
		errors.Is(err, syscall.ENOTDIR)
}

// openOfflineDatabase opens an existing udns.db in dir when no server is listening on udns.sock,
// ensuring nothing is created in an empty directory and the process runs as the database owner.
func (s *system) openOfflineDatabase(ctx context.Context, dir string, askErr error) (database, string) {
	file := filepath.Join(dir, "udns.db")
	info, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Sprintf("there is no database in the data folder: %v", err)
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); ok && int64(owner.Uid) != int64(s.euid()) {
		return nil, fmt.Sprintf("the database is of the user with the number %d: run this command as that user", owner.Uid)
	}
	db, err := s.openStore(ctx, dir)
	if errors.Is(err, store.ErrInUse) {
		return nil, fmt.Sprintf("the server is running and has no local socket (%v): stop it, and try again", askErr)
	}
	if err != nil {
		return nil, fmt.Sprintf("cannot open the database: %v", err)
	}
	return db, ""
}

// askLocal asks the server that listens on a local socket.
func askLocal(ctx context.Context, socket, user string) (result resetResult, err error) {
	err = localDoJSON(ctx, socket, http.MethodPost, localReset, user, &result)
	return result, err
}

// localDoRaw performs one HTTP request with an optional JSON body over the local Unix socket
// and returns the raw *http.Response so streaming commands (such as zone export) are not
// truncated by maxLocalReply. The caller must close the returned response body.
func localDoRaw(ctx context.Context, socket, method, path string, reqBody any) (*http.Response, error) {
	var body io.Reader = http.NoBody
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	return client.Do(req)
}

// localDoJSON performs one JSON HTTP request over the local Unix socket.
func localDoJSON(ctx context.Context, socket, method, path string, reqBody, respOut any) error {
	answer, err := localDoRaw(ctx, socket, method, path, reqBody)
	if err != nil {
		return err
	}
	defer func() { _ = answer.Body.Close() }()
	if answer.StatusCode != http.StatusOK {
		return fmt.Errorf("it answered %s", answer.Status)
	}
	if respOut == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(answer.Body, maxLocalReply)).Decode(respOut)
}

// buildCLIStatus assembles the rich server status returned by GET /status on udns.sock.
func (s *server) buildCLIStatus(ctx context.Context) cliStatusResult {
	v := currentVersion()
	now := s.sys.now().UTC()
	res := cliStatusResult{
		Server:        s.cfg.Server.Name,
		Version:       v.Version,
		Commit:        v.Commit,
		Ready:         s.health.Ready(),
		Waiting:       s.health.Waiting(),
		WritesStopped: s.health.WritesStopped(),
		Started:       s.start.UTC().Truncate(time.Millisecond),
		UptimeSeconds: max(int64(now.Sub(s.start).Seconds()), 0),
		Sync: cliSyncStatus{
			State:      string(api.SyncSynchronized),
			Since:      s.start.UTC().Truncate(time.Millisecond),
			PeersTotal: len(s.cfg.Sync.Peers),
		},
		Peers:    []cliPeerStatus{},
		Warnings: []cliWarning{},
	}
	if s.db != nil {
		res.ServerID = s.db.ServerID().String()
		if ql, err := s.db.GetSwitch(ctx, store.SwitchQueryLog); err == nil {
			res.QueryLog = cliSwitchStatus{Enabled: ql.Enabled, Until: ql.Until}
		}
		if dbg, err := s.db.GetSwitch(ctx, store.SwitchDebug); err == nil {
			res.Debug = cliSwitchStatus{Enabled: dbg.Enabled, Until: dbg.Until}
		}
		if missing, _, err := s.db.CountMissingPrivate(ctx); err == nil {
			res.MissingSecrets = missing
		}
	}
	if s.sync != nil {
		st := s.sync.Status()
		res.Sync = cliSyncStatus{
			State:          string(st.State),
			Since:          st.Since.UTC().Truncate(time.Millisecond),
			PeersTotal:     st.PeersTotal,
			PeersConnected: st.PeersConnected,
			PendingBatches: st.PendingBatches,
		}
		for _, w := range st.Warnings {
			res.Warnings = append(res.Warnings, cliWarning{Code: w.Code, Detail: w.Detail})
		}
	} else if len(s.cfg.Sync.Peers) > 0 {
		res.Sync.State = string(api.SyncIsolated)
	}
	if s.db != nil {
		res.Peers = s.collectCLIPeers(ctx)
		if s.auth != nil && !res.Waiting {
			if admins, err := s.auth.Administrators(ctx); err == nil && admins == 0 {
				res.Warnings = append(res.Warnings, cliWarning{Code: "no_administrator", Detail: api.NoAdministrator})
			}
		}
	}
	if res.WritesStopped {
		res.Warnings = append(res.Warnings, cliWarning{
			Code:   "writes_stopped",
			Detail: "The database accepts no change until the server restarts. Its log has the cause.",
		})
	}
	if s.certProvider != nil {
		cst := s.certProvider.Status()
		if cst.Source != cert.SourceNone {
			res.Certificate = cliCertStatus{
				Enabled:        true,
				Source:         cst.Source,
				Issuer:         cst.Issuer,
				RenewalFailing: cst.RenewalFailing,
				LastError:      cst.LastError,
			}
			if !cst.NotBefore.IsZero() {
				t := cst.NotBefore.UTC()
				res.Certificate.NotBefore = &t
			}
			if !cst.NotAfter.IsZero() {
				t := cst.NotAfter.UTC()
				res.Certificate.NotAfter = &t
			}
			if cst.RenewalFailing {
				res.Warnings = append(res.Warnings, cliWarning{Code: "certificate_not_renewed", Detail: cst.LastError})
			}
		}
	}
	if s.backup != nil {
		bst := s.backup.Status()
		res.Backup = &bst
		for _, w := range bst.Warnings {
			res.Warnings = append(res.Warnings, cliWarning{Code: w.Code, Detail: w.Detail})
		}
	} else {
		res.Warnings = append(res.Warnings, cliWarning{Code: "backup_disabled", Detail: "Automatic backups are not enabled."})
	}
	var gs geoip.Status
	if s.geoip != nil {
		gs = s.geoip.Status()
	}
	res.GeoIP = cliGeoIPStatus{
		Configured: gs.Configured,
		Loaded:     gs.Loaded,
	}
	if gs.Loaded && !gs.UpdatedAt.IsZero() {
		u := gs.UpdatedAt.UTC().Truncate(time.Millisecond)
		res.GeoIP.UpdatedAt = &u
	}
	if s.db != nil && s.db.HasCountryViews() && !gs.Loaded {
		detail := "Country views are configured, but no GeoIP database is loaded. Country conditions will not match."
		if gs.Configured && gs.Err != nil {
			detail = "The configured GeoIP database could not be loaded; country view conditions will not match. The server log has the cause."
		}
		res.Warnings = append(res.Warnings, cliWarning{Code: "geoip_unavailable", Detail: detail})
	}
	return res
}

func (s *server) collectCLIPeers(ctx context.Context) []cliPeerStatus {
	items, err := s.db.Items(ctx, store.Query{Kind: store.KindServer})
	if err != nil {
		return []cliPeerStatus{}
	}
	selfID := s.db.ServerID().String()
	liveByID := map[string]api.SyncPeer{}
	if s.sync != nil {
		prov := &syncProvider{engine: s.sync}
		for _, p := range prov.SyncPeers() {
			liveByID[p.ID] = p
		}
	}
	peers := make([]cliPeerStatus, 0, len(items))
	for _, item := range items {
		var data api.ServerData
		_ = json.Unmarshal(item.Value.Data, &data)
		p := cliPeerStatus{
			ID:        item.Key.ID,
			Name:      data.Name,
			Self:      item.Key.ID == selfID,
			Addresses: data.Addresses,
			Software:  data.Software,
		}
		if p.Self && p.Name == "" {
			p.Name = s.cfg.Server.Name
		}
		if live, ok := liveByID[item.Key.ID]; ok {
			p.State = string(live.State)
			p.Connected = live.Connected
			if len(live.Addresses) > 0 {
				p.Addresses = live.Addresses
			}
			if live.Software != "" {
				p.Software = live.Software
			}
			p.PendingBatches = live.PendingBatches
			p.LagMS = live.LagMS
			if !live.LastConfirmedAt.IsZero() {
				t := live.LastConfirmedAt.UTC()
				p.LastConfirmedAt = &t
			}
		} else if p.Self {
			p.Connected = true
		}
		peers = append(peers, p)
	}
	slices.SortFunc(peers, func(a, b cliPeerStatus) int {
		return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID)
	})
	return peers
}

func (s *server) handleRestoreZoneLocal(ctx context.Context, req backupRestoreZoneRequest) backupRestoreZoneResult {
	key, ok := s.cfg.Backup.KeyBytes()
	if !ok {
		return backupRestoreZoneResult{Error: backup.ErrKeyMissing.Error()}
	}
	defer clear(key)
	st := unwrapStore(s.db)
	if st == nil {
		return backupRestoreZoneResult{Error: "store is unavailable"}
	}
	restored, err := backup.RestoreZone(ctx, req.File, key, st, req.Zone, localOperator)
	if err != nil {
		return backupRestoreZoneResult{Error: err.Error()}
	}
	for range len(restored.Batches) {
		s.edits.IncEdit(string(store.SourceCLI))
	}
	_, _ = s.db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "backup.restore_zone",
		Target: restored.Zone,
		Detail: fmt.Sprintf("restored %d rrsets (%d changes)", restored.RRsetsRestored, restored.ChangesApplied),
	})
	if s.logger != nil {
		s.logger.Security(ulog.LevelInfo, "zone restored from backup by local operator",
			ulog.String("zone", restored.Zone), ulog.Int("rrsets", restored.RRsetsRestored))
	}
	return backupRestoreZoneResult{Result: restored}
}

// removeServerLocal removes a server from KindServer by ID or name and writes a CLI audit entry.
func removeServerLocal(ctx context.Context, db database, logger *ulog.Logger, target string) serverRemoveResult {
	target = strings.TrimSpace(target)
	if target == "" {
		return serverRemoveResult{Error: "server name or ID is required"}
	}
	if strings.EqualFold(target, db.ServerID().String()) {
		return serverRemoveResult{Error: "a server cannot remove itself; run this command on another server"}
	}
	items, err := db.Items(ctx, store.Query{Kind: store.KindServer})
	if err != nil {
		return serverRemoveResult{Error: err.Error()}
	}
	var match *store.Item
	var matchName string
	var nameMatches []store.Item
	var nameMatchNames []string
	for i := range items {
		item := items[i]
		var data api.ServerData
		_ = json.Unmarshal(item.Value.Data, &data)
		if strings.EqualFold(item.Key.ID, target) {
			match = &item
			matchName = data.Name
			break
		}
		if data.Name != "" && strings.EqualFold(data.Name, target) {
			nameMatches = append(nameMatches, item)
			nameMatchNames = append(nameMatchNames, data.Name)
		}
	}
	if match == nil {
		switch len(nameMatches) {
		case 0:
			return serverRemoveResult{Error: "server not found"}
		case 1:
			match = &nameMatches[0]
			matchName = nameMatchNames[0]
		default:
			return serverRemoveResult{Error: "multiple servers share this name; specify the server ID instead"}
		}
	}
	if match.Key.ID == db.ServerID().String() {
		return serverRemoveResult{Error: "a server cannot remove itself; run this command on another server"}
	}
	if _, err := db.Commit(ctx, store.Edit{
		Author: localOperator,
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: match.Key, Base: match.Version}},
	}); err != nil {
		return serverRemoveResult{Error: err.Error()}
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "server.remove",
		Target: match.Key.ID,
		Detail: matchName,
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "server removed by local operator",
			ulog.String("server_id", match.Key.ID), ulog.String("name", matchName))
	}
	return serverRemoveResult{ID: match.Key.ID, Name: matchName, Removed: true}
}

func switchDetailText(enabled bool, hours *int) string {
	if !enabled {
		return "disabled"
	}
	if hours == nil {
		return "enabled (indefinite)"
	}
	return fmt.Sprintf("enabled (%dh)", *hours)
}

func applyQueryLogLocal(ctx context.Context, db database, logger *ulog.Logger, serverName string, nowFn func() time.Time, req queryLogRequest, onChange func(store.SwitchName, store.SwitchState)) switchCommandResult {
	zoneRaw := strings.TrimSpace(req.Zone)
	if zoneRaw != "" {
		zn, err := dns.ParseName(zoneRaw)
		if err != nil {
			return switchCommandResult{Error: fmt.Sprintf("invalid zone name: %v", err)}
		}
		zi, ok := db.ZoneInfo(store.ZoneKey(zn))
		if !ok {
			return switchCommandResult{Error: "zone not found"}
		}
		var until *time.Time
		if req.Enabled && req.Hours != nil {
			if *req.Hours < 1 || *req.Hours > maxSwitchHours {
				return switchCommandResult{Error: fmt.Sprintf("hours must be between 1 and %d", maxSwitchHours)}
			}
			u := nowFn().UTC().Truncate(time.Second).Add(time.Duration(*req.Hours) * time.Hour)
			until = &u
		}
		if _, err := db.SetZoneQueryLog(ctx, store.ZoneQueryLogChange{
			Author:  localOperator,
			Source:  store.SourceCLI,
			Zone:    store.ZoneKey(zn),
			Base:    zi.Version,
			Enabled: req.Enabled,
			Until:   until,
		}); err != nil {
			return switchCommandResult{Error: err.Error()}
		}
		zoneText := strings.TrimSuffix(zn.Lower().String(), ".")
		_, _ = db.RecordAudit(ctx, store.AuditEntry{
			Origin: string(store.SourceCLI),
			Action: "zone.query_log",
			Target: zoneText,
			Detail: switchDetailText(req.Enabled, req.Hours),
		})
		if logger != nil {
			logger.Security(ulog.LevelInfo, "zone query log changed by local operator",
				ulog.String("zone", zoneText), ulog.Bool("enabled", req.Enabled))
		}
		return switchCommandResult{Scope: "zone", Zone: zoneText, Enabled: req.Enabled, Until: until}
	}

	var until *time.Time
	if req.Enabled {
		if req.Hours == nil || *req.Hours < 1 || *req.Hours > maxSwitchHours {
			return switchCommandResult{Error: fmt.Sprintf("hours must be between 1 and %d", maxSwitchHours)}
		}
		u := nowFn().UTC().Truncate(time.Second).Add(time.Duration(*req.Hours) * time.Hour)
		until = &u
	}
	cur, err := db.GetSwitch(ctx, store.SwitchQueryLog)
	if err != nil {
		return switchCommandResult{Error: err.Error()}
	}
	updated, err := db.SetSwitch(ctx, store.SwitchQueryLog, cur.Version, req.Enabled, until)
	if err != nil {
		return switchCommandResult{Error: err.Error()}
	}
	if onChange != nil {
		onChange(store.SwitchQueryLog, updated)
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "query_log.set",
		Target: serverName,
		Detail: switchDetailText(req.Enabled, req.Hours),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "query_log changed by local operator", ulog.Bool("enabled", req.Enabled))
	}
	return switchCommandResult{Scope: "server", Enabled: updated.Enabled, Until: updated.Until}
}

func applyDebugLocal(ctx context.Context, db database, logger *ulog.Logger, serverName string, nowFn func() time.Time, req debugRequest, onChange func(store.SwitchName, store.SwitchState)) switchCommandResult {
	var until *time.Time
	if req.Enabled {
		if req.Hours == nil || *req.Hours < 1 || *req.Hours > maxSwitchHours {
			return switchCommandResult{Error: fmt.Sprintf("hours must be between 1 and %d", maxSwitchHours)}
		}
		u := nowFn().UTC().Truncate(time.Second).Add(time.Duration(*req.Hours) * time.Hour)
		until = &u
	}
	cur, err := db.GetSwitch(ctx, store.SwitchDebug)
	if err != nil {
		return switchCommandResult{Error: err.Error()}
	}
	updated, err := db.SetSwitch(ctx, store.SwitchDebug, cur.Version, req.Enabled, until)
	if err != nil {
		return switchCommandResult{Error: err.Error()}
	}
	if onChange != nil {
		onChange(store.SwitchDebug, updated)
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "debug.set",
		Target: serverName,
		Detail: switchDetailText(req.Enabled, req.Hours),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "debug changed by local operator", ulog.Bool("enabled", req.Enabled))
	}
	return switchCommandResult{Scope: "server", Enabled: updated.Enabled, Until: updated.Until}
}
