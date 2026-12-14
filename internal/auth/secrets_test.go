package auth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Passwords, tokens, the values of the sessions and what is kept of them are in no value or error of
// this package, however it is printed, nor in the logs, the history or the files.
func TestSecretsDoNotShow(t *testing.T) {
	dir := t.TempDir()
	s := must[*store.Store](t)(store.Open(t.Context(), dir))
	defer func() { _ = s.Close() }()
	m := New(s, Options{})
	defer m.Close()
	ctx, op := t.Context(), m.Operator()

	first, next, wrong := secret("first secret phrase"), secret("second secret phrase"), secret("wrong secret phrase")
	found := []any{m}
	keep := func(values ...any) { found = append(found, values...) }
	n := NewAccount{Name: "ana", Administrator: true, Email: "ana@example.net", Password: first}
	a := must[Account](t)(m.CreateAccount(ctx, op, n))
	_, err := m.CreateAccount(ctx, op, n)
	keep(n, a, err, second(m.Login(ctx, "ana", wrong, someone)), second(m.Login(ctx, wrong.Reveal(), wrong, someone)))
	session := must[Session](t)(m.Login(ctx, "ana", first, someone))
	keep(session, second(m.ChangePassword(ctx, session.Value, someone, wrong, next)), second(m.ChangePassword(ctx, session.Value, someone, first, first)))
	a = must[Account](t)(m.ChangePassword(ctx, session.Value, someone, first, next))
	c := must[*Caller](t)(m.Session(ctx, session.Value))
	token, value, err := m.CreateToken(ctx, c, NewToken{Name: "t", Scope: Scope{Role: Viewer, AllZones: true}})
	if err != nil {
		t.Fatal(err)
	}
	caller := must[*Caller](t)(m.Token(ctx, value, store.SourceAPI))
	keep(a, c, token, value, caller, must[[]Token](t)(m.Tokens(ctx, c)), second(m.Token(ctx, secret(value.Reveal()+"0"), store.SourceAPI)), AccountChange{Password: &first})
	temporary, a, err := m.ResetPassword(ctx, op, "ana")
	keep(temporary, a, err, second(m.UpdateAccount(ctx, op, "ana", token.Version, AccountChange{Password: &first})),
		second(m.UpdateAccount(ctx, op, "ana", a.Version, AccountChange{Password: &session.Value})))
	private := must[store.Private](t)(s.Private(ctx, accountKey("ana"))).Reveal()
	var kept accountPrivate
	if err := json.Unmarshal(private, &kept); err != nil || parseVerifier(kept.Password) == nil {
		t.Fatalf("the account has no password: %v", err)
	}
	digest := digestOf(value)

	keep(must[[]Account](t)(m.Accounts(ctx, op))) // as read from the store, and m has them in memory now
	var out bytes.Buffer
	logger := must[*log.Logger](t)(log.New(log.Options{Stdout: &out, Service: []log.Destination{"stdout"}}))
	var text strings.Builder
	slogger := slog.New(slog.NewJSONHandler(&text, nil))
	for _, v := range found {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			line := fmt.Sprintf(format, v)
			text.WriteString(line + "\n")
			logger.Error("a value", log.String("value", line))
		}
		slogger.Error("a value", "value", v)
		if _, ok := v.(*Manager); !ok {
			if b, err := json.Marshal(v); err == nil {
				text.Write(b)
			}
		}
	}
	if err := logger.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	history := must[[]store.HistoryBatch](t)(s.History(ctx, store.HistoryQuery{Kinds: []store.Kind{store.KindAccount, store.KindToken, store.KindPermission}}))
	if len(history) != 5 {
		t.Fatalf("%d batches in the history", len(history))
	}
	for _, b := range history {
		for _, c := range b.Changes {
			fmt.Fprintf(&text, "%s %s %s %s %s\n", b.Author, c.Key, c.Value.Data, c.Previous.Data, c.Private.Reveal())
		}
	}
	places := map[string][]byte{"printed values and history": []byte(text.String()), "logs": out.Bytes()}
	files := os.DirFS(dir)
	err = fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			places[path], err = fs.ReadFile(files, path)
		}
		return err
	})
	if err != nil || len(places) < 4 {
		t.Fatalf("%d places to look in: %v", len(places), err)
	}
	if out.Len() == 0 || !strings.Contains(text.String(), config.Redacted) {
		t.Fatal("nothing was printed")
	}

	id, random, _ := strings.Cut(strings.TrimPrefix(value.Reveal(), tokenPrefix), "_")
	if !strings.Contains(text.String(), id) {
		t.Error("the history does not say which token it was")
	}
	v := parseVerifier(kept.Password)
	for what, hidden := range map[string]string{
		"first password": first.Reveal(), "second password": next.Reveal(), "wrong password": wrong.Reveal(), "temporary password": temporary.Reveal(),
		"session": session.Value.Reveal(), "token": random, "hash of the token": string(digest[:]),
		"hash of the password": strings.Split(kept.Password, "$")[5], "bytes of the hash of the password": string(v.hash),
	} {
		for place, content := range places {
			for _, form := range []string{hidden, hex.EncodeToString([]byte(hidden)), strings.Trim(fmt.Sprintf("%d", []byte(hidden)), "[]")} {
				if bytes.Contains(content, []byte(form)) {
					t.Errorf("the %s is in the %s", what, place)
				}
			}
		}
	}
}

// declaredMemory is the limit that docs/accounts.md declares for the logins.
const declaredMemory = 64 << 20

// With 100 logins at the same time, the memory stays within the limit: one hash runs at a time,
// and what does not fit in the queue is refused at once.
func TestMemoryOfLogins(t *testing.T) {
	x := newTester(t)
	names := make([]string, 2*queueSize/accountRunning) // one alone does not fill the queue
	for i := range names {
		names[i] = fmt.Sprint("ana", i)
		x.addAccount(names[i], true)
	}
	running, most := 0, 0
	x.derive = func(password, salt []byte, p params) []byte {
		running++ // without a lock: the race detector would see two at a time
		most = max(most, running)
		defer func() { running-- }()
		return argon2id(password, salt, p)
	}
	hash := newVerifier(argon2id, secret(testPassword)).encode()
	for _, name := range names {
		a := must[store.Item](t)(x.store.Item(t.Context(), accountKey(name)))
		must[store.Result](t)(x.store.Commit(t.Context(), x.Operator().Edit(store.EditItem{Key: a.Key, Base: a.Version, Value: a.Value,
			Private: must[[]byte](t)(encode(nil, accountPrivate{Password: hash}))})))
	}

	var stats runtime.MemStats
	inUse := func() uint64 {
		runtime.ReadMemStats(&stats)
		return stats.HeapInuse + stats.StackInuse
	}
	runtime.GC()
	before, peak := inUse(), uint64(0)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			peak = max(peak, inUse())
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()

	var wait sync.WaitGroup
	start := make(chan struct{})
	results := make([]error, 100)
	for i := range results {
		wait.Go(func() {
			<-start
			_, results[i] = x.Login(t.Context(), names[i%len(names)], secret(testPassword), client(i))
		})
	}
	begin := time.Now()
	close(start)
	wait.Wait()
	elapsed := time.Since(begin)
	close(stop)
	<-stopped

	signed, busy := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			signed++
		case errors.Is(err, ErrBusy):
			busy++
		default:
			t.Error(err)
		}
	}
	t.Logf("%d signed in and %d refused in %s; %d MiB in use before, %d at the most", signed, busy, elapsed, before>>20, peak>>20)
	if signed < queueSize || signed+busy != len(results) || most != 1 {
		t.Errorf("%d signed in, %d refused, %d at the same time", signed, busy, most)
	}
	if peak > before+declaredMemory {
		t.Errorf("%d MiB more than before", (peak-before)>>20)
	}
}
