package bitwarden

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
)

type fakeRunner struct {
	calls   []execx.Cmd
	handler func(execx.Cmd) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, c execx.Cmd) ([]byte, error) {
	f.calls = append(f.calls, c)
	if f.handler != nil {
		return f.handler(c)
	}
	return nil, nil
}

func (f *fakeRunner) seq() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, strings.Join(c.Args, " "))
	}
	return out
}

const (
	srv    = "https://vw.example.test"
	secret = "s3cr3t-client"
	pw     = "master-pw-123"
	sess   = "SESSIONKEY=="
)

func statusJSON(url, status string) []byte {
	return []byte(fmt.Sprintf(`{"serverUrl":%q,"status":%q}`, url, status))
}

func newTest(status []byte) (*Client, *fakeRunner, *execx.Secrets) {
	fr := &fakeRunner{handler: func(c execx.Cmd) ([]byte, error) {
		switch c.Args[0] {
		case "status":
			return status, nil
		case "unlock":
			return []byte(sess + "\n"), nil
		case "list":
			if c.Args[1] == "items" {
				return []byte(`[{"id":"i1"},{"id":"i2"}]`), nil
			}
			return []byte(`[{"id":null,"name":"No Folder"},{"id":"f1","name":"A"}]`), nil
		}
		return nil, nil
	}}
	s := &execx.Secrets{}
	return NewClient(fr, s, srv, "user.1", secret, pw, "/data"), fr, s
}

func TestOpenSequence(t *testing.T) {
	c, fr, s := newTest(statusJSON("", "unauthenticated"))
	if err := c.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"status", "config server " + srv, "login --apikey", "unlock --passwordenv BW_PASSWORD --raw", "sync"}
	got := fr.seq()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("sequence = %v, want %v", got, want)
	}
	for i, call := range fr.calls {
		if call.Name != "bw" || call.Env["BITWARDENCLI_APPDATA_DIR"] != "/data" || call.Env["BW_NOINTERACTION"] != "true" {
			t.Errorf("call %d env/name wrong: %+v", i, call)
		}
		for _, a := range call.Args {
			if strings.Contains(a, pw) || strings.Contains(a, secret) || strings.Contains(a, sess) {
				t.Errorf("call %d has secret in args: %v", i, call.Args)
			}
		}
		_, hasPw := call.Env["BW_PASSWORD"]
		if hasPw != (call.Args[0] == "unlock") {
			t.Errorf("call %d BW_PASSWORD presence = %v", i, hasPw)
		}
		if call.Args[0] == "login" && (call.Env["BW_CLIENTID"] != "user.1" || call.Env["BW_CLIENTSECRET"] != secret) {
			t.Errorf("login env wrong: %+v", call.Env)
		}
		wantSess := i == 4
		if (call.Env["BW_SESSION"] == sess) != wantSess {
			t.Errorf("call %d BW_SESSION = %q", i, call.Env["BW_SESSION"])
		}
	}
	for _, v := range []string{secret, pw, sess} {
		if got := s.Scrub("x " + v); got != "x ***" {
			t.Errorf("secret %q not registered", v)
		}
	}
}

func TestOpenSkipsLoginWhenLoggedIn(t *testing.T) {
	c, fr, _ := newTest(statusJSON(srv, "locked"))
	if err := c.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range fr.seq() {
		if strings.HasPrefix(s, "login") || strings.HasPrefix(s, "config") {
			t.Errorf("unexpected %q", s)
		}
	}
}

func TestOpenSkipsConfigWhenServerAlreadySet(t *testing.T) {
	c, fr, _ := newTest(statusJSON(srv+"/", "unauthenticated"))
	if err := c.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fr.seq()[1] != "login --apikey" {
		t.Fatalf("seq = %v", fr.seq())
	}
}

func TestOpenRejectsOtherServerWhenLoggedIn(t *testing.T) {
	c, fr, _ := newTest(statusJSON("https://other.example.test", "unlocked"))
	err := c.Open(context.Background())
	if err == nil {
		t.Fatal("want error")
	}
	for _, s := range fr.seq() {
		if strings.HasPrefix(s, "unlock") {
			t.Error("must not unlock")
		}
	}
}

func TestOpenEmptySessionIsError(t *testing.T) {
	c, fr, _ := newTest(statusJSON(srv, "locked"))
	inner := fr.handler
	fr.handler = func(cmd execx.Cmd) ([]byte, error) {
		if cmd.Args[0] == "unlock" {
			return []byte("\n"), nil
		}
		return inner(cmd)
	}
	if err := c.Open(context.Background()); err == nil {
		t.Fatal("want error")
	}
}

func TestOpenUnlockErrorDoesNotLeakStdout(t *testing.T) {
	c, fr, _ := newTest(statusJSON(srv, "locked"))
	inner := fr.handler
	fr.handler = func(cmd execx.Cmd) ([]byte, error) {
		if cmd.Args[0] == "unlock" {
			return []byte("LEAKEDSTDOUT"), &execx.ExitError{Name: "bw", Code: 1, Stderr: "bad"}
		}
		return inner(cmd)
	}
	err := c.Open(context.Background())
	if err == nil || strings.Contains(err.Error(), "LEAKEDSTDOUT") {
		t.Fatalf("err = %v", err)
	}
}

func openClient(t *testing.T) (*Client, *fakeRunner) {
	c, fr, _ := newTest(statusJSON(srv, "locked"))
	if err := c.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	fr.calls = nil
	return c, fr
}

func TestInventoryIgnoresNoFolder(t *testing.T) {
	c, fr := openClient(t)
	inv, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(inv.ItemIDs, ",") != "i1,i2" || strings.Join(inv.FolderIDs, ",") != "f1" {
		t.Fatalf("inv = %+v", inv)
	}
	if got := strings.Join(fr.seq(), "|"); got != "sync|list items|list folders" {
		t.Fatalf("seq = %s", got)
	}
	if fr.calls[1].Env["BW_SESSION"] != sess {
		t.Error("session missing")
	}
}

func TestInventoryBadJSON(t *testing.T) {
	c, fr := openClient(t)
	fr.handler = func(cmd execx.Cmd) ([]byte, error) { return []byte("nope"), nil }
	if _, err := c.Inventory(context.Background()); err == nil {
		t.Fatal("want error")
	}
}

func TestImport(t *testing.T) {
	c, fr := openClient(t)
	if err := c.Import(context.Background(), "/tmp/x.json"); err != nil {
		t.Fatal(err)
	}
	if got := fr.seq()[0]; got != "import bitwardenjson /tmp/x.json" {
		t.Fatal(got)
	}
}

func TestDeleteItemsUsesPermanent(t *testing.T) {
	c, fr := openClient(t)
	if err := c.DeleteItems(context.Background(), []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fr.seq(), "|"); got != "delete item a --permanent|delete item b --permanent" {
		t.Fatal(got)
	}
}

func TestDeleteStopsOnFirstError(t *testing.T) {
	c, fr := openClient(t)
	fr.handler = func(cmd execx.Cmd) ([]byte, error) {
		if cmd.Args[2] == "c" {
			return nil, &execx.ExitError{Name: "bw", Code: 1, Stderr: "boom"}
		}
		return nil, nil
	}
	err := c.DeleteItems(context.Background(), []string{"a", "b", "c", "d"})
	if err == nil || !strings.Contains(err.Error(), "2 of 4") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	var xe *execx.ExitError
	if !errors.As(err, &xe) {
		t.Error("error should wrap cause")
	}
	if len(fr.calls) != 3 {
		t.Fatalf("calls = %d", len(fr.calls))
	}
}

func TestDeleteFolders(t *testing.T) {
	c, fr := openClient(t)
	if err := c.DeleteFolders(context.Background(), []string{"f1", "f2"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fr.seq(), "|"); got != "delete folder f1|delete folder f2" {
		t.Fatal(got)
	}
	fr.handler = func(cmd execx.Cmd) ([]byte, error) { return nil, errors.New("x") }
	if err := c.DeleteFolders(context.Background(), []string{"f1"}); err == nil {
		t.Fatal("want error")
	}
}

func TestExportPassesPassword(t *testing.T) {
	// The export password goes on argv per the brief and must be registered for scrubbing.
	c2, fr2, s := newTest(statusJSON(srv, "locked"))
	if err := c2.Export(context.Background(), "/snap/x.json", "exp-pass-99"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fr2.seq(), "|"); got != "export --format encrypted_json --password exp-pass-99 --output /snap/x.json" {
		t.Fatal(got)
	}
	if s.Scrub("exp-pass-99") != "***" {
		t.Error("export password not registered")
	}
}

func TestClose(t *testing.T) {
	c, fr := openClient(t)
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fr.seq(), "|"); got != "lock|logout" {
		t.Fatal(got)
	}
}

func TestCloseAttemptsLogoutAfterLockError(t *testing.T) {
	c, fr := openClient(t)
	fr.handler = func(cmd execx.Cmd) ([]byte, error) {
		if cmd.Args[0] == "lock" {
			return nil, errors.New("lock failed")
		}
		return nil, nil
	}
	if err := c.Close(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if len(fr.calls) != 2 {
		t.Fatalf("calls = %d", len(fr.calls))
	}
}

func TestExtraCAPassthrough(t *testing.T) {
	t.Setenv("NODE_EXTRA_CA_CERTS", "/ca/ca.pem")
	c, fr := openClient(t)
	if _, err := c.Inventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i, call := range fr.calls {
		if call.Env["NODE_EXTRA_CA_CERTS"] != "/ca/ca.pem" {
			t.Errorf("call %d missing NODE_EXTRA_CA_CERTS", i)
		}
	}
}

func TestExtraCAAbsentWhenUnset(t *testing.T) {
	t.Setenv("NODE_EXTRA_CA_CERTS", "")
	c, fr := openClient(t)
	if _, err := c.Inventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i, call := range fr.calls {
		if _, ok := call.Env["NODE_EXTRA_CA_CERTS"]; ok {
			t.Errorf("call %d has NODE_EXTRA_CA_CERTS", i)
		}
	}
}
