package execx

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestScrubReplacesAllSecrets(t *testing.T) {
	s := &Secrets{}
	s.Add("hunter22", "pst_abc::KEY")
	got := s.Scrub("pw=hunter22 tok=pst_abc::KEY")
	if got != "pw=*** tok=***" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubIgnoresShortValues(t *testing.T) {
	s := &Secrets{}
	s.Add("ab")
	if got := s.Scrub("abc"); got != "abc" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubLongestFirst(t *testing.T) {
	s := &Secrets{}
	s.Add("hunter", "hunter22xyz")
	if got := s.Scrub("pw=hunter22xyz"); got != "pw=***" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubNilSecrets(t *testing.T) {
	var s *Secrets
	if got := s.Scrub("abc"); got != "abc" {
		t.Fatalf("got %q", got)
	}
}

func TestOSRunnerScrubsStderr(t *testing.T) {
	s := &Secrets{}
	s.Add("hunter22")
	r := NewOSRunner(s)
	_, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", `echo "bad hunter22" >&2; exit 3`}})
	var ee *ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("want ExitError, got %v", err)
	}
	if ee.Code != 3 || ee.Stderr != "bad ***\n" {
		t.Fatalf("got code=%d stderr=%q", ee.Code, ee.Stderr)
	}
	if strings.Contains(err.Error(), "hunter22") {
		t.Fatalf("leaked: %s", err.Error())
	}
}

func TestOSRunnerPassesEnvAndStdin(t *testing.T) {
	r := NewOSRunner(&Secrets{})
	out, err := r.Run(context.Background(), Cmd{
		Name: "sh", Args: []string{"-c", `printf "%s-" "$FOO"; cat`},
		Env: map[string]string{"FOO": "x"}, Stdin: []byte("y"),
	})
	if err != nil || string(out) != "x-y" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestOSRunnerDoesNotLeakProcessEnv(t *testing.T) {
	t.Setenv("LEAK", "1")
	r := NewOSRunner(&Secrets{})
	out, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", `printf "%s" "$LEAK"`}})
	if err != nil || string(out) != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}
