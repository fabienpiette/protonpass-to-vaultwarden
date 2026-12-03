// Package execx runs external CLIs with a minimal environment and scrubs
// registered secret values from any error output.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
)

const minSecretLen = 4

// Secrets is a concurrency-safe registry of values to mask.
type Secrets struct {
	mu     sync.Mutex
	values []string // sorted longest first
}

// Add registers values to scrub; values shorter than 4 chars are ignored.
func (s *Secrets) Add(values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range values {
		if len(v) < minSecretLen {
			continue
		}
		dup := false
		for _, e := range s.values {
			if e == v {
				dup = true
				break
			}
		}
		if !dup {
			s.values = append(s.values, v)
		}
	}
	sort.SliceStable(s.values, func(i, j int) bool { return len(s.values[i]) > len(s.values[j]) })
}

// Scrub replaces every registered secret in text with "***", longest first.
func (s *Secrets) Scrub(text string) string {
	if s == nil {
		return text
	}
	s.mu.Lock()
	vals := append([]string(nil), s.values...)
	s.mu.Unlock()
	for _, v := range vals {
		text = strings.ReplaceAll(text, v, "***")
	}
	return text
}

// Cmd describes a command to run. Env is added on top of a minimal base env.
type Cmd struct {
	Name  string
	Args  []string
	Env   map[string]string
	Stdin []byte
}

// Runner executes commands and returns stdout.
type Runner interface {
	Run(ctx context.Context, cmd Cmd) ([]byte, error)
}

// ExitError is returned when a command exits non-zero. Stderr is scrubbed.
type ExitError struct {
	Name   string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s exited with code %d: %s", e.Name, e.Code, strings.TrimSpace(e.Stderr))
}

type osRunner struct{ secrets *Secrets }

// NewOSRunner returns a Runner backed by os/exec that scrubs with secrets.
func NewOSRunner(secrets *Secrets) Runner { return &osRunner{secrets: secrets} }

func (r *osRunner) Run(ctx context.Context, c Cmd) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	env := []string{}
	for _, k := range []string{"PATH", "HOME", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range c.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var xe *exec.ExitError
		if errors.As(err, &xe) {
			return stdout.Bytes(), &ExitError{Name: c.Name, Code: xe.ExitCode(), Stderr: r.secrets.Scrub(stderr.String())}
		}
		return stdout.Bytes(), fmt.Errorf("run %s: %s", c.Name, r.secrets.Scrub(err.Error()))
	}
	return stdout.Bytes(), nil
}
