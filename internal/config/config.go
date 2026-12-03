// Package config loads and validates the pp2vw configuration from env vars.
package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// Config is the validated runtime configuration.
type Config struct {
	ProtonToken, ProtonExtraPassword string
	PATExpiresAt                     *time.Time
	PATExpiryWarnDays                int
	BWServerURL, BWClientID          string
	BWClientSecret, BWPassword       string
	GotifyURL, GotifyToken           string
	NotifyOnSuccess                  bool
	Schedule                         string
	Location                         *time.Location
	RunOnStart                       bool
	MinItemRatio                     float64
	ForceSync                        bool
	SnapshotDir, SnapshotPassword    string
	SnapshotKeep                     int
	DataDir                          string
	RunTimeout                       time.Duration // deadline for one sync run
	AllowNonTmpfs                    bool          // unsafe: allow plaintext import files off tmpfs (local dev)
}

// SecretValues returns all non-empty secret values, for log/error redaction.
// The PAT is also registered part by part (split on "::"), so a CLI that
// echoes only one part is still scrubbed. Parts under 4 chars are skipped,
// like every secret (execx.Secrets ignores them too).
func (c Config) SecretValues() []string {
	var out []string
	if strings.Contains(c.ProtonToken, "::") {
		for _, part := range strings.Split(c.ProtonToken, "::") {
			if len(part) >= 4 {
				out = append(out, part)
			}
		}
	}
	for _, v := range []string{c.ProtonToken, c.ProtonExtraPassword, c.BWClientID,
		c.BWClientSecret, c.BWPassword, c.GotifyToken, c.SnapshotPassword} {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

type loader struct {
	env      func(string) (string, bool)
	readFile func(string) ([]byte, error)
	missing  []string
	errs     []string
}

// plain returns a non-empty value or "" (set-but-empty == unset).
func (l *loader) plain(name string) string {
	v, _ := l.env(name)
	return strings.TrimSpace(v)
}

func (l *loader) fail(format string, a ...any) { l.errs = append(l.errs, fmt.Sprintf(format, a...)) }

func (l *loader) required(name string) string {
	v := l.plain(name)
	if v == "" {
		l.missing = append(l.missing, name)
	}
	return v
}

// secret reads NAME or NAME_FILE. Errors never include values.
func (l *loader) secret(name string, required bool) string {
	v, _ := l.env(name)
	f, _ := l.env(name + "_FILE")
	switch {
	case v != "" && f != "":
		l.fail("%s and %s_FILE are both set; set only one", name, name)
		return ""
	case f != "":
		b, err := l.readFile(f)
		if err != nil {
			l.fail("%s_FILE: cannot read file", name)
			return ""
		}
		v = strings.TrimRight(string(b), "\r\n")
	}
	if v == "" && required {
		l.missing = append(l.missing, name)
	}
	return v
}

func (l *loader) boolean(name string) bool {
	s := l.plain(name)
	if s == "" {
		return false
	}
	b, err := strconv.ParseBool(s)
	if err != nil {
		l.fail("%s: invalid boolean", name)
	}
	return b
}

func (l *loader) integer(name string, def, min int) int {
	s := l.plain(name)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < min {
		l.fail("%s: must be an integer >= %d", name, min)
		return def
	}
	return n
}

func (l *loader) str(name, def string) string {
	if v := l.plain(name); v != "" {
		return v
	}
	return def
}

// Load builds a Config. lookupEnv has os.LookupEnv semantics.
func Load(lookupEnv func(string) (string, bool), readFile func(string) ([]byte, error)) (Config, error) {
	l := &loader{env: lookupEnv, readFile: readFile}
	var c Config

	c.ProtonToken = l.secret("PROTON_PASS_PERSONAL_ACCESS_TOKEN", true)
	c.ProtonExtraPassword = l.secret("PROTON_PASS_EXTRA_PASSWORD", false)
	c.BWClientID = l.secret("BW_CLIENTID", true)
	c.BWClientSecret = l.secret("BW_CLIENTSECRET", true)
	c.BWPassword = l.secret("BW_PASSWORD", true)
	c.GotifyToken = l.secret("GOTIFY_TOKEN", true)
	c.BWServerURL = l.required("BW_SERVER_URL")
	c.GotifyURL = l.required("GOTIFY_URL")

	if s := l.plain("PAT_EXPIRES_AT"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t, err = time.Parse("2006-01-02", s)
		}
		if err != nil {
			l.fail("PAT_EXPIRES_AT: must be YYYY-MM-DD or RFC3339")
		} else {
			c.PATExpiresAt = &t
		}
	}
	c.PATExpiryWarnDays = l.integer("PAT_EXPIRY_WARN_DAYS", 14, 0)
	c.NotifyOnSuccess = l.boolean("NOTIFY_ON_SUCCESS")
	c.RunOnStart = l.boolean("RUN_ON_START")
	c.ForceSync = l.boolean("FORCE_SYNC")

	c.Schedule = l.str("SCHEDULE", "0 3 * * *")
	if _, err := cron.ParseStandard(c.Schedule); err != nil {
		l.fail("SCHEDULE: invalid cron expression")
	}
	tz := l.str("TZ", "Europe/Paris")
	loc, err := time.LoadLocation(tz)
	if err != nil {
		l.fail("TZ: unknown time zone")
	}
	c.Location = loc

	c.MinItemRatio = 0.8
	if s := l.plain("MIN_ITEM_RATIO"); s != "" {
		r, err := strconv.ParseFloat(s, 64)
		// NaN fails every comparison, so it is rejected explicitly: it would disable the brake.
		if err != nil || math.IsNaN(r) || math.IsInf(r, 0) || r <= 0 || r > 1 {
			l.fail("MIN_ITEM_RATIO: must be a number > 0 and <= 1")
		} else {
			c.MinItemRatio = r
		}
	}

	c.SnapshotDir = "/snapshots"
	if v, ok := lookupEnv("SNAPSHOT_DIR"); ok {
		c.SnapshotDir = strings.TrimSpace(v)
	}
	c.SnapshotKeep = l.integer("SNAPSHOT_KEEP", 14, 1)
	c.SnapshotPassword = l.secret("SNAPSHOT_PASSWORD", c.SnapshotDir != "")
	c.DataDir = l.str("DATA_DIR", "/data")

	c.RunTimeout = 2 * time.Hour
	if s := l.plain("RUN_TIMEOUT"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			l.fail("RUN_TIMEOUT: must be a Go duration > 0 (e.g. 2h, 90m)")
		} else {
			c.RunTimeout = d
		}
	}
	c.AllowNonTmpfs = l.boolean("ALLOW_NON_TMPFS")

	if len(l.missing) > 0 {
		l.errs = append([]string{"missing required variables: " + strings.Join(l.missing, ", ")}, l.errs...)
	}
	if len(l.errs) > 0 {
		return Config{}, errors.New("config: " + strings.Join(l.errs, "; "))
	}
	return c, nil
}
