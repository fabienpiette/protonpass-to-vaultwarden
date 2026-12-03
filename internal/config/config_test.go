package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func lookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func noFiles(string) ([]byte, error) { return nil, errors.New("no files") }

func base() map[string]string {
	return map[string]string{
		"PROTON_PASS_PERSONAL_ACCESS_TOKEN": "pat-secret",
		"BW_CLIENTID":                       "user.id",
		"BW_CLIENTSECRET":                   "cs-secret",
		"BW_PASSWORD":                       "pw-secret",
		"BW_SERVER_URL":                     "https://vw.example",
		"GOTIFY_URL":                        "https://gotify.example",
		"GOTIFY_TOKEN":                      "gt-secret",
		"SNAPSHOT_PASSWORD":                 "snap-secret",
	}
}

func TestDefaults(t *testing.T) {
	c, err := Load(lookup(base()), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.MinItemRatio != 0.8 || c.SnapshotKeep != 14 || c.PATExpiryWarnDays != 14 ||
		c.Schedule != "0 3 * * *" || c.Location.String() != "Europe/Paris" ||
		c.SnapshotDir != "/snapshots" || c.NotifyOnSuccess || c.RunOnStart || c.ForceSync ||
		c.DataDir != "/data" || c.PATExpiresAt != nil || c.ProtonExtraPassword != "" {
		t.Fatalf("bad defaults: %+v", c)
	}
	if c.ProtonToken != "pat-secret" || c.BWServerURL != "https://vw.example" {
		t.Fatalf("bad values: %+v", c)
	}
}

func TestFileVariant(t *testing.T) {
	m := base()
	delete(m, "BW_PASSWORD")
	m["BW_PASSWORD_FILE"] = "/run/secrets/bw"
	rf := func(p string) ([]byte, error) {
		if p != "/run/secrets/bw" {
			return nil, errors.New("unexpected path")
		}
		return []byte("from-file\n"), nil
	}
	c, err := Load(lookup(m), rf)
	if err != nil {
		t.Fatal(err)
	}
	if c.BWPassword != "from-file" {
		t.Fatalf("got %q", c.BWPassword)
	}
}

func TestBothValueAndFileIsError(t *testing.T) {
	m := base()
	m["BW_PASSWORD_FILE"] = "/x"
	_, err := Load(lookup(m), func(string) ([]byte, error) { return []byte("v"), nil })
	if err == nil || !strings.Contains(err.Error(), "BW_PASSWORD") {
		t.Fatalf("err=%v", err)
	}
}

func TestMissingRequiredListsAllNames(t *testing.T) {
	_, err := Load(lookup(map[string]string{}), noFiles)
	if err == nil {
		t.Fatal("expected error")
	}
	for _, n := range []string{"PROTON_PASS_PERSONAL_ACCESS_TOKEN", "BW_CLIENTID", "BW_CLIENTSECRET",
		"BW_PASSWORD", "GOTIFY_TOKEN", "SNAPSHOT_PASSWORD", "BW_SERVER_URL", "GOTIFY_URL"} {
		if !strings.Contains(err.Error(), n) {
			t.Errorf("error missing %s: %v", n, err)
		}
	}
}

func TestSnapshotPasswordRequiredUnlessDirEmpty(t *testing.T) {
	m := base()
	delete(m, "SNAPSHOT_PASSWORD")
	if _, err := Load(lookup(m), noFiles); err == nil || !strings.Contains(err.Error(), "SNAPSHOT_PASSWORD") {
		t.Fatalf("err=%v", err)
	}
	m["SNAPSHOT_DIR"] = ""
	c, err := Load(lookup(m), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.SnapshotDir != "" {
		t.Fatalf("dir=%q", c.SnapshotDir)
	}
}

func TestInvalidValues(t *testing.T) {
	cases := map[string]string{
		"MIN_ITEM_RATIO":       "1.5",
		"SNAPSHOT_KEEP":        "0",
		"SCHEDULE":             "not a cron",
		"TZ":                   "Mars/Olympus",
		"PAT_EXPIRES_AT":       "tomorrow",
		"NOTIFY_ON_SUCCESS":    "maybe",
		"PAT_EXPIRY_WARN_DAYS": "x",
	}
	for k, v := range cases {
		m := base()
		m[k] = v
		_, err := Load(lookup(m), noFiles)
		if err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: err=%v", k, v, err)
		}
	}
	m := base()
	m["MIN_ITEM_RATIO"] = "0"
	if _, err := Load(lookup(m), noFiles); err == nil {
		t.Error("ratio 0 must fail")
	}
}

func TestPATExpiresAtFormats(t *testing.T) {
	for _, v := range []string{"2027-01-31", "2027-01-31T10:00:00Z"} {
		m := base()
		m["PAT_EXPIRES_AT"] = v
		c, err := Load(lookup(m), noFiles)
		if err != nil || c.PATExpiresAt == nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
}

func TestErrorNeverContainsSecret(t *testing.T) {
	m := base()
	m["MIN_ITEM_RATIO"] = "pat-secret"
	m["SNAPSHOT_KEEP"] = "gt-secret"
	m["BW_PASSWORD_FILE"] = "/x"
	_, err := Load(lookup(m), func(string) ([]byte, error) { return []byte("pw-secret"), nil })
	if err == nil {
		t.Fatal("expected error")
	}
	for _, s := range []string{"pat-secret", "gt-secret", "pw-secret", "cs-secret", "snap-secret"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %s: %v", s, err)
		}
	}
}

func TestSecretValues(t *testing.T) {
	c, err := Load(lookup(base()), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(c.SecretValues()); got != 6 {
		t.Fatalf("got %d", got)
	}
}

func TestMinItemRatioRejectsNaNAndInf(t *testing.T) {
	for _, v := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf"} {
		m := base()
		m["MIN_ITEM_RATIO"] = v
		if _, err := Load(lookup(m), noFiles); err == nil || !strings.Contains(err.Error(), "MIN_ITEM_RATIO") {
			t.Errorf("%s: err=%v", v, err)
		}
	}
}

func TestRunTimeout(t *testing.T) {
	c, err := Load(lookup(base()), noFiles)
	if err != nil || c.RunTimeout != 2*time.Hour {
		t.Fatalf("default: %v %v", c.RunTimeout, err)
	}
	m := base()
	m["RUN_TIMEOUT"] = "90m"
	if c, err := Load(lookup(m), noFiles); err != nil || c.RunTimeout != 90*time.Minute {
		t.Fatalf("90m: %v %v", c.RunTimeout, err)
	}
	for _, v := range []string{"0", "0s", "-1h", "soon"} {
		m := base()
		m["RUN_TIMEOUT"] = v
		if _, err := Load(lookup(m), noFiles); err == nil || !strings.Contains(err.Error(), "RUN_TIMEOUT") {
			t.Errorf("%s: err=%v", v, err)
		}
	}
}

func TestAllowNonTmpfs(t *testing.T) {
	c, _ := Load(lookup(base()), noFiles)
	if c.AllowNonTmpfs {
		t.Fatal("default must be false")
	}
	m := base()
	m["ALLOW_NON_TMPFS"] = "true"
	if c, err := Load(lookup(m), noFiles); err != nil || !c.AllowNonTmpfs {
		t.Fatalf("got %v %v", c.AllowNonTmpfs, err)
	}
}

func TestSecretValuesIncludePATParts(t *testing.T) {
	m := base()
	m["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = "pst_abcdef::KEYPART123::xy"
	c, err := Load(lookup(m), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.SecretValues(), "\n")
	for _, want := range []string{"pst_abcdef::KEYPART123::xy", "pst_abcdef", "KEYPART123"} {
		if !strings.Contains("\n"+got+"\n", "\n"+want+"\n") {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains("\n"+got+"\n", "\nxy\n") {
		t.Error("parts shorter than 4 chars must not be registered")
	}
}
