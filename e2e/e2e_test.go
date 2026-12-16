//go:build e2e

// Package e2e runs the real Syncer against a real local Vaultwarden using the
// same bw binary as the image. See e2e/bw.sh and e2e/.env.example.
package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/mirror"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
)

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set && v != "" {
			os.Setenv(k, v)
		}
	}
}

type fakeSource struct{ vaults []proton.Vault }

func (f *fakeSource) Login(context.Context) error                  { return nil }
func (f *fakeSource) Read(context.Context) ([]proton.Vault, error) { return f.vaults, nil }
func (f *fakeSource) TokenExpiry(context.Context) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
func (f *fakeSource) Logout(context.Context) error { return nil }

// timedTarget measures time spent in delete-old.
type timedTarget struct {
	*bitwarden.Client
	deleteTime time.Duration
}

func (t *timedTarget) DeleteItems(ctx context.Context, ids []string) error {
	s := time.Now()
	defer func() { t.deleteTime += time.Since(s) }()
	return t.Client.DeleteItems(ctx, ids)
}

func (t *timedTarget) DeleteFolders(ctx context.Context, ids []string) error {
	s := time.Now()
	defer func() { t.deleteTime += time.Since(s) }()
	return t.Client.DeleteFolders(ctx, ids)
}

func fakeVaults() []proton.Vault {
	return []proton.Vault{
		{Name: "Personal e2e", Items: []proton.Item{
			{ID: "e2e-login", Title: "Login éè 🔐", Type: "login", Username: "alice", Email: "alice@example.test",
				Password: "pw-1", TOTP: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
				URLs: []string{"https://example.test", "https://login.example.test"}, Note: "a note",
				Extra: []proton.Field{{Name: "pin", Value: "1234", Kind: proton.FieldHidden}}},
			{ID: "e2e-login-folder", Title: "Login in folder", Type: "login", Folder: "Sub", Username: "bob", Password: "pw-2"},
			{ID: "e2e-note", Title: "Note", Type: "note", Note: "secret note"},
			{ID: "e2e-alias", Title: "Alias", Type: "alias", AliasEmail: "x.y@alias.example.test"},
			{ID: "e2e-ssh", Title: "SSH key", Type: "ssh-key", SSH: &proton.SSHKey{
				PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
				PublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE", Fingerprint: "SHA256:fake"}},
		}},
		{Name: "Work/Shared", Items: []proton.Item{
			{ID: "e2e-card", Title: "Card", Type: "credit-card", Card: &proton.Card{
				Holder: "Alice Example", Number: "4111111111111111", ExpMonth: "12", ExpYear: "2030", CVV: "123", PIN: "0000", Brand: "Visa"}},
			{ID: "e2e-identity", Title: "Identity", Type: "identity", Identity: map[string]string{
				"fullName": "Alice Example", "email": "alice@example.test", "city": "Paris", "customThing": "x"}},
			{ID: "e2e-wifi", Title: "Wifi", Type: "wifi", WiFi: &proton.WiFi{SSID: "home", Password: "wifipw", Security: "WPA2"}},
			{ID: "e2e-custom", Title: "Custom", Type: "custom", Extra: []proton.Field{
				{Name: "field", Value: "v", Kind: proton.FieldText}, {Name: "hidden", Value: "h", Kind: proton.FieldHidden}}},
			{ID: "e2e-unknown", Title: "Unknown type", Type: "other", Username: "u", Password: "p"},
			// Edge cases: an item with an empty title, and a non-custom type
			// carrying fields flattened from Proton sections.
			{ID: "e2e-empty-title", Title: "", Type: "login", Username: "nobody", Password: "pw-3"},
			// Over Vaultwarden's 10,000-character encrypted note limit: without
			// the split, it makes the server reject the whole import.
			{ID: "e2e-long-note", Title: "Long note", Type: "note", Note: longNote},
			{ID: "e2e-wifi-sections", Title: "Wifi with sections", Type: "wifi",
				WiFi: &proton.WiFi{SSID: "attic", Password: "wifipw2", Security: "WPA3"},
				Extra: []proton.Field{{Name: "Router admin", Value: "adminpw", Kind: proton.FieldHidden},
					{Name: "Location", Value: "attic", Kind: proton.FieldText}}},
		}},
	}
}

// longNote is 20,000 bytes, with a non-ASCII character near the split point.
var longNote = strings.Repeat("0123456789", 690) + "é" + strings.Repeat("abcdefghij", 1310)

type bwItem struct {
	Type   int    `json:"type"`
	Name   string `json:"name"`
	Notes  string `json:"notes"`
	Fields []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"fields"`
}

func (i bwItem) field(name string) string {
	for _, f := range i.Fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func (i bwItem) protonID() string {
	for _, f := range i.Fields {
		if f.Name == "proton_item_id" {
			return f.Value
		}
	}
	return ""
}

// listItems logs in with its own bw app dir and lists decrypted items.
func listItems(t *testing.T, bw, server, id, secret, password string) []bwItem {
	t.Helper()
	dir := t.TempDir()
	run := func(extra []string, args ...string) []byte {
		cmd := exec.Command(bw, args...)
		cmd.Env = append(os.Environ(), append([]string{"BW_NOINTERACTION=true", "BITWARDENCLI_APPDATA_DIR=" + dir}, extra...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("bw %s failed: %v", args[0], err)
		}
		return out
	}
	run(nil, "config", "server", server)
	run([]string{"BW_CLIENTID=" + id, "BW_CLIENTSECRET=" + secret}, "login", "--apikey")
	defer run(nil, "logout")
	key := strings.TrimSpace(string(run([]string{"BW_PASSWORD=" + password}, "unlock", "--passwordenv", "BW_PASSWORD", "--raw")))
	out := run([]string{"BW_SESSION=" + key}, "list", "items")
	var items []bwItem
	if err := json.Unmarshal(out, &items); err != nil {
		t.Fatalf("parse list items: %v", err)
	}
	return items
}

func TestSyncAgainstVaultwarden(t *testing.T) {
	loadDotEnv(".env")
	id, secret, password := os.Getenv("E2E_BW_CLIENTID"), os.Getenv("E2E_BW_CLIENTSECRET"), os.Getenv("E2E_BW_PASSWORD")
	if id == "" || secret == "" || password == "" {
		t.Skip("E2E_BW_CLIENTID, E2E_BW_CLIENTSECRET and E2E_BW_PASSWORD not set; see e2e/.env.example")
	}
	server := os.Getenv("E2E_BW_SERVER_URL")
	if server == "" {
		server = "https://localhost:8099"
	}
	if os.Getenv("NODE_EXTRA_CA_CERTS") == "" {
		ca, err := filepath.Abs(filepath.Join(".certs", "ca.pem"))
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NODE_EXTRA_CA_CERTS", ca) // trust the e2e CA; TLS verification stays on
	}
	bwBin := os.Getenv("E2E_BW_BIN")
	if bwBin == "" {
		abs, err := filepath.Abs(filepath.Join(".bin", "bw"))
		if err != nil {
			t.Fatal(err)
		}
		bwBin = abs
	}
	if _, err := os.Stat(bwBin); err != nil {
		t.Fatalf("bw binary not found at %s; run e2e/bw.sh or set E2E_BW_BIN", bwBin)
	}
	// Same bw as the image, found first on PATH by the Runner.
	t.Setenv("PATH", filepath.Dir(bwBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if filepath.Base(bwBin) != "bw" {
		t.Fatalf("E2E_BW_BIN must be named bw (got %s)", filepath.Base(bwBin))
	}

	secrets := &execx.Secrets{}
	runner := execx.NewOSRunner(secrets)
	appData := filepath.Join(t.TempDir(), "bw-appdata") // never touch the host's ~/.config
	if err := os.MkdirAll(appData, 0o700); err != nil {
		t.Fatal(err)
	}
	client := bitwarden.NewClient(runner, secrets, server, id, secret, password, appData)
	tgt := &timedTarget{Client: client}

	snapDir := t.TempDir()
	snapPass := "e2e-snapshot-password"
	secrets.Add(snapPass)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	runN := 0
	s := &mirror.Syncer{
		Source:  &fakeSource{vaults: fakeVaults()},
		Target:  tgt,
		Secrets: secrets,
		Now:     func() time.Time { runN++; return base.Add(time.Duration(runN) * time.Minute) },
		Opts: mirror.Options{
			MinItemRatio: 0.8, SnapshotDir: snapDir, SnapshotPassword: snapPass, SnapshotKeep: 14,
			StatePath: filepath.Join(t.TempDir(), "state.json"), HealthPath: filepath.Join(t.TempDir(), "health"),
			TmpDir: t.TempDir(), Location: time.UTC,
		},
	}
	want := 0
	for _, v := range fakeVaults() {
		want += len(v.Items)
	}

	for run := 1; run <= 2; run++ {
		tgt.deleteTime = 0
		if err := s.Run(context.Background()); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		t.Logf("run %d: time in delete-old: %s", run, tgt.deleteTime)

		items := listItems(t, bwBin, server, id, secret, password)
		if len(items) != want {
			t.Fatalf("run %d: inventory has %d items, want %d", run, len(items), want)
		}
		seen := map[string]int{}
		for _, it := range items {
			seen[it.protonID()]++
			if it.protonID() == "e2e-long-note" {
				head, ok := strings.CutSuffix(it.Notes, "\n\n[continued in the field \"Note (continued)\"]")
				if !ok || head+it.field("Note (continued)") != longNote {
					t.Errorf("run %d: long note not rebuilt from its note and field (note %d bytes)", run, len(it.Notes))
				}
			}
			if it.protonID() == "e2e-ssh" && it.Type != bitwarden.TypeSSHKey {
				t.Errorf("run %d: SSH key stored as type %d, want 5", run, it.Type)
			}
		}
		for _, v := range fakeVaults() {
			for _, it := range v.Items {
				if seen[it.ID] != 1 {
					t.Errorf("run %d: proton_item_id %q appears %d times, want 1", run, it.ID, seen[it.ID])
				}
			}
		}

		matches, _ := filepath.Glob(filepath.Join(snapDir, "protonpass-*.json"))
		if len(matches) != run {
			t.Fatalf("run %d: %d snapshots, want %d", run, len(matches), run)
		}
		b, err := os.ReadFile(matches[len(matches)-1])
		if err != nil {
			t.Fatal(err)
		}
		var snap map[string]any
		if err := json.Unmarshal(b, &snap); err != nil {
			t.Fatalf("run %d: snapshot is not JSON: %v", run, err)
		}
		if snap["encrypted"] != true || snap["passwordProtected"] != true {
			t.Errorf("run %d: snapshot encrypted=%v passwordProtected=%v, want both true", run, snap["encrypted"], snap["passwordProtected"])
		}
		if strings.Contains(string(b), "pw-1") {
			t.Errorf("run %d: snapshot contains plaintext password", run)
		}
	}
}
