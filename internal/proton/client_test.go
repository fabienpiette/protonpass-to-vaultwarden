package proton

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
)

type fakeRunner struct {
	calls []execx.Cmd
	fn    func(execx.Cmd) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, c execx.Cmd) ([]byte, error) {
	f.calls = append(f.calls, c)
	return f.fn(c)
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func arg(c execx.Cmd, flag string) string {
	for i, a := range c.Args {
		if a == flag && i+1 < len(c.Args) {
			return c.Args[i+1]
		}
	}
	return ""
}

var viewFixtures = map[string]string{
	"SYNTHETIC_ITEM_ID_1":  "item-view-1.json",
	"SYNTHETIC_ITEM_ID_2":  "item-view-synth-login-extras.json",
	"SYNTHETIC_ITEM_ID_3":  "item-view-synth-note.json",
	"SYNTHETIC_ITEM_ID_4":  "item-view-synth-alias.json",
	"SYNTHETIC_ITEM_ID_5":  "item-view-synth-credit-card.json",
	"SYNTHETIC_ITEM_ID_6":  "item-view-synth-identity.json",
	"SYNTHETIC_ITEM_ID_7":  "item-view-synth-ssh-key.json",
	"SYNTHETIC_ITEM_ID_8":  "item-view-synth-wifi.json",
	"SYNTHETIC_ITEM_ID_9":  "item-view-synth-custom.json",
	"SYNTHETIC_ITEM_ID_10": "item-view-synth-unknown.json",
	"SYNTHETIC_ITEM_ID_11": "item-view-synth-folder-login.json",
	"SYNTHETIC_ITEM_ID_12": "item-view-synth-trashed.json",
}

func replayRunner(t *testing.T, listFile string) *fakeRunner {
	return &fakeRunner{fn: func(c execx.Cmd) ([]byte, error) {
		switch {
		case len(c.Args) >= 2 && c.Args[0] == "vault":
			return fixture(t, "vault-list.json"), nil
		case len(c.Args) >= 2 && c.Args[0] == "item" && c.Args[1] == "list":
			return fixture(t, listFile), nil
		case len(c.Args) >= 2 && c.Args[0] == "item" && c.Args[1] == "view":
			f, ok := viewFixtures[arg(c, "--item-id")]
			if !ok {
				return nil, errors.New("unknown item")
			}
			return fixture(t, f), nil
		}
		return nil, errors.New("unexpected command " + strings.Join(c.Args, " "))
	}}
}

func byTitle(v Vault) map[string]Item {
	m := map[string]Item{}
	for _, it := range v.Items {
		m[it.Title] = it
	}
	return m
}

func TestReadRealLoginFixture(t *testing.T) {
	vs, err := NewClient(replayRunner(t, "item-list.json"), "tok", "", "/s").Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Name != "pp2vw-fixtures" || len(vs[0].Items) != 1 {
		t.Fatalf("unexpected vaults: %+v", vs)
	}
	it := vs[0].Items[0]
	if it.Type != "login" || it.Title != "Foo" || it.Email != "ffo@bar.com" || it.Username != "" ||
		it.Password != "foobar1234" || it.Note != "Foo Bar" || len(it.URLs) != 1 || it.URLs[0] != "https://foo.bar/" ||
		it.TOTP != "" || it.Folder != "" || it.ID != "SYNTHETIC_ITEM_ID_1" {
		t.Fatalf("bad login: %+v", it)
	}
}

func TestReadParsesEveryFixtureType(t *testing.T) {
	vs, err := NewClient(replayRunner(t, "item-list-synth-all.json"), "tok", "", "/s").Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byTitle(vs[0])
	if _, ok := m["Trashed"]; ok {
		t.Fatal("trashed item must be excluded")
	}
	if len(vs[0].Items) != 11 {
		t.Fatalf("want 11 items, got %d", len(vs[0].Items))
	}

	le := m["Login Extras"]
	if le.Username != "extrauser" || le.Email != "extra@example.com" || le.Password != "s3cret-pw" ||
		le.TOTP != "otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP" || len(le.URLs) != 2 {
		t.Fatalf("login extras: %+v", le)
	}
	wantExtra := []Field{{"Pin", "4321", FieldHidden}, {"Region", "eu", FieldText}, {"2FA", "otpauth://totp/Ex2?secret=KRSXG5CTMVRXEZLU", FieldTOTP}}
	if len(le.Extra) != 4 {
		t.Fatalf("extras: %+v", le.Extra)
	}
	if le.Extra[0] != (Field{"proton_passkeys_not_copied", "1", FieldText}) {
		t.Fatalf("passkey note: %+v", le.Extra[0])
	}
	for _, f := range le.Extra {
		if strings.Contains(f.Value, "PASSKEY_PRIVATE_MATERIAL") {
			t.Fatal("passkey material leaked")
		}
	}
	for i, w := range wantExtra {
		if le.Extra[i+1] != w {
			t.Fatalf("extra %d: got %+v want %+v", i, le.Extra[i+1], w)
		}
	}
	if n := m["A Note"]; n.Type != "note" || n.Note != "note body line" {
		t.Fatalf("note: %+v", n)
	}
	if a := m["An Alias"]; a.Type != "alias" || a.AliasEmail != "alias.abc@passinbox.com" {
		t.Fatalf("alias: %+v", a)
	}
	c := m["A Card"]
	if c.Type != "credit-card" || c.Card == nil || *c.Card != (Card{Holder: "Jane Doe", Number: "4111111111111111", ExpMonth: "05", ExpYear: "2030", CVV: "123", PIN: "9999", Brand: "Visa"}) {
		t.Fatalf("card: %+v", c.Card)
	}
	id := m["An Identity"]
	if id.Type != "identity" || id.Identity["firstName"] != "Jane" || id.Identity["zipOrPostalCode"] != "75001" ||
		id.Identity["organization"] != "Acme" || id.Identity["fullName"] != "Jane Q Doe" {
		t.Fatalf("identity: %+v", id.Identity)
	}
	if s := m["An SSH Key"]; s.Type != "ssh-key" || s.SSH == nil || s.SSH.PublicKey != "ssh-ed25519 AAAAFAKE fake@example" || !strings.Contains(s.SSH.PrivateKey, "FAKE PRIVATE KEY") {
		t.Fatalf("ssh: %+v", s.SSH)
	}
	if w := m["A WiFi"]; w.Type != "wifi" || w.WiFi == nil || *w.WiFi != (WiFi{SSID: "HomeNet", Password: "wifi-pass", Security: "WPA2"}) {
		t.Fatalf("wifi: %+v", w.WiFi)
	}
	cu := m["A Custom"]
	if cu.Type != "custom" || len(cu.Extra) != 3 ||
		cu.Extra[0] != (Field{"SecText", "sv", FieldText}) || cu.Extra[1] != (Field{"SecHidden", "hv", FieldHidden}) ||
		cu.Extra[2] != (Field{"Anything", "custom-val", FieldText}) {
		t.Fatalf("custom: %+v", cu)
	}
	if !strings.Contains(fieldVal(id.Extra, "extra_sections"), `"Rex"`) {
		t.Fatalf("identity extra_sections dropped: %+v", id.Extra)
	}
	u := m["Future Type"]
	got := map[string]string{}
	for _, f := range u.Extra {
		got[f.Name] = f.Value
	}
	if u.Type != "unknown" || got["proton_type"] != "QuantumKey" || got["label"] != "qk" || got["secret"] != "zzz" || got["count"] != "3" || got["nested"] != `{"a":1}` {
		t.Fatalf("unknown type must keep scalars: %+v", u)
	}
	if f := m["In Folder"]; f.Folder != "Parent/Child" || f.Username != "fu" {
		t.Fatalf("folder item: %+v", f)
	}
	if m["Foo"].Folder != "" {
		t.Fatal("root item must have empty folder")
	}
}

func TestLoginPassesTokenViaEnvNotArgs(t *testing.T) {
	r := &fakeRunner{fn: func(execx.Cmd) ([]byte, error) { return nil, nil }}
	if err := NewClient(r, "pst_TOKEN::KEY", "extrapw", "/sess").Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := r.calls[0]
	if c.Env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] != "pst_TOKEN::KEY" || c.Env["PROTON_PASS_EXTRA_PASSWORD"] != "extrapw" ||
		c.Env["PROTON_PASS_KEY_PROVIDER"] != "fs" || c.Env["PROTON_PASS_SESSION_DIR"] != "/sess" {
		t.Fatalf("env: %v", c.Env)
	}
	for _, a := range c.Args {
		if strings.Contains(a, "pst_TOKEN") || strings.Contains(a, "extrapw") {
			t.Fatalf("secret in args: %v", c.Args)
		}
	}
}

func TestTokenExpiryUnknown(t *testing.T) {
	_, ok, err := NewClient(nil, "t", "", "/s").TokenExpiry(context.Background())
	if err != nil || ok {
		t.Fatalf("want unknown expiry, got ok=%v err=%v", ok, err)
	}
}

func TestReadErrorPropagates(t *testing.T) {
	boom := errors.New("boom")
	r := &fakeRunner{fn: func(execx.Cmd) ([]byte, error) { return nil, boom }}
	if _, err := NewClient(r, "t", "", "/s").Read(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func fieldVal(fs []Field, name string) string {
	for _, f := range fs {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func TestParseExtraKeepsOddContent(t *testing.T) {
	cases := []struct {
		in   string
		want Field
	}{
		{`{"field_name":"A","content":{"Text":["x","y"]}}`, Field{"A", `["x","y"]`, FieldText}},
		{`{"field_name":"B","content":5}`, Field{"B", "5", FieldText}},
		{`{"field_name":"C","content":{"Hidden":"h","Other":"o"}}`, Field{"C", `{"Hidden":"h","Other":"o"}`, FieldText}},
		{`"not an object"`, Field{"unparsed_extra_field", `"not an object"`, FieldText}},
	}
	for _, c := range cases {
		if got := parseExtra([]byte(c.in)); got != c.want {
			t.Errorf("%s: got %+v want %+v", c.in, got, c.want)
		}
	}
}
