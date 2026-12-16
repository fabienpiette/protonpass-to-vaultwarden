package convert

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
)

func convertOne(t *testing.T, it proton.Item) bitwarden.Item {
	t.Helper()
	exp, _ := Convert([]proton.Vault{{Name: "V", Items: []proton.Item{it}}})
	if len(exp.Items) != 1 {
		t.Fatalf("want 1 item, got %d", len(exp.Items))
	}
	// round-trip through JSON to assert on the marshalled form
	raw, err := json.Marshal(exp.Items[0])
	if err != nil {
		t.Fatal(err)
	}
	var out bitwarden.Item
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func field(it bitwarden.Item, name string) (bitwarden.Field, bool) {
	for _, f := range it.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return bitwarden.Field{}, false
}

func wantField(t *testing.T, it bitwarden.Item, name, value string, typ int) {
	t.Helper()
	f, ok := field(it, name)
	if !ok {
		t.Fatalf("missing field %q in %+v", name, it.Fields)
	}
	if f.Value != value || f.Type != typ {
		t.Errorf("field %q = %+v, want value %q type %d", name, f, value, typ)
	}
}

func TestLoginMapping(t *testing.T) {
	cases := []struct {
		name string
		in   proton.Item
		user string
		totp string
	}{
		{"plain secret", proton.Item{ID: "1", Title: "a", Type: "login", Username: "bob", Password: "pw", TOTP: "JBSWY3DPEHPK3PXP", URLs: []string{"https://a.example", "https://b.example"}}, "bob", "JBSWY3DPEHPK3PXP"},
		{"otpauth uri", proton.Item{ID: "2", Title: "a", Type: "login", Username: "bob", TOTP: "otpauth://totp/X:bob?secret=ABC&issuer=X"}, "bob", "otpauth://totp/X:bob?secret=ABC&issuer=X"},
		{"email fallback", proton.Item{ID: "3", Title: "a", Type: "login", Email: "bob@example.com"}, "bob@example.com", ""},
		{"username wins", proton.Item{ID: "4", Title: "a", Type: "login", Username: "bob", Email: "bob@example.com"}, "bob", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := convertOne(t, c.in)
			if got.Type != bitwarden.TypeLogin || got.Login == nil {
				t.Fatalf("not a login: %+v", got)
			}
			if c.name == "username wins" {
				wantField(t, got, "Email", "bob@example.com", bitwarden.FieldText)
			} else if _, ok := field(got, "Email"); ok {
				t.Errorf("unexpected Email field")
			}
			if got.Login.Username != c.user || got.Login.Password != c.in.Password || got.Login.TOTP != c.totp {
				t.Errorf("login = %+v", got.Login)
			}
			if len(got.Login.URIs) != len(c.in.URLs) {
				t.Fatalf("uris = %+v", got.Login.URIs)
			}
			for i, u := range c.in.URLs {
				if got.Login.URIs[i].URI != u {
					t.Errorf("uri %d = %q", i, got.Login.URIs[i].URI)
				}
			}
		})
	}
}

func TestLoginJSONShape(t *testing.T) {
	exp, _ := Convert([]proton.Vault{{Name: "V", Items: []proton.Item{{ID: "1", Title: "a", Type: "login", URLs: []string{"https://x"}}}}})
	raw, _ := json.Marshal(exp)
	s := string(raw)
	for _, want := range []string{`"encrypted":false`, `"match":null`, `"notes":null`, `"reprompt":0`, `"favorite":false`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, `"card"`) || strings.Contains(s, `"secureNote"`) {
		t.Errorf("unexpected sub-objects: %s", s)
	}
}

func TestExtraTOTPFieldsBecomeHidden(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "a", Type: "login", TOTP: "AAA",
		Extra: []proton.Field{{Name: "second 2fa", Value: "BBB", Kind: proton.FieldTOTP}, {Name: "pin", Value: "1", Kind: proton.FieldText}}})
	wantField(t, got, "second 2fa", "BBB", bitwarden.FieldHidden)
	wantField(t, got, "pin", "1", bitwarden.FieldText)
	if got.Login.TOTP != "AAA" {
		t.Errorf("totp = %q", got.Login.TOTP)
	}
}

func TestAliasMapping(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "al", Type: "alias", AliasEmail: "x@passmail.net", Note: "mine"})
	if got.Type != bitwarden.TypeLogin || got.Login.Username != "x@passmail.net" || got.Login.Password != "" {
		t.Errorf("login = %+v", got.Login)
	}
	if got.Notes == nil || !strings.HasPrefix(*got.Notes, "Proton alias") || !strings.Contains(*got.Notes, "mine") {
		t.Errorf("notes = %v", got.Notes)
	}
}

func TestNoteMapping(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "n", Type: "note", Note: "hello"})
	if got.Type != bitwarden.TypeSecureNote || got.SecureNote == nil || got.SecureNote.Type != 0 {
		t.Errorf("%+v", got)
	}
	if got.Notes == nil || *got.Notes != "hello" {
		t.Errorf("notes = %v", got.Notes)
	}
}

func TestCardMapping(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "c", Type: "credit-card", Card: &proton.Card{
		Holder: "A B", Number: "4111111111111111", ExpMonth: "03", ExpYear: "2030", CVV: "123", PIN: "9999", Brand: "Visa"}})
	want := bitwarden.Card{CardholderName: "A B", Number: "4111111111111111", ExpMonth: "03", ExpYear: "2030", Code: "123", Brand: "Visa"}
	if got.Type != bitwarden.TypeCard || got.Card == nil || *got.Card != want {
		t.Errorf("card = %+v", got.Card)
	}
	wantField(t, got, "PIN", "9999", bitwarden.FieldHidden)
}

func TestIdentityMapping(t *testing.T) {
	cases := []struct {
		name  string
		in    map[string]string
		check func(t *testing.T, id bitwarden.Identity)
	}{
		{"fullName split", map[string]string{"fullName": "Jean Pierre Dupont"}, func(t *testing.T, id bitwarden.Identity) {
			if id.FirstName != "Jean" || id.LastName != "Pierre Dupont" {
				t.Errorf("%+v", id)
			}
		}},
		{"fullName single word", map[string]string{"fullName": "Cher"}, func(t *testing.T, id bitwarden.Identity) {
			if id.FirstName != "Cher" || id.LastName != "" {
				t.Errorf("%+v", id)
			}
		}},
		{"first/last win over fullName", map[string]string{"fullName": "X Y", "firstName": "Ann", "lastName": "Lee", "middleName": "M"}, func(t *testing.T, id bitwarden.Identity) {
			if id.FirstName != "Ann" || id.LastName != "Lee" || id.MiddleName != "M" {
				t.Errorf("%+v", id)
			}
		}},
		{"contact", map[string]string{"email": "a@b.c", "phoneNumber": "+33", "company": "ACME", "username": "u"}, func(t *testing.T, id bitwarden.Identity) {
			if id.Email != "a@b.c" || id.Phone != "+33" || id.Company != "ACME" || id.Username != "u" {
				t.Errorf("%+v", id)
			}
		}},
		{"address", map[string]string{"streetAddress": "1 rue X", "city": "Paris", "stateOrProvince": "IDF", "zipOrPostalCode": "75001", "countryOrRegion": "FR"}, func(t *testing.T, id bitwarden.Identity) {
			if id.Address1 != "1 rue X" || id.City != "Paris" || id.State != "IDF" || id.PostalCode != "75001" || id.Country != "FR" {
				t.Errorf("%+v", id)
			}
		}},
		{"address1 and ids", map[string]string{"address1": "A1", "socialSecurityNumber": "123", "passportNumber": "P", "licenseNumber": "L"}, func(t *testing.T, id bitwarden.Identity) {
			if id.Address1 != "A1" || id.SSN != "123" || id.PassportNumber != "P" || id.LicenseNumber != "L" {
				t.Errorf("%+v", id)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := convertOne(t, proton.Item{ID: "1", Title: "i", Type: "identity", Identity: c.in})
			if got.Type != bitwarden.TypeIdentity || got.Identity == nil {
				t.Fatalf("%+v", got)
			}
			c.check(t, *got.Identity)
			_, has := field(got, "fullName")
			if want := c.name == "first/last win over fullName"; has != want {
				t.Errorf("fullName field present=%v, want %v", has, want)
			}
		})
	}
}

func TestIdentityUnmappedBecomeFields(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "i", Type: "identity",
		Identity: map[string]string{"email": "a@b.c", "zeta": "z", "alpha": "a", "birthdate": "", "twitter": "@x"},
		Extra:    []proton.Field{{Name: "extra", Value: "e"}}})
	// Unmapped identity values may be sensitive (e.g. a tax id): hidden.
	wantField(t, got, "alpha", "a", bitwarden.FieldHidden)
	wantField(t, got, "twitter", "@x", bitwarden.FieldHidden)
	wantField(t, got, "zeta", "z", bitwarden.FieldHidden)
	wantField(t, got, "extra", "e", bitwarden.FieldText)
	if _, ok := field(got, "email"); ok {
		t.Error("mapped key leaked into fields")
	}
	if _, ok := field(got, "birthdate"); ok {
		t.Error("empty unmapped value should be skipped")
	}
	// deterministic: unmapped keys sorted, before Extra
	if got.Fields[0].Name != "alpha" || got.Fields[2].Name != "zeta" || got.Fields[3].Name != "extra" {
		t.Errorf("order = %+v", got.Fields)
	}
}

func TestSSHKeyMapping(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "k", Type: "ssh-key", SSH: &proton.SSHKey{PrivateKey: "PRIV", PublicKey: "PUB", Fingerprint: "SHA256:x"}})
	if got.Type != bitwarden.TypeSSHKey || got.SSHKey == nil || *got.SSHKey != (bitwarden.SSHKey{PrivateKey: "PRIV", PublicKey: "PUB", KeyFingerprint: "SHA256:x"}) {
		t.Errorf("%+v", got.SSHKey)
	}
}

func TestWiFiMapping(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "w", Type: "wifi", WiFi: &proton.WiFi{SSID: "home", Password: "pw", Security: "WPA2"}})
	if got.Type != bitwarden.TypeSecureNote || got.SecureNote == nil {
		t.Fatalf("%+v", got)
	}
	wantField(t, got, "SSID", "home", bitwarden.FieldText)
	wantField(t, got, "Password", "pw", bitwarden.FieldHidden)
	wantField(t, got, "Security", "WPA2", bitwarden.FieldText)
}

func TestCustomAndUnknownTypes(t *testing.T) {
	extra := []proton.Field{{Name: "a", Value: "1"}, {Name: "b", Value: "2", Kind: proton.FieldHidden}, {Name: "c", Value: "3", Kind: proton.FieldTOTP}}
	got := convertOne(t, proton.Item{ID: "1", Title: "c", Type: "custom", Extra: extra})
	if got.Type != bitwarden.TypeSecureNote {
		t.Fatalf("%+v", got)
	}
	wantField(t, got, "a", "1", 0)
	wantField(t, got, "b", "2", 1)
	wantField(t, got, "c", "3", 1)

	exp, rep := Convert([]proton.Vault{{Name: "V", Items: []proton.Item{
		{ID: "1", Title: "c", Type: "custom"},
		{ID: "2", Title: "p", Type: "passport", Username: "me", Password: "secret", Note: "n", URLs: []string{"https://u"}},
	}}})
	if rep.Unknown != 1 || rep.Total != 2 {
		t.Errorf("report = %+v", rep)
	}
	if rep.ByType["custom"] != 1 || rep.ByType["passport"] != 1 {
		t.Errorf("bytype = %+v", rep.ByType)
	}
	p := exp.Items[1]
	if p.Type != bitwarden.TypeSecureNote {
		t.Errorf("type = %d", p.Type)
	}
	// nothing the item carried may be silently dropped
	wantField(t, p, "Username", "me", bitwarden.FieldText)
	wantField(t, p, "Password", "secret", bitwarden.FieldHidden)
	wantField(t, p, "URL", "https://u", bitwarden.FieldText)
}

func TestEveryItemHasProtonID(t *testing.T) {
	types := []string{"login", "alias", "note", "credit-card", "identity", "ssh-key", "wifi", "custom", "weird"}
	for _, ty := range types {
		got := convertOne(t, proton.Item{ID: "id-" + ty, Title: "t", Type: ty})
		wantField(t, got, "proton_item_id", "id-"+ty, bitwarden.FieldHidden)
		if got.Fields[len(got.Fields)-1].Name != "proton_item_id" {
			t.Errorf("%s: proton_item_id should be last", ty)
		}
	}
}

func TestMissingSubObjectsDoNotPanic(t *testing.T) {
	for _, ty := range []string{"credit-card", "identity", "ssh-key", "wifi"} {
		got := convertOne(t, proton.Item{ID: "1", Title: "t", Type: ty})
		wantField(t, got, "proton_item_id", "1", 1)
	}
}

func TestFoldersFromVaults(t *testing.T) {
	exp, _ := Convert([]proton.Vault{
		{Name: "Perso", Items: []proton.Item{
			{ID: "1", Title: "bank", Type: "login", Folder: "Banks/FR"},
			{ID: "2", Title: "top", Type: "login"},
		}},
		{Name: "Work", Items: []proton.Item{{ID: "3", Title: "w", Type: "note"}}},
	})
	names := map[string]string{}
	ids := map[string]bool{}
	var order []string
	for _, f := range exp.Folders {
		if f.ID == "" || ids[f.ID] {
			t.Errorf("bad/duplicate id %q", f.ID)
		}
		ids[f.ID] = true
		names[f.Name] = f.ID
		order = append(order, f.Name)
	}
	if strings.Join(order, ",") != "Perso,Perso/Banks/FR,Work" {
		t.Errorf("folders = %v", order)
	}
	want := map[string]string{"bank": "Perso/Banks/FR", "top": "Perso", "w": "Work"}
	for _, it := range exp.Items {
		if it.FolderID == nil || *it.FolderID != names[want[it.Name]] {
			t.Errorf("item %q folderId = %v, want folder %q", it.Name, it.FolderID, want[it.Name])
		}
	}
}

func TestOddNames(t *testing.T) {
	exp, _ := Convert([]proton.Vault{{Name: "Travail/Perso", Items: []proton.Item{
		{ID: "1", Title: "Café ☕", Type: "login"},
		{ID: "2", Title: "", Type: "login"},
		{ID: "3", Title: "Gmail", Type: "login"},
		{ID: "4", Title: "Gmail", Type: "login"},
	}}})
	if len(exp.Folders) != 1 || exp.Folders[0].Name != "Travail-Perso" {
		t.Errorf("folders = %+v", exp.Folders)
	}
	var names []string
	for _, it := range exp.Items {
		names = append(names, it.Name)
	}
	if strings.Join(names, "|") != "Café ☕||Gmail|Gmail" {
		t.Errorf("names = %q", names)
	}
}

func TestReportCountsAndEmptyInput(t *testing.T) {
	exp, rep := Convert(nil)
	if len(exp.Items) != 0 || rep.Total != 0 || exp.Encrypted {
		t.Errorf("%+v %+v", exp, rep)
	}
	raw, _ := json.Marshal(exp)
	if !strings.Contains(string(raw), `"folders":[]`) || !strings.Contains(string(raw), `"items":[]`) {
		t.Errorf("empty arrays must not be null: %s", raw)
	}
}

func TestIdentityAliasCollisions(t *testing.T) {
	got := convertOne(t, proton.Item{ID: "1", Title: "i", Type: "identity",
		Identity: map[string]string{"address1": "A", "streetAddress": ""}})
	if got.Identity.Address1 != "A" {
		t.Errorf("empty alias wiped value: %+v", got.Identity)
	}
	got = convertOne(t, proton.Item{ID: "1", Title: "i", Type: "identity",
		Identity: map[string]string{"address1": "A", "streetAddress": "B"}})
	if got.Identity.Address1 != "A" {
		t.Errorf("first value must win: %+v", got.Identity)
	}
	wantField(t, got, "streetAddress", "B", bitwarden.FieldHidden)
	got = convertOne(t, proton.Item{ID: "1", Title: "i", Type: "identity",
		Identity: map[string]string{"address1": "A", "streetAddress": "A"}})
	if _, ok := field(got, "streetAddress"); ok {
		t.Error("identical alias values must not duplicate")
	}
}

// encryptedLen is the length of the Bitwarden EncString ("2.iv|ct|mac", AES-CBC
// with PKCS#7 padding) for n plaintext bytes: what Vaultwarden measures.
func encryptedLen(n int) int {
	ct := 16 * (n/16 + 1)
	b64 := func(k int) int { return 4 * ((k + 2) / 3) }
	return len("2.") + b64(16) + 1 + b64(ct) + 1 + b64(32)
}

// vaultwardenMaxNote is Vaultwarden's default limit on an encrypted Notes value;
// one item over it makes the whole import fail.
const vaultwardenMaxNote = 10000

func TestNoteLimitFitsVaultwarden(t *testing.T) {
	if l := encryptedLen(maxNoteBytes); l > vaultwardenMaxNote {
		t.Fatalf("maxNoteBytes %d encrypts to %d chars, over %d", maxNoteBytes, l, vaultwardenMaxNote)
	}
}

func TestLongNoteIsSplitIntoAField(t *testing.T) {
	for name, note := range map[string]string{
		"ascii":     strings.Repeat("abcdefghij", 2000), // 20,000 bytes
		"multibyte": "x" + strings.Repeat("é€😀", 2000),  // 9 bytes per group: cuts land inside runes
	} {
		t.Run(name, func(t *testing.T) {
			got := convertOne(t, proton.Item{ID: "1", Title: "n", Type: "note", Note: note})
			if got.Notes == nil || len(*got.Notes) > maxNoteBytes || encryptedLen(len(*got.Notes)) > vaultwardenMaxNote {
				t.Fatalf("notes not shortened: %d bytes", len(*got.Notes))
			}
			head, ok := strings.CutSuffix(*got.Notes, noteContinuedMarker)
			if !ok {
				t.Fatalf("notes do not end with the marker: %q", (*got.Notes)[len(*got.Notes)-60:])
			}
			f, ok := field(got, noteContinuedField)
			if !ok || f.Type != bitwarden.FieldText {
				t.Fatalf("missing text field %q: %+v", noteContinuedField, got.Fields)
			}
			if head+f.Value != note {
				t.Error("note text lost or changed by the split")
			}
			if !utf8.ValidString(head) || !utf8.ValidString(f.Value) {
				t.Error("split inside a UTF-8 character")
			}
		})
	}
}

func TestNoteAtTheLimitIsKept(t *testing.T) {
	note := strings.Repeat("a", maxNoteBytes)
	got := convertOne(t, proton.Item{ID: "1", Title: "n", Type: "note", Note: note})
	if got.Notes == nil || *got.Notes != note {
		t.Error("a note at the limit was changed")
	}
	if _, ok := field(got, noteContinuedField); ok {
		t.Error("a note at the limit was split")
	}
}

func TestLongAliasNoteIsSplitAndCounted(t *testing.T) {
	long := strings.Repeat("z", 3*maxNoteBytes)
	exp, rep := Convert([]proton.Vault{{Name: "V", Items: []proton.Item{
		{ID: "1", Title: "a", Type: "alias", AliasEmail: "x@passmail.net", Note: long},
		{ID: "2", Title: "b", Type: "note", Note: "short"},
	}}})
	if rep.SplitNotes != 1 {
		t.Errorf("SplitNotes = %d, want 1", rep.SplitNotes)
	}
	it := exp.Items[0]
	f, ok := field(it, noteContinuedField)
	head, _ := strings.CutSuffix(*it.Notes, noteContinuedMarker)
	if !ok || head+f.Value != "Proton alias\n\n"+long {
		t.Error("alias note lost or changed by the split")
	}
}
