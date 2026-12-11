package proton

import (
	"fmt"
	"strings"
	"testing"
)

// view builds a minimal `item view` document around a content enum value.
func view(id, title, content string) []byte {
	return []byte(fmt.Sprintf(`{"item":{"id":%q,"state":"Active","content":{"title":%q,"note":"",
		"content":%s,"extra_fields":[]}}}`, id, title, content))
}

func hasField(fs []Field, want Field) bool {
	for _, f := range fs {
		if f == want {
			return true
		}
	}
	return false
}

func mustParse(t *testing.T, data []byte) Item {
	t.Helper()
	it, _, err := parseItemView(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return it
}

// Every known type keeps keys it does not map, as hidden extras.
func TestUnexpectedKeysKeptHidden(t *testing.T) {
	cases := map[string]string{
		"Login":      `{"Login":{"username":"u","password":"p","urls":[],"surprise_key":"boo"}}`,
		"Note":       `{"Note":{"surprise_key":"boo"}}`,
		"Alias":      `{"Alias":{"alias_email":"a@b.c","surprise_key":"boo"}}`,
		"CreditCard": `{"CreditCard":{"number":"4111","surprise_key":"boo"}}`,
		"Identity":   `{"Identity":{"first_name":"J","surprise_key":{"nested":"boo"}}}`,
		"SshKey":     `{"SshKey":{"private_key":"k","surprise_key":"boo"}}`,
		"Wifi":       `{"Wifi":{"ssid":"s","surprise_key":"boo"}}`,
		"Custom":     `{"Custom":{"sections":[],"surprise_key":"boo"}}`,
	}
	for tag, content := range cases {
		t.Run(tag, func(t *testing.T) {
			it := mustParse(t, view("ID_"+tag, "T", content))
			want := Field{"surprise_key", "boo", FieldHidden}
			if tag == "Identity" {
				want = Field{"surprise_key", `{"nested":"boo"}`, FieldHidden}
			}
			if !hasField(it.Extra, want) {
				t.Fatalf("unexpected key dropped or visible: %+v", it.Extra)
			}
		})
	}
}

// A known key holding an unexpected (non-string) value is kept, hidden, not dropped.
func TestKnownKeyWithOddValueKeptHidden(t *testing.T) {
	it := mustParse(t, view("ID_1", "T", `{"CreditCard":{"number":"4111","card_type":3}}`))
	if !hasField(it.Extra, Field{"card_type", "3", FieldHidden}) || it.Card.Number != "4111" {
		t.Fatalf("got %+v / %+v", it.Card, it.Extra)
	}
	it = mustParse(t, view("ID_2", "T", `{"Login":{"username":{"weird":true},"urls":["https://a",{"u":1}]}}`))
	if !hasField(it.Extra, Field{"username", `{"weird":true}`, FieldHidden}) {
		t.Fatalf("odd username dropped: %+v", it.Extra)
	}
	if len(it.URLs) != 1 || !hasField(it.Extra, Field{"urls", `{"u":1}`, FieldHidden}) {
		t.Fatalf("odd url dropped: %+v %+v", it.URLs, it.Extra)
	}
}

func TestLoginExceptionsNotDumped(t *testing.T) {
	it := mustParse(t, view("ID_1", "T", `{"Login":{"passkeys":[{"key":"PRIVATE"}],
		"autofill_urls":[{"url":"https://a","mode":"Default"}],"urls":["https://a"]}}`))
	for _, f := range it.Extra {
		if strings.Contains(f.Value, "PRIVATE") || f.Name == "autofill_urls" || f.Name == "passkeys" {
			t.Fatalf("exception dumped: %+v", it.Extra)
		}
	}
	if !hasField(it.Extra, Field{"proton_passkeys_not_copied", "1", FieldText}) {
		t.Fatalf("passkey count missing: %+v", it.Extra)
	}
}

const sectionsJSON = `[{"section_name":"S","section_fields":[
	{"field_name":"Admin","content":{"Hidden":"adm"}},{"field_name":"Where","content":{"Text":"attic"}}]}]`

func TestSectionsFlattenedOnEveryType(t *testing.T) {
	for _, tc := range []struct{ tag, body string }{
		{"SshKey", `{"private_key":"k","sections":` + sectionsJSON + `}`},
		{"Wifi", `{"ssid":"s","sections":` + sectionsJSON + `}`},
		{"Login", `{"username":"u","extra_sections":` + sectionsJSON + `}`},
		{"Identity", `{"first_name":"J","extra_sections":` + sectionsJSON + `}`},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			it := mustParse(t, view("ID_"+tc.tag, "T", `{"`+tc.tag+`":`+tc.body+`}`))
			if !hasField(it.Extra, Field{"Admin", "adm", FieldHidden}) || !hasField(it.Extra, Field{"Where", "attic", FieldText}) {
				t.Fatalf("sections not flattened: %+v", it.Extra)
			}
			for _, f := range it.Extra {
				if f.Name == "sections" || f.Name == "extra_sections" {
					t.Fatalf("sections also dumped raw: %+v", it.Extra)
				}
			}
		})
	}
}

func TestIdentityExtraDetailsKeepHiddenKind(t *testing.T) {
	it := mustParse(t, view("ID_1", "T", `{"Identity":{"first_name":"J","social_security_number":"000",
		"extra_personal_details":[{"field_name":"Secret","content":{"Hidden":"s3"}},{"field_name":"Pet","content":{"Text":"Rex"}}]}}`))
	if !hasField(it.Extra, Field{"Secret", "s3", FieldHidden}) || !hasField(it.Extra, Field{"Pet", "Rex", FieldText}) {
		t.Fatalf("extra details: %+v", it.Extra)
	}
	if it.Identity["socialSecurityNumber"] != "000" {
		t.Fatalf("ssn: %+v", it.Identity)
	}
	for _, f := range it.Extra {
		if f.Kind != FieldHidden && strings.Contains(f.Value, "s3") {
			t.Fatalf("hidden value visible: %+v", f)
		}
	}
}

func TestMalformedContentFailsNamingID(t *testing.T) {
	for name, content := range map[string]string{
		"string body":    `{"Login":"oops"}`,
		"array body":     `{"SshKey":[1,2]}`,
		"number body":    `{"Wifi":5}`,
		"number enum":    `5`,
		"two-key enum":   `{"Login":{},"Note":{}}`,
		"array enum":     `[]`,
		"null":           `null`,
		"empty object":   `{}`,
		"bool body note": `{"Note":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := parseItemView(view("THE_ITEM_ID", "Secret Title", content))
			if err == nil {
				t.Fatal("want error")
			}
			if !strings.Contains(err.Error(), "THE_ITEM_ID") || strings.Contains(err.Error(), "Secret Title") {
				t.Fatalf("error must name id, not title: %v", err)
			}
		})
	}
}

func TestUnitTagsStayValid(t *testing.T) {
	for _, c := range []string{`"Note"`, `"Alias"`, `{"Note":null}`, `{"Note":{}}`} {
		if _, _, err := parseItemView(view("ID", "T", c)); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
	}
}

// An unknown tag with a non-object body keeps the body, hidden.
func TestUnknownTagNonObjectBodyKept(t *testing.T) {
	it := mustParse(t, view("ID", "T", `{"Quantum":["a","b"]}`))
	if it.Type != "unknown" || !hasField(it.Extra, Field{"proton_payload", `["a","b"]`, FieldHidden}) {
		t.Fatalf("got %+v", it)
	}
}

func TestJSONFallbacksAreHidden(t *testing.T) {
	it := mustParse(t, view("ID", "T", `{"Quantum":{"label":"qk","nested":{"a":1},"list":[1]}}`))
	for _, f := range it.Extra {
		if f.Name != "proton_type" && f.Kind != FieldHidden {
			t.Fatalf("fallback visible: %+v", f)
		}
	}
	if fs := flattenSections([]any{"odd"}); len(fs) != 1 || fs[0].Kind != FieldHidden {
		t.Fatalf("odd section: %+v", fs)
	}
}
