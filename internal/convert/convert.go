// Package convert maps the normalized Proton Pass model to Bitwarden's
// unencrypted import JSON.
package convert

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/bitwarden"
	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/proton"
)

// Report summarises a conversion.
type Report struct {
	Total   int
	ByType  map[string]int
	Unknown int // items whose Proton type has no dedicated mapping
	// SplitNotes counts items whose note was too long for Vaultwarden and
	// continues in the noteContinuedField field.
	SplitNotes int
}

// Vaultwarden rejects the whole import when one item's encrypted note is over
// 10,000 characters, which is about 7,440 bytes of plaintext. Longer notes
// keep their first maxNoteBytes bytes (marker included) in Notes and continue
// in a text field, which has no size limit.
const (
	maxNoteBytes        = 7000
	noteContinuedField  = "Note (continued)"
	noteContinuedMarker = "\n\n[continued in the field \"" + noteContinuedField + "\"]"
)

// splitNote returns the note unchanged when it fits, or its head (ending with
// the marker) and the rest. It never cuts inside a UTF-8 character.
func splitNote(note string) (head, rest string) {
	if len(note) <= maxNoteBytes {
		return note, ""
	}
	cut := maxNoteBytes - len(noteContinuedMarker)
	for cut > 0 && !utf8.RuneStart(note[cut]) {
		cut--
	}
	return note[:cut] + noteContinuedMarker, note[cut:]
}

// identityMap maps Proton identity field names to Bitwarden identity
// setters. Extend it when new real-world field names show up; anything not
// listed becomes a hidden custom field (it may be sensitive, e.g. a tax id).
var identityMap = map[string]func(*bitwarden.Identity) *string{
	"firstName":            func(i *bitwarden.Identity) *string { return &i.FirstName },
	"middleName":           func(i *bitwarden.Identity) *string { return &i.MiddleName },
	"lastName":             func(i *bitwarden.Identity) *string { return &i.LastName },
	"email":                func(i *bitwarden.Identity) *string { return &i.Email },
	"phoneNumber":          func(i *bitwarden.Identity) *string { return &i.Phone },
	"company":              func(i *bitwarden.Identity) *string { return &i.Company },
	"organization":         func(i *bitwarden.Identity) *string { return &i.Company },
	"username":             func(i *bitwarden.Identity) *string { return &i.Username },
	"streetAddress":        func(i *bitwarden.Identity) *string { return &i.Address1 },
	"address1":             func(i *bitwarden.Identity) *string { return &i.Address1 },
	"address2":             func(i *bitwarden.Identity) *string { return &i.Address2 },
	"address3":             func(i *bitwarden.Identity) *string { return &i.Address3 },
	"city":                 func(i *bitwarden.Identity) *string { return &i.City },
	"stateOrProvince":      func(i *bitwarden.Identity) *string { return &i.State },
	"zipOrPostalCode":      func(i *bitwarden.Identity) *string { return &i.PostalCode },
	"countryOrRegion":      func(i *bitwarden.Identity) *string { return &i.Country },
	"socialSecurityNumber": func(i *bitwarden.Identity) *string { return &i.SSN },
	"passportNumber":       func(i *bitwarden.Identity) *string { return &i.PassportNumber },
	"licenseNumber":        func(i *bitwarden.Identity) *string { return &i.LicenseNumber },
	"title":                func(i *bitwarden.Identity) *string { return &i.Title },
}

// Convert builds a Bitwarden import file from Proton vaults.
func Convert(vaults []proton.Vault) (bitwarden.Export, Report) {
	exp := bitwarden.Export{Folders: []bitwarden.Folder{}, Items: []bitwarden.Item{}}
	rep := Report{ByType: map[string]int{}}

	// Collect folder names first so folders can be emitted sorted.
	folderIDs := map[string]string{}
	for _, v := range vaults {
		folderIDs[folderName(v.Name, "")] = ""
		for _, it := range v.Items {
			if it.Folder != "" {
				folderIDs[folderName(v.Name, it.Folder)] = ""
			}
		}
	}
	names := make([]string, 0, len(folderIDs))
	for n := range folderIDs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		id := newUUID()
		folderIDs[n] = id
		exp.Folders = append(exp.Folders, bitwarden.Folder{ID: id, Name: n})
	}

	for _, v := range vaults {
		for _, it := range v.Items {
			bw, known, split := convertItem(it)
			id := folderIDs[folderName(v.Name, it.Folder)]
			bw.FolderID = &id
			exp.Items = append(exp.Items, bw)
			rep.Total++
			rep.ByType[it.Type]++
			if !known {
				rep.Unknown++
			}
			if split {
				rep.SplitNotes++
			}
		}
	}
	return exp, rep
}

func folderName(vault, sub string) string {
	name := strings.ReplaceAll(vault, "/", "-")
	if name == "" {
		name = "Proton Pass"
	}
	if sub != "" {
		name += "/" + sub
	}
	return name
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// convertItem returns the Bitwarden item and whether the Proton type has a
// dedicated mapping ("custom" is dedicated; anything unrecognised is not).
// The third result reports that the note was split (see splitNote).
func convertItem(it proton.Item) (bitwarden.Item, bool, bool) {
	out := bitwarden.Item{Name: it.Title, Fields: []bitwarden.Field{}}
	notes := it.Note
	known := true
	var fields []bitwarden.Field
	addExtra := func() {
		for _, f := range it.Extra {
			fields = append(fields, extraField(f))
		}
	}

	switch it.Type {
	case "login":
		user := it.Username
		if user == "" {
			user = it.Email
		}
		out.Type = bitwarden.TypeLogin
		out.Login = &bitwarden.Login{Username: user, Password: it.Password, TOTP: it.TOTP, URIs: uris(it.URLs)}
		if it.Username != "" && it.Email != "" && it.Username != it.Email {
			fields = append(fields, bitwarden.Field{Name: "Email", Value: it.Email, Type: bitwarden.FieldText})
		}
		addExtra()
	case "alias":
		out.Type = bitwarden.TypeLogin
		out.Login = &bitwarden.Login{Username: it.AliasEmail, URIs: uris(it.URLs)}
		notes = "Proton alias"
		if it.Note != "" {
			notes += "\n\n" + it.Note
		}
		addExtra()
	case "note", "custom":
		out.Type, out.SecureNote = bitwarden.TypeSecureNote, &bitwarden.SecureNote{}
		addExtra()
	case "credit-card":
		out.Type = bitwarden.TypeCard
		c := it.Card
		if c == nil {
			c = &proton.Card{}
		}
		out.Card = &bitwarden.Card{CardholderName: c.Holder, Brand: c.Brand, Number: c.Number, ExpMonth: c.ExpMonth, ExpYear: c.ExpYear, Code: c.CVV}
		if c.PIN != "" {
			fields = append(fields, bitwarden.Field{Name: "PIN", Value: c.PIN, Type: bitwarden.FieldHidden})
		}
		addExtra()
	case "identity":
		out.Type = bitwarden.TypeIdentity
		id, rest := identity(it.Identity)
		out.Identity = id
		fields = append(fields, rest...)
		addExtra()
	case "ssh-key":
		out.Type = bitwarden.TypeSSHKey
		k := it.SSH
		if k == nil {
			k = &proton.SSHKey{}
		}
		out.SSHKey = &bitwarden.SSHKey{PrivateKey: k.PrivateKey, PublicKey: k.PublicKey, KeyFingerprint: k.Fingerprint}
		addExtra()
	case "wifi":
		out.Type, out.SecureNote = bitwarden.TypeSecureNote, &bitwarden.SecureNote{}
		w := it.WiFi
		if w == nil {
			w = &proton.WiFi{}
		}
		fields = append(fields, bitwarden.Field{Name: "SSID", Value: w.SSID, Type: bitwarden.FieldText})
		if w.Password != "" {
			fields = append(fields, bitwarden.Field{Name: "Password", Value: w.Password, Type: bitwarden.FieldHidden})
		}
		if w.Security != "" {
			fields = append(fields, bitwarden.Field{Name: "Security", Value: w.Security, Type: bitwarden.FieldText})
		}
		addExtra()
	default:
		known = false
		out.Type, out.SecureNote = bitwarden.TypeSecureNote, &bitwarden.SecureNote{}
		// Keep every generic value we might have been handed.
		for _, p := range []struct {
			name, value string
			typ         int
		}{
			{"Username", it.Username, bitwarden.FieldText},
			{"Email", it.Email, bitwarden.FieldText},
			{"Password", it.Password, bitwarden.FieldHidden},
			{"TOTP", it.TOTP, bitwarden.FieldHidden},
			{"Alias", it.AliasEmail, bitwarden.FieldText},
		} {
			if p.value != "" {
				fields = append(fields, bitwarden.Field{Name: p.name, Value: p.value, Type: p.typ})
			}
		}
		for _, u := range it.URLs {
			fields = append(fields, bitwarden.Field{Name: "URL", Value: u, Type: bitwarden.FieldText})
		}
		if len(it.Identity) > 0 {
			_, rest := identity(it.Identity)
			fields = append(fields, rest...)
		}
		addExtra()
	}

	notes, rest := splitNote(notes)
	if rest != "" {
		fields = append(fields, bitwarden.Field{Name: noteContinuedField, Value: rest, Type: bitwarden.FieldText})
	}
	fields = append(fields, bitwarden.Field{Name: "proton_item_id", Value: it.ID, Type: bitwarden.FieldHidden})
	out.Fields = fields
	if notes != "" {
		out.Notes = &notes
	}
	return out, known, rest != ""
}

func extraField(f proton.Field) bitwarden.Field {
	t := bitwarden.FieldText
	if f.Kind == proton.FieldHidden || f.Kind == proton.FieldTOTP {
		t = bitwarden.FieldHidden
	}
	return bitwarden.Field{Name: f.Name, Value: f.Value, Type: t}
}

func uris(urls []string) []bitwarden.URI {
	out := make([]bitwarden.URI, 0, len(urls))
	for _, u := range urls {
		out = append(out, bitwarden.URI{URI: u})
	}
	return out
}

// identity maps known Proton identity keys; unmapped non-empty keys are
// returned as hidden fields sorted by name, since they may be sensitive.
func identity(m map[string]string) (*bitwarden.Identity, []bitwarden.Field) {
	id := &bitwarden.Identity{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var rest []bitwarden.Field
	for _, k := range keys {
		v := m[k]
		if k == "fullName" || v == "" {
			continue // fullName handled below; empty values carry nothing
		}
		target, ok := identityMap[k]
		if !ok {
			rest = append(rest, bitwarden.Field{Name: k, Value: v, Type: bitwarden.FieldHidden})
			continue
		}
		dst := target(id)
		if *dst == "" || *dst == v {
			*dst = v
		} else {
			// two aliases hold different values for one field: keep the first
			rest = append(rest, bitwarden.Field{Name: k, Value: v, Type: bitwarden.FieldHidden})
		}
	}
	if full := strings.TrimSpace(m["fullName"]); full != "" {
		if id.FirstName == "" && id.LastName == "" {
			first, last, _ := strings.Cut(full, " ")
			id.FirstName, id.LastName = first, strings.TrimSpace(last)
		} else {
			rest = append(rest, bitwarden.Field{Name: "fullName", Value: m["fullName"], Type: bitwarden.FieldText})
		}
	}
	return id, rest
}
