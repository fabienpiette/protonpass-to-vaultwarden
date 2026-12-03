package proton

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Shapes below follow pass-cli 2.8.0. Only the login shape was captured from
// the real CLI; the other item types are best guesses (see docs/pass-cli-notes.md).

type vaultListJSON struct {
	Vaults []struct {
		Name    string `json:"name"`
		ShareID string `json:"share_id"`
		VaultID string `json:"vault_id"`
	} `json:"vaults"`
}

type listItemJSON struct {
	ID       string `json:"id"`
	ShareID  string `json:"share_id"`
	State    string `json:"state"`
	Title    string `json:"title"`
	FolderID string `json:"folder_id"`
}

type folderJSON struct {
	ID       string  `json:"folder_id"`
	AltID    string  `json:"id"`
	Name     string  `json:"name"`
	ParentID *string `json:"parent_folder_id"`
	AltPID   *string `json:"parent_id"`
}

type itemListJSON struct {
	Items   []listItemJSON `json:"items"`
	Folders []folderJSON   `json:"folders"`
}

type itemViewJSON struct {
	Item struct {
		ID       string `json:"id"`
		State    string `json:"state"`
		FolderID string `json:"folder_id"`
		Content  struct {
			Title       string            `json:"title"`
			Note        string            `json:"note"`
			Content     json.RawMessage   `json:"content"`
			ExtraFields []json.RawMessage `json:"extra_fields"`
		} `json:"content"`
	} `json:"item"`
}

// vaultRef names a vault and the share id it is listed by. Vault names are
// not unique, so items are always listed by share id.
type vaultRef struct{ Name, ShareID string }

func parseVaults(data []byte) ([]vaultRef, error) {
	var v vaultListJSON
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("parse vault list: %w", err)
	}
	refs := make([]vaultRef, 0, len(v.Vaults))
	for i, x := range v.Vaults {
		if x.ShareID == "" {
			return nil, fmt.Errorf("parse vault list: vault #%d has no share_id", i+1)
		}
		refs = append(refs, vaultRef{Name: x.Name, ShareID: x.ShareID})
	}
	return refs, nil
}

func parseItemList(data []byte) (itemListJSON, error) {
	var l itemListJSON
	if err := json.Unmarshal(data, &l); err != nil {
		return l, fmt.Errorf("parse item list: %w", err)
	}
	return l, nil
}

// folderPaths resolves folder ids to "/"-separated paths.
func folderPaths(fs []folderJSON) map[string]string {
	byID := map[string]folderJSON{}
	for _, f := range fs {
		id := f.ID
		if id == "" {
			id = f.AltID
		}
		byID[id] = f
	}
	out := map[string]string{}
	for id := range byID {
		var parts []string
		cur, seen := id, map[string]bool{}
		for cur != "" && !seen[cur] {
			seen[cur] = true
			f, ok := byID[cur]
			if !ok {
				break
			}
			parts = append([]string{f.Name}, parts...)
			cur = ""
			if f.ParentID != nil {
				cur = *f.ParentID
			} else if f.AltPID != nil {
				cur = *f.AltPID
			}
		}
		out[id] = strings.Join(parts, "/")
	}
	return out
}

// payload is the decoded body of a content enum. It records which keys a
// type mapping consumed, so every other key can be kept rather than dropped.
type payload struct {
	m    map[string]any
	used map[string]bool
}

// str consumes k when it is a string or absent/null and returns it. A key
// holding anything else is left unconsumed, so it is kept as a hidden extra.
func (p *payload) str(k string) string {
	switch x := p.m[k].(type) {
	case nil:
		p.used[k] = true
	case string:
		p.used[k] = true
		return x
	}
	return ""
}

func (p *payload) skip(keys ...string) {
	for _, k := range keys {
		p.used[k] = true
	}
}

// sectionKeys hold lists of sections or extra fields on any item type.
var sectionKeys = []string{"sections", "extra_sections"}

// rest returns extras for everything not yet consumed: section lists are
// flattened (keeping each field's kind), identity-style extra_* lists of
// extra fields are parsed, and every other non-empty key becomes a hidden
// field, since nothing says it is safe to show.
func (p *payload) rest() []Field {
	var out []Field
	for _, k := range sectionKeys {
		if v, ok := p.m[k]; ok && !p.used[k] {
			if _, isList := v.([]any); isList || v == nil {
				out = append(out, flattenSections(v)...)
				p.used[k] = true
			}
		}
	}
	keys := make([]string, 0, len(p.m))
	for k := range p.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if p.used[k] || !strings.HasPrefix(k, "extra_") {
			continue
		}
		if l, ok := p.m[k].([]any); ok {
			for _, e := range l {
				out = append(out, extraOrHidden(k, e))
			}
			p.used[k] = true
		}
	}
	return append(out, payloadFields(p.m, p.used)...)
}

// extraOrHidden parses e as an extra field when it has that shape, else keeps
// it as hidden JSON named after key.
func extraOrHidden(key string, e any) Field {
	if em, ok := e.(map[string]any); ok {
		if _, has := em["content"]; has {
			raw, _ := json.Marshal(e)
			return parseExtra(raw)
		}
	}
	return Field{Name: key, Value: compactJSON(e), Kind: FieldHidden}
}

// parseItemView turns one `item view` document into an Item. Folder is left to the caller.
// Errors name the item id, never the title.
func parseItemView(data []byte) (Item, string, error) {
	var v itemViewJSON
	if err := json.Unmarshal(data, &v); err != nil {
		return Item{}, "", fmt.Errorf("parse item view: %w", err)
	}
	c := v.Item.Content
	it := Item{ID: v.Item.ID, Title: c.Title, Note: c.Note}

	tag, body, err := splitEnum(c.Content)
	if err != nil {
		return Item{}, "", fmt.Errorf("item %s: %w", v.Item.ID, err)
	}
	fields, isObj := body.(map[string]any)
	if !isObj && body != nil {
		if knownTags[tag] {
			return Item{}, "", fmt.Errorf("item %s: unexpected %s content shape (want an object)", v.Item.ID, tag)
		}
		// Unknown tag with a non-object body: keep the body itself.
		it.Type = "unknown"
		it.Extra = append(it.Extra, Field{Name: "proton_type", Value: tag, Kind: FieldText},
			Field{Name: "proton_payload", Value: compactJSON(body), Kind: FieldHidden})
		for _, raw := range c.ExtraFields {
			it.Extra = append(it.Extra, parseExtra(raw))
		}
		return it, v.Item.FolderID, nil
	}
	p := &payload{m: fields, used: map[string]bool{}}

	switch tag {
	case "Login":
		it.Type = "login"
		it.Username, it.Email, it.Password = p.str("username"), p.str("email"), p.str("password")
		it.TOTP = p.str("totp_uri")
		// autofill_urls duplicates urls, so it is skipped on purpose.
		// Passkeys are a non-goal and hold private key material: never dump them, only count.
		p.skip("autofill_urls", "passkeys")
		if ps, ok := fields["passkeys"].([]any); ok && len(ps) > 0 {
			it.Extra = append(it.Extra, Field{Name: "proton_passkeys_not_copied", Value: fmt.Sprint(len(ps)), Kind: FieldText})
		}
		if us, ok := fields["urls"].([]any); ok {
			p.skip("urls")
			for _, u := range us {
				if s, ok := u.(string); ok {
					if s != "" {
						it.URLs = append(it.URLs, s)
					}
				} else if u != nil {
					it.Extra = append(it.Extra, Field{Name: "urls", Value: compactJSON(u), Kind: FieldHidden})
				}
			}
		}
	case "Note":
		it.Type = "note"
	case "Alias":
		it.Type = "alias"
		it.AliasEmail = p.str("alias_email")
	case "CreditCard":
		it.Type = "credit-card"
		card := &Card{
			Holder: p.str("cardholder_name"), Number: p.str("number"),
			CVV: p.str("verification_number"), PIN: p.str("pin"), Brand: p.str("card_type"),
		}
		card.ExpMonth, card.ExpYear = splitExpiry(p.str("expiration_date"))
		it.Card = card
	case "Identity":
		it.Type = "identity"
		it.Identity = map[string]string{}
		for k, val := range fields {
			if s, ok := val.(string); ok {
				p.skip(k)
				if s != "" {
					it.Identity[camel(k)] = s
				}
			}
		}
	case "SshKey":
		it.Type = "ssh-key"
		it.SSH = &SSHKey{PrivateKey: p.str("private_key"), PublicKey: p.str("public_key"), Fingerprint: p.str("fingerprint")}
	case "Wifi":
		it.Type = "wifi"
		it.WiFi = &WiFi{SSID: p.str("ssid"), Password: p.str("password"), Security: p.str("security")}
	case "Custom":
		it.Type = "custom"
	default:
		// Unrecognized tag: keep every value so a wrong guess never drops data.
		it.Type = "unknown"
		it.Extra = append(it.Extra, Field{Name: "proton_type", Value: tag, Kind: FieldText})
	}
	it.Extra = append(it.Extra, p.rest()...)

	for _, raw := range c.ExtraFields {
		it.Extra = append(it.Extra, parseExtra(raw))
	}
	return it, v.Item.FolderID, nil
}

// knownTags are the content types with a dedicated mapping; their body must
// be a JSON object (or null).
var knownTags = map[string]bool{
	"Login": true, "Note": true, "Alias": true, "CreditCard": true,
	"Identity": true, "SshKey": true, "Wifi": true, "Custom": true,
}

// splitEnum decodes an externally tagged serde enum: "Tag" or {"Tag": body}.
// Any other shape is an error, so an item is never imported hollow.
func splitEnum(raw json.RawMessage) (string, any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil, fmt.Errorf("item has no content")
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s == "" {
			return "", nil, fmt.Errorf("item content has an empty type")
		}
		return s, nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 1 {
		return "", nil, fmt.Errorf("unexpected item content shape")
	}
	for tag, body := range m {
		var b any
		if err := json.Unmarshal(body, &b); err != nil {
			return "", nil, fmt.Errorf("unexpected %s content: %w", tag, err)
		}
		return tag, b, nil
	}
	return "", nil, nil
}

// payloadFields turns payload values into hidden extras so nothing is
// silently dropped: scalars become plain values, non-empty arrays/objects
// become compact JSON named after their key. Keys in skip are ignored.
// Everything is hidden: nothing says these values are safe to show.
func payloadFields(m map[string]any, skip map[string]bool) []Field {
	keys := make([]string, 0, len(m))
	for k := range m {
		if !skip[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []Field
	for _, k := range keys {
		switch x := m[k].(type) {
		case nil:
		case string:
			if x != "" {
				out = append(out, Field{Name: k, Value: x, Kind: FieldHidden})
			}
		case float64, bool:
			out = append(out, Field{Name: k, Value: fmt.Sprint(x), Kind: FieldHidden})
		case []any:
			if len(x) > 0 {
				out = append(out, Field{Name: k, Value: compactJSON(x), Kind: FieldHidden})
			}
		case map[string]any:
			if len(x) > 0 {
				out = append(out, Field{Name: k, Value: compactJSON(x), Kind: FieldHidden})
			}
		}
	}
	return out
}

func compactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// flattenSections flattens sections into extra fields, keeping each field's
// kind. A section of unknown shape is kept as hidden JSON rather than dropped.
func flattenSections(v any) []Field {
	secs, _ := v.([]any)
	var out []Field
	for _, s := range secs {
		sm, ok := s.(map[string]any)
		if !ok {
			out = append(out, Field{Name: "section", Value: compactJSON(s), Kind: FieldHidden})
			continue
		}
		var fs []any
		for _, key := range []string{"section_fields", "fields"} {
			if l, ok := sm[key].([]any); ok {
				fs = l
				break
			}
		}
		if fs == nil {
			out = append(out, Field{Name: "section", Value: compactJSON(s), Kind: FieldHidden})
			continue
		}
		for _, f := range fs {
			raw, _ := json.Marshal(f)
			out = append(out, parseExtra(raw))
		}
	}
	return out
}

// parseExtra decodes one extra field. Only an explicit Text tag with a string
// value is shown; every other shape (raw JSON, unknown tags) is hidden, since
// nothing says it is safe to show.
func parseExtra(raw json.RawMessage) Field {
	var e struct {
		Name    string          `json:"field_name"`
		AltName string          `json:"name"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return Field{Name: "unparsed_extra_field", Value: string(raw), Kind: FieldHidden}
	}
	f := Field{Name: e.Name, Kind: FieldHidden}
	if f.Name == "" {
		f.Name = e.AltName
	}
	var plain string
	if json.Unmarshal(e.Content, &plain) == nil {
		f.Value = plain
		return f
	}
	var tagged map[string]json.RawMessage
	if json.Unmarshal(e.Content, &tagged) == nil && len(tagged) == 1 {
		for tag, val := range tagged {
			var sv string
			if json.Unmarshal(val, &sv) != nil {
				f.Value = string(val) // non-string value: keep the raw JSON, hidden
				return f
			}
			f.Value = sv
			switch strings.ToLower(tag) {
			case "text":
				f.Kind = FieldText
			case "totp":
				f.Kind = FieldTOTP
			}
		}
		return f
	}
	f.Value = string(e.Content) // unknown content shape: keep the raw JSON text, hidden
	return f
}

// splitExpiry accepts "YYYY-MM" or "MM/YYYY" style values.
func splitExpiry(s string) (month, year string) {
	if a, b, ok := strings.Cut(s, "-"); ok {
		return b, a
	}
	if a, b, ok := strings.Cut(s, "/"); ok {
		return a, b
	}
	return "", s
}

// camel converts snake_case to camelCase (convert.identityMap uses camelCase).
func camel(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}
