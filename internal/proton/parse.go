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

func parseVaultNames(data []byte) ([]string, error) {
	var v vaultListJSON
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("parse vault list: %w", err)
	}
	names := make([]string, 0, len(v.Vaults))
	for _, x := range v.Vaults {
		names = append(names, x.Name)
	}
	return names, nil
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

func str(m map[string]any, k string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

// parseItemView turns one `item view` document into an Item. Folder is left to the caller.
func parseItemView(data []byte) (Item, string, error) {
	var v itemViewJSON
	if err := json.Unmarshal(data, &v); err != nil {
		return Item{}, "", fmt.Errorf("parse item view: %w", err)
	}
	c := v.Item.Content
	it := Item{ID: v.Item.ID, Title: c.Title, Note: c.Note}

	tag, fields, err := splitEnum(c.Content)
	if err != nil {
		return Item{}, "", err
	}
	switch tag {
	case "Login":
		it.Type = "login"
		it.Username, it.Email, it.Password = str(fields, "username"), str(fields, "email"), str(fields, "password")
		it.TOTP = str(fields, "totp_uri")
		if us, ok := fields["urls"].([]any); ok {
			for _, u := range us {
				if s, ok := u.(string); ok && s != "" {
					it.URLs = append(it.URLs, s)
				}
			}
		}
	case "Note":
		it.Type = "note"
	case "Alias":
		it.Type = "alias"
		it.AliasEmail = str(fields, "alias_email")
	case "CreditCard":
		it.Type = "credit-card"
		card := &Card{
			Holder: str(fields, "cardholder_name"), Number: str(fields, "number"),
			CVV: str(fields, "verification_number"), PIN: str(fields, "pin"), Brand: str(fields, "card_type"),
		}
		card.ExpMonth, card.ExpYear = splitExpiry(str(fields, "expiration_date"))
		it.Card = card
	case "Identity":
		it.Type = "identity"
		it.Identity = map[string]string{}
		for k, val := range fields {
			if s, ok := val.(string); ok && s != "" {
				it.Identity[camel(k)] = s
			}
		}
	case "SshKey":
		it.Type = "ssh-key"
		it.SSH = &SSHKey{PrivateKey: str(fields, "private_key"), PublicKey: str(fields, "public_key"), Fingerprint: str(fields, "fingerprint")}
	case "Wifi":
		it.Type = "wifi"
		it.WiFi = &WiFi{SSID: str(fields, "ssid"), Password: str(fields, "password"), Security: str(fields, "security")}
	case "Custom":
		it.Type = "custom"
		it.Extra = append(it.Extra, scalarFields(fields)...)
	default:
		// Unrecognized tag: keep every scalar so a wrong guess never drops data.
		it.Type = "unknown"
		it.Extra = append(it.Extra, Field{Name: "proton_type", Value: tag, Kind: FieldText})
		it.Extra = append(it.Extra, scalarFields(fields)...)
	}

	for _, raw := range c.ExtraFields {
		it.Extra = append(it.Extra, parseExtra(raw))
	}
	return it, v.Item.FolderID, nil
}

// splitEnum decodes an externally tagged serde enum: "Tag" or {"Tag": {...}}.
func splitEnum(raw json.RawMessage) (string, map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil, fmt.Errorf("item has no content")
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 1 {
		return "", nil, fmt.Errorf("unexpected item content shape")
	}
	for tag, body := range m {
		var f map[string]any
		_ = json.Unmarshal(body, &f) // non-object body: no fields
		return tag, f, nil
	}
	return "", nil, nil
}

func scalarFields(m map[string]any) []Field {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Field
	for _, k := range keys {
		switch x := m[k].(type) {
		case string:
			if x != "" {
				out = append(out, Field{Name: k, Value: x, Kind: FieldText})
			}
		case float64, bool:
			out = append(out, Field{Name: k, Value: fmt.Sprint(x), Kind: FieldText})
		}
	}
	return out
}

func parseExtra(raw json.RawMessage) Field {
	var e struct {
		Name    string          `json:"field_name"`
		AltName string          `json:"name"`
		Content json.RawMessage `json:"content"`
	}
	_ = json.Unmarshal(raw, &e)
	f := Field{Name: e.Name}
	if f.Name == "" {
		f.Name = e.AltName
	}
	var plain string
	if json.Unmarshal(e.Content, &plain) == nil {
		f.Value = plain
		return f
	}
	var tagged map[string]any
	if json.Unmarshal(e.Content, &tagged) == nil {
		for tag, val := range tagged {
			f.Value = fmt.Sprint(val)
			switch strings.ToLower(tag) {
			case "hidden":
				f.Kind = FieldHidden
			case "totp":
				f.Kind = FieldTOTP
			}
		}
	}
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
