// Package proton holds the normalized model of a Proton Pass vault.
package proton

type FieldKind int

const (
	FieldText FieldKind = iota
	FieldHidden
	FieldTOTP
)

type Vault struct {
	Name  string
	Items []Item
}

type Item struct {
	ID, Title, Type string // login, alias, note, credit-card, identity, ssh-key, wifi, custom, or other
	Folder          string // sub-folder path inside the vault, "/"-separated, "" if none
	Note            string
	Username, Email string
	Password, TOTP  string
	URLs            []string
	AliasEmail      string
	Card            *Card
	Identity        map[string]string // Proton field name -> value
	SSH             *SSHKey
	WiFi            *WiFi
	Extra           []Field
}

type Card struct{ Holder, Number, ExpMonth, ExpYear, CVV, PIN, Brand string }

type SSHKey struct{ PrivateKey, PublicKey, Fingerprint string }

type WiFi struct{ SSID, Password, Security string }

type Field struct {
	Name, Value string
	Kind        FieldKind
}
