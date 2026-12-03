// Package bitwarden defines Bitwarden's unencrypted import JSON.
package bitwarden

const (
	TypeLogin      = 1
	TypeSecureNote = 2
	TypeCard       = 3
	TypeIdentity   = 4
	TypeSSHKey     = 5

	FieldText   = 0
	FieldHidden = 1
)

type Export struct {
	Encrypted bool     `json:"encrypted"`
	Folders   []Folder `json:"folders"`
	Items     []Item   `json:"items"`
}

type Folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Item struct {
	Type       int         `json:"type"`
	Name       string      `json:"name"`
	Notes      *string     `json:"notes"`
	Favorite   bool        `json:"favorite"`
	Reprompt   int         `json:"reprompt"`
	FolderID   *string     `json:"folderId"`
	Fields     []Field     `json:"fields"`
	Login      *Login      `json:"login,omitempty"`
	SecureNote *SecureNote `json:"secureNote,omitempty"`
	Card       *Card       `json:"card,omitempty"`
	Identity   *Identity   `json:"identity,omitempty"`
	SSHKey     *SSHKey     `json:"sshKey,omitempty"`
}

type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type Login struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
	URIs     []URI  `json:"uris"`
}

type URI struct {
	Match *int   `json:"match"`
	URI   string `json:"uri"`
}

type SecureNote struct {
	Type int `json:"type"`
}

type Card struct {
	CardholderName string `json:"cardholderName"`
	Brand          string `json:"brand"`
	Number         string `json:"number"`
	ExpMonth       string `json:"expMonth"`
	ExpYear        string `json:"expYear"`
	Code           string `json:"code"`
}

type Identity struct {
	Title          string `json:"title"`
	FirstName      string `json:"firstName"`
	MiddleName     string `json:"middleName"`
	LastName       string `json:"lastName"`
	Address1       string `json:"address1"`
	Address2       string `json:"address2"`
	Address3       string `json:"address3"`
	City           string `json:"city"`
	State          string `json:"state"`
	PostalCode     string `json:"postalCode"`
	Country        string `json:"country"`
	Company        string `json:"company"`
	Email          string `json:"email"`
	Phone          string `json:"phone"`
	SSN            string `json:"ssn"`
	Username       string `json:"username"`
	PassportNumber string `json:"passportNumber"`
	LicenseNumber  string `json:"licenseNumber"`
}

type SSHKey struct {
	PrivateKey     string `json:"privateKey"`
	PublicKey      string `json:"publicKey"`
	KeyFingerprint string `json:"keyFingerprint"`
}
