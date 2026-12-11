package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
)

const deleteLogEvery = 100

// Client drives the bw CLI against the mirror account.
// Stdout of bw commands is never placed in errors or logs: `unlock --raw`
// prints the session key there and the Runner does not scrub stdout.
type Client struct {
	r            execx.Runner
	secrets      *execx.Secrets
	serverURL    string
	clientID     string
	clientSecret string
	password     string
	appDataDir   string
	session      string

	// Logger receives progress messages; defaults to slog.Default().
	Logger *slog.Logger
}

// NewClient builds a Client and registers clientSecret and password for scrubbing.
func NewClient(r execx.Runner, s *execx.Secrets, serverURL, clientID, clientSecret, password, appDataDir string) *Client {
	s.Add(clientSecret, password)
	return &Client{
		r: r, secrets: s, serverURL: serverURL, clientID: clientID,
		clientSecret: clientSecret, password: password, appDataDir: appDataDir,
		Logger: slog.Default(),
	}
}

// Inventory lists the ids currently held by the account.
type Inventory struct {
	ItemIDs, FolderIDs []string
}

func (c *Client) run(ctx context.Context, extraEnv map[string]string, args ...string) ([]byte, error) {
	env := map[string]string{
		"BW_NOINTERACTION":         "true",
		"BITWARDENCLI_APPDATA_DIR": c.appDataDir,
	}
	// Trust an extra CA (e.g. Vaultwarden behind a private CA); the Runner
	// only forwards PATH/HOME/TZ otherwise.
	if ca := os.Getenv("NODE_EXTRA_CA_CERTS"); ca != "" {
		env["NODE_EXTRA_CA_CERTS"] = ca
	}
	if c.session != "" {
		env["BW_SESSION"] = c.session
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	out, err := c.r.Run(ctx, execx.Cmd{Name: "bw", Args: args, Env: env})
	if err != nil {
		return nil, fmt.Errorf("bw %s: %w", args[0], err)
	}
	return out, nil
}

// Open configures the server, logs in, unlocks and syncs.
func (c *Client) Open(ctx context.Context) error {
	out, err := c.run(ctx, nil, "status")
	if err != nil {
		return err
	}
	var st struct {
		ServerURL string `json:"serverUrl"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return errors.New("bw status: unparseable output")
	}
	same := strings.TrimRight(st.ServerURL, "/") == strings.TrimRight(c.serverURL, "/")
	switch st.Status {
	case "unauthenticated":
		if !same {
			if _, err := c.run(ctx, nil, "config", "server", c.serverURL); err != nil {
				return err
			}
		}
		if _, err := c.run(ctx, map[string]string{
			"BW_CLIENTID": c.clientID, "BW_CLIENTSECRET": c.clientSecret,
		}, "login", "--apikey"); err != nil {
			return err
		}
	case "locked", "unlocked":
		if !same {
			return fmt.Errorf("bw is logged in to a different server (%q), expected %q", st.ServerURL, c.serverURL)
		}
	default:
		return fmt.Errorf("bw status: unexpected status %q", st.Status)
	}

	out, err = c.run(ctx, map[string]string{"BW_PASSWORD": c.password}, "unlock", "--passwordenv", "BW_PASSWORD", "--raw")
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(out))
	if key == "" {
		return errors.New("bw unlock: empty session key")
	}
	c.secrets.Add(key)
	c.session = key
	_, err = c.run(ctx, nil, "sync")
	return err
}

func (c *Client) listIDs(ctx context.Context, kind string) ([]string, error) {
	out, err := c.run(ctx, nil, "list", kind)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		ID *string `json:"id"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("bw list %s: unparseable output", kind)
	}
	ids := []string{}
	for _, r := range rows {
		if r.ID != nil && *r.ID != "" {
			ids = append(ids, *r.ID)
		}
	}
	return ids, nil
}

// Inventory syncs then returns all item and folder ids (virtual "No Folder" excluded).
func (c *Client) Inventory(ctx context.Context) (Inventory, error) {
	if _, err := c.run(ctx, nil, "sync"); err != nil {
		return Inventory{}, err
	}
	items, err := c.listIDs(ctx, "items")
	if err != nil {
		return Inventory{}, err
	}
	folders, err := c.listIDs(ctx, "folders")
	if err != nil {
		return Inventory{}, err
	}
	return Inventory{ItemIDs: items, FolderIDs: folders}, nil
}

// Import loads a Bitwarden JSON file into the account.
func (c *Client) Import(ctx context.Context, path string) error {
	_, err := c.run(ctx, nil, "import", "bitwardenjson", path)
	return err
}

// DeleteItems permanently deletes items sequentially, stopping at the first error.
func (c *Client) DeleteItems(ctx context.Context, ids []string) error {
	for i, id := range ids {
		if _, err := c.run(ctx, nil, "delete", "item", id, "--permanent"); err != nil {
			return fmt.Errorf("deleted %d of %d items before failure: %w", i, len(ids), err)
		}
		if n := i + 1; n%deleteLogEvery == 0 {
			c.Logger.Info("deleting items", "deleted", n, "total", len(ids))
		}
	}
	return nil
}

// DeleteFolders deletes folders sequentially, stopping at the first error.
func (c *Client) DeleteFolders(ctx context.Context, ids []string) error {
	for i, id := range ids {
		if _, err := c.run(ctx, nil, "delete", "folder", id); err != nil {
			return fmt.Errorf("deleted %d of %d folders before failure: %w", i, len(ids), err)
		}
	}
	return nil
}

// Export writes an encrypted JSON export protected by password.
func (c *Client) Export(ctx context.Context, path, password string) error {
	c.secrets.Add(password)
	_, err := c.run(ctx, nil, "export", "--format", "encrypted_json", "--password", password, "--output", path)
	return err
}

// Close locks and logs out; logout is attempted even if lock fails.
func (c *Client) Close(ctx context.Context) error {
	_, lockErr := c.run(ctx, nil, "lock")
	_, outErr := c.run(ctx, nil, "logout")
	c.session = ""
	return errors.Join(lockErr, outErr)
}
