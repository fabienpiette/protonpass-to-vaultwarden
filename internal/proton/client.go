package proton

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/fabienpiette/protonpass-to-vaultwarden/internal/execx"
)

const bin = "pass-cli"

// Client reads Proton Pass through the pass-cli binary. It never logs runner stdout.
type Client struct {
	r                      execx.Runner
	token, extra, sessions string
}

func NewClient(r execx.Runner, token, extraPassword, sessionDir string) *Client {
	return &Client{r: r, token: token, extra: extraPassword, sessions: sessionDir}
}

func (c *Client) baseEnv() map[string]string {
	return map[string]string{
		"PROTON_PASS_KEY_PROVIDER": "fs",
		"PROTON_PASS_SESSION_DIR":  c.sessions,
	}
}

func (c *Client) run(ctx context.Context, env map[string]string, args ...string) ([]byte, error) {
	return c.r.Run(ctx, execx.Cmd{Name: bin, Args: args, Env: env})
}

// Login authenticates with the personal access token (passed via env only).
// It first (re)creates the session dir with mode 0700; in the container that
// dir is on the /tmp tmpfs, so the session key never reaches persistent disk.
func (c *Client) Login(ctx context.Context) error {
	if err := os.MkdirAll(c.sessions, 0o700); err != nil {
		return fmt.Errorf("pass-cli session dir: %w", err)
	}
	if err := os.Chmod(c.sessions, 0o700); err != nil {
		return fmt.Errorf("pass-cli session dir: %w", err)
	}
	env := c.baseEnv()
	env["PROTON_PASS_PERSONAL_ACCESS_TOKEN"] = c.token
	if c.extra != "" {
		env["PROTON_PASS_EXTRA_PASSWORD"] = c.extra
	}
	if _, err := c.run(ctx, env, "login"); err != nil {
		return fmt.Errorf("pass-cli login: %w", err)
	}
	return nil
}

// Read returns every visible vault with its active items. `item list` carries
// metadata only, so each item is fetched with `item view`.
func (c *Client) Read(ctx context.Context) ([]Vault, error) {
	out, err := c.run(ctx, c.baseEnv(), "vault", "list", "--output", "json")
	if err != nil {
		return nil, fmt.Errorf("pass-cli vault list: %w", err)
	}
	refs, err := parseVaults(out)
	if err != nil {
		return nil, err
	}
	vaults := make([]Vault, 0, len(refs))
	for _, ref := range refs {
		v, err := c.readVault(ctx, ref)
		if err != nil {
			return nil, err
		}
		vaults = append(vaults, v)
	}
	return vaults, nil
}

// readVault lists by share id, not name: vault names are not unique, and a
// name lookup would read the first duplicate twice and never the other.
func (c *Client) readVault(ctx context.Context, ref vaultRef) (Vault, error) {
	v := Vault{Name: ref.Name}
	out, err := c.run(ctx, c.baseEnv(), "item", "list", "--share-id", ref.ShareID, "--filter-state", "active", "--output", "json")
	if err != nil {
		return v, fmt.Errorf("pass-cli item list (share %s): %w", ref.ShareID, err)
	}
	list, err := parseItemList(out)
	if err != nil {
		return v, err
	}
	paths := folderPaths(list.Folders)
	for _, li := range list.Items {
		if li.State != "" && li.State != "Active" {
			continue
		}
		share := li.ShareID
		if share == "" {
			share = ref.ShareID
		}
		raw, err := c.run(ctx, c.baseEnv(), "item", "view", "--share-id", share, "--item-id", li.ID, "--output", "json")
		if err != nil {
			return v, fmt.Errorf("pass-cli item view (item %s): %w", li.ID, err)
		}
		it, viewFolder, err := parseItemView(raw)
		if err != nil {
			return v, err
		}
		if it.ID == "" {
			it.ID = li.ID
		}
		fid := li.FolderID
		if fid == "" {
			fid = viewFolder
		}
		it.Folder = paths[fid]
		v.Items = append(v.Items, it)
	}
	return v, nil
}

// TokenExpiry reports (zero, false, nil): pass-cli 2.8.0 `info` exposes no expiry.
func (c *Client) TokenExpiry(ctx context.Context) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

// Logout ends the session.
func (c *Client) Logout(ctx context.Context) error {
	if _, err := c.run(ctx, c.baseEnv(), "logout"); err != nil {
		return fmt.Errorf("pass-cli logout: %w", err)
	}
	return nil
}
