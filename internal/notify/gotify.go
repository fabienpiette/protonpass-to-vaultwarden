// Package notify sends alerts to Gotify.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Message is a notification.
type Message struct {
	Title, Body string
	Priority    int
}

// Notifier delivers messages.
type Notifier interface {
	Send(ctx context.Context, m Message) error
}

type gotify struct {
	url    string
	token  string
	client *http.Client
}

// NewGotify returns a Gotify notifier. A nil client gets a 10 s timeout.
func NewGotify(baseURL, token string, client *http.Client) Notifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &gotify{url: strings.TrimRight(baseURL, "/") + "/message", token: token, client: client}
}

func (g *gotify) Send(ctx context.Context, m Message) error {
	body, err := json.Marshal(struct {
		Title    string `json:"title"`
		Message  string `json:"message"`
		Priority int    `json:"priority"`
	}{m.Title, m.Body, m.Priority})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("gotify: build request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gotify-Key", g.token)
	resp, err := g.client.Do(req)
	if err != nil {
		// Unwrap to avoid url.Error text; it never contains the token anyway
		// (token is header-only) but keep the message minimal.
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap()
		}
		return fmt.Errorf("gotify: send failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("gotify: unexpected status %d", resp.StatusCode)
	}
	return nil
}
