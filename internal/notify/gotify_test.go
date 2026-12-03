package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGotifySend(t *testing.T) {
	var path, key string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, key = r.URL.Path, r.Header.Get("X-Gotify-Key")
		if r.Method != http.MethodPost || r.URL.RawQuery != "" {
			t.Errorf("method %s query %q", r.Method, r.URL.RawQuery)
		}
		json.NewDecoder(r.Body).Decode(&body)
	}))
	defer srv.Close()
	n := NewGotify(srv.URL+"/", "tok", nil)
	if err := n.Send(context.Background(), Message{Title: "T", Body: "B", Priority: 8}); err != nil {
		t.Fatal(err)
	}
	if path != "/message" || key != "tok" || body["title"] != "T" || body["message"] != "B" || body["priority"] != float64(8) {
		t.Fatalf("path=%s key=%s body=%v", path, key, body)
	}
}

func TestGotifyErrorHasNoToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", 500)
	}))
	defer srv.Close()
	err := NewGotify(srv.URL, "s3cret", srv.Client()).Send(context.Background(), Message{})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err=%v", err)
	}
	srv.Close()
	err = NewGotify(srv.URL, "s3cret", nil).Send(context.Background(), Message{})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("conn err=%v", err)
	}
}
