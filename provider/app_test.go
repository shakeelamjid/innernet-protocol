package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The window's page answers only this computer's window: its own host name, its token, and a
// custom header on every change, so another web page cannot read or drive it.
func TestAppGuard(t *testing.T) {
	t.Setenv("INNERNET_HOME", t.TempDir())
	s := &appServer{token: "tok", host: "127.0.0.1:5555"}
	h := s.routes()
	do := func(method, path, host, cookie, hdr string) int {
		var body *strings.Reader = strings.NewReader(`{"action":"nope"}`)
		r := httptest.NewRequest(method, path, body)
		r.Host = host
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "t", Value: cookie})
		}
		if hdr != "" {
			r.Header.Set("X-App", hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("GET", "/api/state", "127.0.0.1:5555", "", ""); c != 403 {
		t.Fatalf("no token: %d", c)
	}
	if c := do("GET", "/api/state", "evil.example:5555", "tok", ""); c != 403 {
		t.Fatalf("other host (DNS rebinding): %d", c)
	}
	if c := do("GET", "/api/state", "127.0.0.1:5555", "wrong", ""); c != 403 {
		t.Fatalf("wrong token: %d", c)
	}
	if c := do("GET", "/api/state", "127.0.0.1:5555", "tok", ""); c != 200 {
		t.Fatalf("state: %d", c)
	}
	if c := do("POST", "/api/run", "127.0.0.1:5555", "tok", ""); c != 403 {
		t.Fatalf("POST without the header: %d", c)
	}
	if c := do("POST", "/api/run", "127.0.0.1:5555", "tok", "1"); c != 400 {
		t.Fatalf("unknown action: %d", c)
	}
	if c := do("GET", "/?t=tok", "127.0.0.1:5555", "", ""); c != 303 {
		t.Fatalf("the token in the first address sets the cookie: %d", c)
	}
	if c := do("GET", "/machine/index.html", "127.0.0.1:5555", "tok", ""); c != 200 && c != 301 {
		t.Fatalf("page: %d", c)
	}
	if c := do("GET", "/machine/index.html", "127.0.0.1:5555", "", ""); c != 403 {
		t.Fatalf("the window's own page needs the token: %d", c)
	}
	if c := do("GET", "/", "127.0.0.1:5555", "tok", ""); c != 303 {
		t.Fatalf("the window opens on the INNERNET app: %d", c)
	}
}

func TestAppParsesTheSetup(t *testing.T) {
	if m := reMachine.FindStringSubmatch("    Machine code:  GS6M-6RYC-2BZR-VT83"); m == nil || m[1] != "GS6M-6RYC-2BZR-VT83" {
		t.Fatal("machine code")
	}
	if u := reClaimURL.FindString("  Finish on the website: open https://innernetcorp.com/registry/claim and enter"); u != "https://innernetcorp.com/registry/claim" {
		t.Fatalf("claim: %q", u)
	}
}

func TestWindowKeepsTheSiteCookiesOnHTTP(t *testing.T) {
	got := localCookie("__Host-innernet_acct=abc; HttpOnly; Path=/; SameSite=strict; Secure; Max-Age=60")
	if got != "inh_innernet_acct=abc; HttpOnly; Path=/; SameSite=strict; Max-Age=60" {
		t.Fatal(got)
	}
	if siteCookieName("inh_innernet_acct") != "__Host-innernet_acct" || siteCookieName("ins_x") != "__Secure-x" || siteCookieName("t") != "t" {
		t.Fatal("names back")
	}
}
