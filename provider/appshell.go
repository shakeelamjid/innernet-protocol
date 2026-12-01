package main

// The desktop app's window is the whole INNERNET app: the website (sign in or register, Send, Sell,
// Seek, Your sends, Company, Account, Your machines) is served through this program on 127.0.0.1, so
// it shares one origin with the This machine page. One sign-in covers both, and adding this machine
// to the account is one click. Only the INNERNET site is reachable through it.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// appPort is fixed so the window's origin stays the same between launches: the site keeps its
// sign-in and this device's sending keys in browser storage, which belongs to one origin.
const appPort = "47827"

// siteBase is the INNERNET website the window shows (the registry lives under /registry on it).
func siteBase() string {
	if v := os.Getenv("INNERNET_SITE"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimSuffix(strings.TrimSuffix(appRegistry(), "/v1"), "/registry")
}

func (s *appServer) siteProxy() http.Handler {
	up, err := url.Parse(siteBase())
	if err != nil {
		return http.NotFoundHandler()
	}
	local := "http://" + s.host
	p := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(up)
			r.Out.Host = up.Host
			// The site checks that browser calls come from its own origin; to it, this window is the site.
			if o := r.In.Header.Get("Origin"); o == local {
				r.Out.Header.Set("Origin", up.Scheme+"://"+up.Host)
			}
			if ref := r.In.Header.Get("Referer"); strings.HasPrefix(ref, local) {
				r.Out.Header.Set("Referer", up.Scheme+"://"+up.Host+strings.TrimPrefix(ref, local))
			}
			// The window's own token never leaves this computer.
			var keep []string
			for _, c := range r.In.Cookies() {
				if c.Name != "t" {
					keep = append(keep, siteCookieName(c.Name)+"="+c.Value)
				}
			}
			r.Out.Header.Del("Cookie")
			if len(keep) > 0 {
				r.Out.Header.Set("Cookie", strings.Join(keep, "; "))
			}
			r.Out.Header.Del("X-Forwarded-For")
		},
		ModifyResponse: func(resp *http.Response) error {
			h := resp.Header
			if loc := h.Get("Location"); strings.HasPrefix(loc, up.Scheme+"://"+up.Host) {
				h.Set("Location", local+strings.TrimPrefix(loc, up.Scheme+"://"+up.Host))
			}
			h.Del("Strict-Transport-Security")
			// Cookies the site marks Secure (and names __Host-) are kept by Chromium on http://127.0.0.1 but not by
			// every engine (Safari's WebKit drops them): here they become plain cookies of 127.0.0.1, renamed back
			// on the way out. They stay HttpOnly and SameSite=Strict.
			if sc := h.Values("Set-Cookie"); len(sc) > 0 {
				h.Del("Set-Cookie")
				for _, v := range sc {
					h.Add("Set-Cookie", localCookie(v))
				}
			}
			if csp := h.Get("Content-Security-Policy"); csp != "" {
				h.Set("Content-Security-Policy", strings.ReplaceAll(csp, "upgrade-insecure-requests", ""))
			}
			// http://127.0.0.1 keeps cookies marked Secure in Chromium browsers; nothing else to change.
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><title>INNERNET</title><body style="font:16px system-ui;background:#000;color:#ddd;padding:48px">`+
				`<h1 style="font-weight:400">No connection to INNERNET</h1><p>Check the internet connection of this computer, then <a style="color:#fff" href="">try again</a>.</p>`+
				`<p><a style="color:#fff" href="/machine/">This machine</a> works without it.</p>`)
		},
		FlushInterval: 100 * time.Millisecond,
	}
	return p
}

// ---- macOS: live in Applications, update in place --------------------------------------------------

// appBundle is the .app this program runs from on macOS ("" elsewhere, or for the bare program).
func appBundle() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	i := strings.Index(exe, ".app/Contents/MacOS/")
	if i < 0 {
		return ""
	}
	return exe[:i+4]
}

const applicationsApp = "/Applications/INNERNET.app"

// shouldMove: the app runs from Downloads (or anywhere but Applications), so it should be moved.
func shouldMove() bool {
	b := appBundle()
	return b != "" && b != applicationsApp && !strings.HasPrefix(b, "/Applications/")
}

// moveToApplications puts this bundle at /Applications/INNERNET.app (replacing an older copy there),
// then opens it from there; the caller exits.
func moveToApplications() error {
	b := appBundle()
	if b == "" {
		return errors.New("this is not the Mac app")
	}
	if err := replaceBundle(applicationsApp, func(dst string) error { return exec.Command("/usr/bin/ditto", b, dst).Run() }); err != nil {
		return err
	}
	_ = exec.Command("/usr/bin/xattr", "-dr", "com.apple.quarantine", applicationsApp).Run()
	_ = os.RemoveAll(b) // the copy in Downloads; if it cannot go, it stays and does nothing
	return nil
}

// replaceBundle builds the new bundle next to the target, then swaps it in; the old one is removed.
func replaceBundle(target string, build func(dst string) error) error {
	tmp := target + ".new"
	_ = os.RemoveAll(tmp)
	if err := build(tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("cannot write to %s: %v", filepath.Dir(target), err)
	}
	old := target + ".old"
	_ = os.RemoveAll(old)
	if fileExists(target) {
		if err := os.Rename(target, old); err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Rename(old, target)
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

// macZipName is the release file of the Mac app (Universal: Apple silicon and Intel).
func macZipName() string { return "INNERNET-macOS.zip" }

// updateMacApp downloads the newest Mac app, checks it against SHA256SUMS and replaces this bundle
// with it (same name, same place: no "INNERNET 2"). The caller reopens the app.
func updateMacApp(tag string) (string, error) {
	b := appBundle()
	if b == "" {
		return "", errors.New("this is not the Mac app")
	}
	base := releaseURL
	sums, err := fetch(base+tag+"/SHA256SUMS", 16<<10)
	if err != nil {
		base = releaseFallback
		if sums, err = fetch(base+tag+"/SHA256SUMS", 16<<10); err != nil {
			return "", fmt.Errorf("release %s is not ready yet", tag)
		}
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == macZipName() {
			want = strings.ToLower(f[0])
		}
	}
	if len(want) != 64 {
		return "", fmt.Errorf("release %s has no %s", tag, macZipName())
	}
	raw, err := fetch(base+tag+"/"+macZipName(), 128<<20)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != want {
		return "", errors.New("download does not match SHA256SUMS; nothing was changed")
	}
	work, err := os.MkdirTemp("", "innernet-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	zpath := filepath.Join(work, "app.zip")
	if err := os.WriteFile(zpath, raw, 0o600); err != nil {
		return "", err
	}
	if _, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); err != nil {
		return "", errors.New("the download is not a zip file")
	}
	out := filepath.Join(work, "x")
	if err := exec.Command("/usr/bin/ditto", "-x", "-k", zpath, out).Run(); err != nil {
		return "", err
	}
	src := filepath.Join(out, "INNERNET.app")
	if !fileExists(src) {
		return "", errors.New("the download has no INNERNET.app")
	}
	target := b
	if shouldMove() {
		target = applicationsApp
	}
	if err := replaceBundle(target, func(dst string) error { return exec.Command("/usr/bin/ditto", src, dst).Run() }); err != nil {
		return "", err
	}
	if target != b {
		_ = os.RemoveAll(b)
	}
	return target, nil
}

// reopenAndExit starts the app at path once this one has gone (the window server is single-instance).
func reopenAndExit(path string) {
	_ = os.Remove(appLockPath())
	_ = exec.Command("/bin/sh", "-c", `sleep 2; /usr/bin/open "$0"`, path).Start()
	go func() { time.Sleep(300 * time.Millisecond); os.Exit(0) }()
}

func (s *appServer) handleMac(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Do string `json:"do"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&d)
	fail := func(err error) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	}
	switch d.Do {
	case "move":
		if err := moveToApplications(); err != nil {
			fail(err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "path": applicationsApp})
		reopenAndExit(applicationsApp)
	case "update":
		tag := latestTag()
		if tag == "" || !newer(tag, version) {
			writeJSON(w, map[string]any{"ok": true, "text": "This is the newest version."})
			return
		}
		path, err := updateMacApp(tag)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "text": "Updated to " + strings.TrimPrefix(tag, "provider-v") + ". Reopening…"})
		reopenAndExit(path)
	default:
		http.Error(w, "move or update", http.StatusBadRequest)
	}
}

// fixServicePath: after the app moved or updated, the background service may still point at the
// old place; install it again from here (macOS only, and only when it is installed).
func fixServicePath() {
	if runtime.GOOS != "darwin" || appBundle() == "" {
		return
	}
	raw, err := os.ReadFile(plistPath())
	if err != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	if strings.Contains(string(raw), exe) {
		return
	}
	cmd := exec.Command(exe, "service", "install")
	cmd.Env = append(os.Environ(), "INNERNET_PLAIN=1", "NO_COLOR=1", "INNERNET_FROM_APP=1")
	hideConsole(cmd)
	_ = cmd.Run()
}

const hostPrefix, securePrefix, localHost, localSecure = "__Host-", "__Secure-", "inh_", "ins_"

// localCookie turns the site's Set-Cookie into one this window keeps on http://127.0.0.1.
func localCookie(v string) string {
	parts := strings.Split(v, ";")
	name := strings.TrimSpace(parts[0])
	switch {
	case strings.HasPrefix(name, hostPrefix):
		name = localHost + strings.TrimPrefix(name, hostPrefix)
	case strings.HasPrefix(name, securePrefix):
		name = localSecure + strings.TrimPrefix(name, securePrefix)
	}
	out := []string{name}
	for _, p := range parts[1:] {
		if strings.EqualFold(strings.TrimSpace(p), "secure") {
			continue
		}
		out = append(out, strings.TrimSpace(p))
	}
	return strings.Join(out, "; ")
}

// siteCookieName gives a cookie kept by the window its name on the site again.
func siteCookieName(n string) string {
	switch {
	case strings.HasPrefix(n, localHost):
		return hostPrefix + strings.TrimPrefix(n, localHost)
	case strings.HasPrefix(n, localSecure):
		return securePrefix + strings.TrimPrefix(n, localSecure)
	}
	return n
}
