package main

// The desktop app: the same program, with a small window instead of a terminal.
//
// `innernet-provider app` (or the innernet-app build, opened by a double click) serves a page on
// 127.0.0.1 only, opens it as an app window, and drives the same commands the terminal uses:
// start (the website setup with a passkey), status, pause and resume, the background service,
// the dashboard link and updates. Nothing new happens on the network: the window is a front end.
//
// The page is reached only from this computer, only with a random token that is handed to the
// window once and kept in a same-site cookie, and only under its own host name, so another web
// page cannot drive it. It closes itself a while after its window is closed; the background
// service keeps serving.

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// flavor is "app" in the desktop build (set at build time with -ldflags "-X main.flavor=app"):
// a double click opens the window, and updates fetch the app build.
var flavor = ""

//go:embed appui
var appUI embed.FS

var (
	reANSI       = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	reMachine    = regexp.MustCompile(`Machine code:\s+([A-Z0-9-]{6,})`)
	reOneTime    = regexp.MustCompile(`^\s*Code:\s+(\S+)`)
	reClaimURL   = regexp.MustCompile(`https?://\S+/(claim|setup)\S*`)
	rePayURL     = regexp.MustCompile(`https?://\S+/payout\S*#receiver=\S+`)
	appIdleAfter = 30 * time.Minute // a browser window: the INNERNET pages call no API while you only read
)

type appJob struct {
	Kind    string   `json:"kind"`
	Lines   []string `json:"lines"`
	Code    string   `json:"code,omitempty"`
	URL     string   `json:"url,omitempty"`
	PayURL  string   `json:"pay_url,omitempty"` // the payout contract is made in the wallet: this page does it
	Reach   bool     `json:"reach"`             // the machine asks: test the port again, or connect out instead
	Done    bool     `json:"done"`
	Err     string   `json:"error,omitempty"`
	Started int64    `json:"started"`
	cmd     *exec.Cmd
	in      io.WriteCloser
}

type appServer struct {
	mu        sync.Mutex
	token     string
	host      string
	anyHost   bool   // in a container the page is reached by this machine's address on the network
	container bool   // the container keeps serving by itself: no background service to install
	latest    string // the newest release, checked every few hours: the window offers it
	job       *appJob
	seen      time.Time
	status    *statusView
	statusAt  time.Time
	exe       string
	link      linker
}

func cmdApp(args []string) error {
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	noWindow := fs.Bool("no-window", false, "do not open a window (print the address instead)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runApp("127.0.0.1:"+appPort, *noWindow, false)
}

// runApp serves the window's page. listen 127.0.0.1:0 is the desktop app; another address is the
// container, reached from a browser on the same network with the token printed in its log.
func runApp(listen string, noWindow, container bool) error {
	if url, ok := runningApp(); ok && !container { // one window: a second double click brings back the first
		if !noWindow {
			openAppWindow(url)
		}
		fmt.Println(url)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil && !container {
		ln, err = net.Listen("tcp", "127.0.0.1:0") // the usual port is taken: any port works, sign-in is asked again
	}
	if err != nil {
		return err
	}
	if !container {
		go fixServicePath()
	}
	tb := make([]byte, 24)
	if _, err := rand.Read(tb); err != nil {
		return err
	}
	s := &appServer{token: hex.EncodeToString(tb), host: ln.Addr().String(), seen: time.Now().Add(2 * time.Minute), exe: exe,
		anyHost: container, container: container}
	url := "http://" + s.host + "/?t=" + s.token
	go s.watchUpdates()
	if err := os.MkdirAll(home(), 0o700); err == nil {
		raw, _ := json.Marshal(map[string]any{"url": url, "pid": os.Getpid()})
		_ = os.WriteFile(appLockPath(), raw, 0o600)
	}
	defer os.Remove(appLockPath())
	srv := &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		for range time.Tick(5 * time.Second) {
			s.mu.Lock()
			idle := !s.container && !inShell() && time.Since(s.seen) > appIdleAfter && (s.job == nil || s.job.Done)
			s.mu.Unlock()
			if idle {
				_ = srv.Close()
				return
			}
		}
	}()
	if container {
		_, port, _ := net.SplitHostPort(s.host)
		fmt.Printf("INNERNET machine: open http://<this server's address>:%s/?t=%s in a browser on your network to set it up and manage it.\n", port, s.token)
	} else if noWindow {
		fmt.Println(url)
	} else {
		openAppWindow(url)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func appLockPath() string { return filepath.Join(home(), "app.json") }

// runningApp: the address of an app window server that is already running on this computer.
func runningApp() (string, bool) {
	raw, err := os.ReadFile(appLockPath())
	if err != nil {
		return "", false
	}
	var v struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &v) != nil || !strings.HasPrefix(v.URL, "http://127.0.0.1:") {
		return "", false
	}
	c := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := c.Get(strings.Replace(v.URL, "/?t=", "/api/hello?t=", 1))
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	return v.URL, resp.StatusCode == 200
}

func (s *appServer) routes() http.Handler {
	mux := http.NewServeMux()
	ui, _ := fs.Sub(appUI, "appui")
	files := http.FileServer(http.FS(ui))
	mux.HandleFunc("/api/hello", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/run", s.handleRun)
	mux.HandleFunc("/api/key", s.handleKey)
	mux.HandleFunc("/api/open", s.handleOpen)
	mux.HandleFunc("/api/link", s.handleLink)
	mux.HandleFunc("/api/setup", s.handleSetup)
	mux.HandleFunc("/api/mac", s.handleMac)
	mux.Handle("/machine/", http.StripPrefix("/machine", files))
	site := s.siteProxy()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if t := r.URL.Query().Get("t"); t != "" && r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "t", Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/" { // the window opens on the INNERNET app: sign in or register first
			to := "/registry/send"
			if s.container {
				to = "/machine/"
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
		if s.container { // a server's page shows only the machine
			http.NotFound(w, r)
			return
		}
		site.ServeHTTP(w, r)
	})
	return s.guard(mux)
}

// guard: only this computer, only under the address it listens on, only with the token.
func (s *appServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host && !s.anyHost {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		got := r.URL.Query().Get("t")
		if c, err := r.Cookie("t"); err == nil && got == "" {
			got = c.Value
		}
		// The window's own pages and API need the token. The INNERNET site passed through needs none: it is
		// the public site, its cookies are SameSite=Strict, and some of its calls send no cookies at all.
		own := r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/machine/") || s.container
		if own && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "open this window from the INNERNET app", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("X-App") != "1" {
			http.Error(w, "missing header", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/machine/") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		s.mu.Lock()
		s.seen = time.Now()
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *appServer) handleState(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"version": version, "flavor": flavor, "os": runtime.GOOS, "set_up": alreadySetUp(),
		"site": strings.TrimSuffix(defaultRegistry, "/registry/v1"), "container": s.container}
	s.mu.Lock()
	if s.latest != "" && newer(s.latest, version) {
		out["update"] = map[string]any{"version": strings.TrimPrefix(s.latest, "provider-v"),
			"how": map[bool]string{true: "image", false: map[bool]string{true: "mac", false: "self"}[appBundle() != ""]}[s.container]}
	}
	s.mu.Unlock()
	if c, err := loadConfig(); err == nil {
		out["machine"] = map[string]any{"name": c.Name, "port": c.Port, "network": c.Network, "storage_gib": c.Storage, "relay_gib": c.RelayCap}
		if alreadySetUp() {
			st := s.cachedStatus(c, r.URL.Query().Get("fresh") == "1")
			out["status"] = st
			if st != nil && st.Registry == nil && st.RegError == "not applied yet" {
				out["set_up"], out["unfinished"] = false, true // saved here, never reached the network: finish it
			}
		}
	}
	out["move"] = shouldMove() && !inShell() // the Mac app's window asks itself
	if code, ok := machineCode(); ok {
		out["code"] = code
	}
	s.mu.Lock()
	if s.job != nil {
		j := *s.job
		if len(j.Lines) > 40 {
			j.Lines = j.Lines[len(j.Lines)-40:]
		}
		out["job"] = j
	}
	s.mu.Unlock()
	writeJSON(w, out)
}

func (s *appServer) cachedStatus(c *Config, fresh bool) *statusView {
	s.mu.Lock()
	if s.status != nil && !fresh && time.Since(s.statusAt) < 15*time.Second {
		v := s.status
		s.mu.Unlock()
		return v
	}
	s.mu.Unlock()
	priv, err := loadKey()
	if err != nil {
		return nil
	}
	v := gatherStatus(c, providerID(priv))
	s.mu.Lock()
	s.status, s.statusAt = &v, time.Now()
	s.mu.Unlock()
	return &v
}

// watchUpdates looks for a newer release now and every six hours, so the window can offer it.
func (s *appServer) watchUpdates() {
	if !reVersion.MatchString(version) || os.Getenv("INNERNET_NO_UPDATE_CHECK") == "1" {
		return
	}
	for {
		if t := latestTag(); t != "" {
			s.mu.Lock()
			s.latest = t
			s.mu.Unlock()
		}
		time.Sleep(6 * time.Hour)
	}
}

// The commands a button runs. Each is the terminal command, so the window and the terminal
// always do the same thing.
var appActions = map[string][]string{
	"pause":     {"pause"},
	"resume":    {"resume"},
	"service":   {"service", "install"},
	"unservice": {"service", "uninstall"},
	"update":    {"update"},
}

func (s *appServer) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", http.StatusMethodNotAllowed)
		return
	}
	var d struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&d)
	if d.Action == "cancel" {
		s.mu.Lock()
		if s.job != nil && !s.job.Done && s.job.cmd != nil && s.job.cmd.Process != nil {
			s.job.Err = "Cancelled. Start again whenever you like."
			_ = s.job.cmd.Process.Kill()
		}
		s.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	argv, ok := appActions[d.Action]
	if !ok {
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if d.Action == "update" && flavor == "app" && runtime.GOOS == "darwin" {
		openBrowser(strings.TrimSuffix(defaultRegistry, "/registry/v1") + "/provide/#app")
		writeJSON(w, map[string]any{"ok": true, "text": "The download page is open: replace the app with the new one."})
		return
	}
	s.mu.Lock()
	if s.job != nil && !s.job.Done {
		s.mu.Unlock()
		http.Error(w, "something is still running", http.StatusConflict)
		return
	}
	j := &appJob{Kind: d.Action, Started: time.Now().Unix()}
	s.job = j
	s.status = nil
	s.mu.Unlock()
	if err := s.runJob(j, argv); err != nil {
		s.mu.Lock()
		j.Done, j.Err = true, err.Error()
		s.mu.Unlock()
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *appServer) runJob(j *appJob, argv []string) error {
	cmd := exec.Command(s.exe, argv...)
	cmd.Env = append(os.Environ(), "INNERNET_PLAIN=1", "NO_COLOR=1", "INNERNET_NO_FIREWALL=1", "INNERNET_FROM_APP=1")
	hideConsole(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	j.cmd, j.in = cmd, in
	s.mu.Unlock()
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			line := strings.TrimRight(reANSI.ReplaceAllString(sc.Text(), ""), " \r")
			s.mu.Lock()
			if strings.TrimSpace(line) != "" {
				j.Lines = append(j.Lines, line)
				if len(j.Lines) > 400 {
					j.Lines = j.Lines[len(j.Lines)-400:]
				}
			}
			if m := reMachine.FindStringSubmatch(line); m != nil {
				j.Code = m[1]
			} else if m := reOneTime.FindStringSubmatch(line); m != nil && j.Code == "" {
				j.Code = m[1]
			}
			if m := reClaimURL.FindString(line); m != "" && j.URL == "" {
				j.URL = strings.TrimRight(m, ".,:")
			}
			if m := rePayURL.FindString(line); m != "" && j.PayURL == "" {
				j.PayURL = m
				go openAppWindow(m)
			}
			if strings.Contains(line, "Payout contract:") {
				j.PayURL = ""
			}
			if strings.Contains(line, "Clients cannot reach port") {
				j.Reach = true
			}
			if strings.Contains(line, "Signed in on the website") {
				j.Reach = false
			}
			if j.Kind == "dashboard" {
				if m := regexp.MustCompile(`https://\S+`).FindString(line); m != "" {
					openBrowser(m)
				}
			}
			s.mu.Unlock()
		}
		err := cmd.Wait()
		s.mu.Lock()
		j.Done = true
		if err != nil && j.Err == "" {
			j.Err = lastLine(j.Lines, err.Error())
		}
		s.status = nil
		s.mu.Unlock()
	}()
	return nil
}

func lastLine(lines []string, def string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return strings.TrimPrefix(l, "error: ")
		}
	}
	return def
}

// handleKey answers the setup's two questions about reaching this machine: test the port again (r)
// or connect out through a relay or the HTTPS tunnel (o).
func (s *appServer) handleKey(w http.ResponseWriter, r *http.Request) {
	var d struct {
		K string `json:"k"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&d)
	if d.K != "r" && d.K != "o" {
		http.Error(w, "r or o", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job == nil || s.job.Done || s.job.in == nil {
		http.Error(w, "nothing is waiting", http.StatusConflict)
		return
	}
	_, _ = io.WriteString(s.job.in, d.K+"\n")
	s.job.Reach = false
	writeJSON(w, map[string]any{"ok": true})
}

func (s *appServer) handleOpen(w http.ResponseWriter, r *http.Request) {
	var d struct {
		What string `json:"what"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&d)
	site := strings.TrimSuffix(defaultRegistry, "/registry/v1")
	reg := strings.TrimSuffix(appRegistry(), "/v1")
	target := map[string]string{"account": reg + "/send#account", "terms": reg + "/terms", "help": site + "/provide/"}[d.What]
	s.mu.Lock()
	if d.What == "pay" && s.job != nil && s.job.PayURL != "" {
		target = s.job.PayURL
	}
	s.mu.Unlock()
	if target == "" {
		http.Error(w, "unknown page", http.StatusBadRequest)
		return
	}
	if d.What == "help" {
		openBrowser(target)
	} else {
		openAppWindow(target)
	}
	writeJSON(w, map[string]any{"ok": true, "url": target})
}

// openAppWindow opens the page in its own window, without the browser's address bar, when a
// Chromium browser (Edge, Chrome, Brave, Chromium) is there; otherwise as a normal browser tab.
// inShell: the Mac app's own window (pack/mac/INNERNET.swift) shows the pages and decides when to stop.
func inShell() bool { return os.Getenv("INNERNET_SHELL") == "1" }

func openAppWindow(url string) {
	if os.Getenv("INNERNET_APP_BROWSER") == "none" {
		return
	}
	if inShell() { // another page (the payout contract, the terms): the person's own browser, with their wallet
		openBrowser(url)
		return
	}
	flags := []string{"--app=" + url, "--window-size=560,820", "--no-first-run"}
	switch runtime.GOOS {
	case "windows":
		pf, pf86, local := os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")
		for _, p := range []string{
			filepath.Join(pf86, `Microsoft\Edge\Application\msedge.exe`), filepath.Join(pf, `Microsoft\Edge\Application\msedge.exe`),
			filepath.Join(pf, `Google\Chrome\Application\chrome.exe`), filepath.Join(pf86, `Google\Chrome\Application\chrome.exe`),
			filepath.Join(local, `Google\Chrome\Application\chrome.exe`), filepath.Join(pf, `BraveSoftware\Brave-Browser\Application\brave.exe`),
		} {
			if fileExists(p) {
				if exec.Command(p, flags...).Start() == nil {
					return
				}
			}
		}
	case "darwin":
		for _, p := range []string{"/Applications/Google Chrome.app", "/Applications/Microsoft Edge.app", "/Applications/Brave Browser.app", "/Applications/Chromium.app"} {
			if fileExists(p) {
				if exec.Command("open", append([]string{"-na", p, "--args"}, flags...)...).Start() == nil {
					return
				}
			}
		}
	default:
		if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
			for _, b := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
				if p, err := exec.LookPath(b); err == nil {
					if exec.Command(p, flags...).Start() == nil {
						return
					}
				}
			}
		}
	}
	openBrowser(url)
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}
