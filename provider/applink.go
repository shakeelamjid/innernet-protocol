package main

// Linking this machine to an INNERNET account from the app: one click.
//
// The machine signs a request with its own key (the same REG-1-CONNECT record as setup). The registry
// answers with a short code and a page; the app opens that page in its window, where the person is
// signed in to their account and presses Link. The app polls until the registry says linked.
// Unlink is one signed request from the machine, or a button under Your machines in the account.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

type linkView struct {
	Linked   bool   `json:"linked"`
	Account  string `json:"account,omitempty"`
	Display  string `json:"display,omitempty"`
	LinkedAt int64  `json:"linked_at,omitempty"`
	OldGroup bool   `json:"old_group,omitempty"`
	Waiting  bool   `json:"waiting,omitempty"`
	URL      string `json:"url,omitempty"`
	Expires  int64  `json:"expires_at,omitempty"`
	Error    string `json:"error,omitempty"`
	Checked  int64  `json:"checked_at,omitempty"`
	Code     string `json:"code,omitempty"` // only in the answer to "code": the window adds the machine itself
}

type linker struct {
	mu   sync.Mutex
	view linkView
	poll string
	at   time.Time
	gen  int
}

func appRegistry() string {
	reg := strings.TrimRight(orDefault(os.Getenv("INNERNET_REGISTRY"), defaultRegistry), "/")
	if c, err := loadConfig(); err == nil && c.Registry != "" {
		reg = strings.TrimRight(c.Registry, "/")
	}
	return reg
}

// linkFacts are what the signed request says about this machine: enough to show it on the confirm page.
func linkFacts() *facts {
	f := &facts{OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version, Port: 9443}
	f.Name = suggestedName()
	if c, err := loadConfig(); err == nil && c.Name != "" {
		f.Name, f.Port = c.Name, c.Port
	}
	return f
}

// machinePost sends a request signed by this machine's key and decodes the answer.
func machinePost(path string, out any) error {
	priv, err := loadKey()
	if err != nil {
		return errors.New("this machine has no identity yet: set it up first")
	}
	rec, err := connectRecord(priv, linkFacts(), time.Now().Unix(), "")
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(rec)
	req, _ := http.NewRequest("POST", appRegistry()+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	return doJSON(req, out)
}

func doJSON(req *http.Request, out any) error {
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach INNERNET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != 200 {
		var e struct {
			Detail any `json:"detail"`
		}
		if json.Unmarshal(body, &e) == nil && e.Detail != nil {
			return fmt.Errorf("%v", e.Detail)
		}
		return fmt.Errorf("INNERNET answered %s", resp.Status)
	}
	return json.Unmarshal(body, out)
}

// state asks the registry, at most once a minute unless fresh.
func (l *linker) state(fresh bool) linkView {
	l.mu.Lock()
	if !fresh && (l.view.Waiting || time.Since(l.at) < time.Minute) && !l.at.IsZero() {
		v := l.view
		l.mu.Unlock()
		return v
	}
	l.mu.Unlock()
	var v linkView
	err := machinePost("/machines/state", &v)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.view.Waiting { // a link request started meanwhile: keep it
		return l.view
	}
	if err != nil {
		l.view.Error = err.Error()
	} else {
		l.view = v
	}
	l.view.Checked = time.Now().Unix()
	l.at = time.Now()
	return l.view
}

// start asks to link, opens the confirm page and watches for the answer.
func (l *linker) start(open func(string)) (linkView, error) {
	var a struct {
		Code    string `json:"code"`
		Poll    string `json:"poll"`
		URL     string `json:"url"`
		Expires int64  `json:"expires_at"`
		linkView
	}
	if err := machinePost("/machines/link", &a); err != nil {
		return linkView{}, err
	}
	l.mu.Lock()
	l.gen++
	gen := l.gen
	l.poll = a.Poll
	l.view = a.linkView
	l.view.Waiting, l.view.URL, l.view.Expires, l.view.Error = true, a.URL, a.Expires, ""
	v := l.view
	v.Code = a.Code
	l.mu.Unlock()
	open(a.URL)
	go l.watch(gen, a.Poll, a.Expires)
	return v, nil
}

func (l *linker) watch(gen int, poll string, expires int64) {
	for time.Now().Unix() < expires+5 {
		time.Sleep(2 * time.Second)
		l.mu.Lock()
		stale := l.gen != gen
		l.mu.Unlock()
		if stale {
			return
		}
		req, _ := http.NewRequest("GET", appRegistry()+"/machines/link/status", nil)
		req.Header.Set("X-Poll-Token", poll)
		var s struct {
			Status string `json:"status"`
			linkView
		}
		if err := doJSON(req, &s); err != nil {
			continue
		}
		if s.Status == "waiting" {
			continue
		}
		l.mu.Lock()
		if l.gen == gen {
			l.view = s.linkView
			l.view.Checked, l.at = time.Now().Unix(), time.Now()
			if s.Status != "linked" {
				l.view.Error = map[string]string{"expired": "The link request expired. Press Link again.",
					"superseded": "A newer link request replaced this one."}[s.Status]
			}
		}
		l.mu.Unlock()
		return
	}
	l.cancel(gen)
}

func (l *linker) cancel(gen int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if gen == 0 || l.gen == gen {
		l.gen++
		l.view.Waiting, l.view.URL = false, ""
		l.at = time.Time{}
	}
}

func (l *linker) unlink() (linkView, error) {
	var v linkView
	if err := machinePost("/machines/unlink", &v); err != nil {
		return linkView{}, err
	}
	l.mu.Lock()
	l.gen++
	l.view, l.at = v, time.Now()
	l.view.Checked = time.Now().Unix()
	l.mu.Unlock()
	return v, nil
}

// suggestedName is this computer's name in the form a listing accepts.
func suggestedName() string {
	h, _ := os.Hostname()
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(h, ".local"), ".lan"))
	out := []rune{}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			out = append(out, r)
		case r == ' ':
			out = append(out, '-')
		}
	}
	if len(out) == 0 {
		return "my-machine"
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return string(out)
}

func (s *appServer) handleLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		if _, err := loadKey(); err != nil { // a new machine: its key is made on the first sign-in
			if _, err := newKey(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	if r.Method == "GET" {
		if _, err := loadKey(); err != nil {
			writeJSON(w, linkView{})
			return
		}
		writeJSON(w, s.link.state(r.URL.Query().Get("fresh") == "1"))
		return
	}
	var d struct {
		Do string `json:"do"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&d)
	var v linkView
	var err error
	switch d.Do {
	case "link":
		v, err = s.link.start(openAppWindow)
	case "code": // the window is signed in to the account: it adds the machine with this code itself
		v, err = s.link.start(func(string) {})
	case "unlink":
		v, err = s.link.unlink()
	case "cancel":
		s.link.cancel(0)
		v = s.link.state(true)
	case "reopen":
		v = s.link.state(false)
		if v.Waiting && v.URL != "" {
			openAppWindow(v.URL)
		}
	default:
		http.Error(w, "link, unlink, cancel or reopen", http.StatusBadRequest)
		return
	}
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, v)
}

// signInTerminal is the same sign-in for the terminal and servers: it prints a link and a code,
// opens the browser when it can, and waits until the person presses Add this machine.
func signInTerminal(noOpen bool) (linkView, error) {
	var l linker
	v := l.state(true)
	if v.Error != "" {
		return v, errors.New(v.Error)
	}
	if v.Linked {
		return v, nil
	}
	v, err := l.start(func(u string) {
		code := u[strings.LastIndex(u, "=")+1:]
		fmt.Println()
		fmt.Println("  Sign in to your INNERNET account and press " + bold("Add this machine") + ":")
		fmt.Println("    " + bold(u))
		fmt.Println(dim("  On another device? Open the link there. Code: " + code + ". No account yet? Create one on that page."))
		if !noOpen {
			openBrowser(u)
		}
		fmt.Println(dim("  Waiting for you to press Add this machine (15 minutes)…"))
	})
	if err != nil {
		return v, err
	}
	for {
		time.Sleep(time.Second)
		l.mu.Lock()
		cur := l.view
		l.mu.Unlock()
		if !cur.Waiting {
			if cur.Linked {
				return cur, nil
			}
			return cur, errors.New(orDefault(cur.Error, "not added; run the command again"))
		}
	}
}

// cmdSignIn: innernet-provider signin — put this machine in your INNERNET account.
func cmdSignIn(args []string) error {
	noOpen := len(args) > 0 && args[0] == "--no-browser"
	v, err := signInTerminal(noOpen)
	if err != nil {
		return err
	}
	fmt.Println("  " + green(markOK) + " This machine is in " + bold(v.Account) + ". See it under Your machines in your account.")
	return nil
}

// cmdSignOut: innernet-provider signout — take this machine out of its account; it keeps running.
func cmdSignOut(args []string) error {
	var l linker
	v, err := l.unlink()
	if err != nil {
		return err
	}
	if !v.Linked {
		fmt.Println("  " + green(markOK) + " This machine is not in any account now. It keeps running. Add it again: innernet-provider signin")
	}
	return nil
}

// handleSetup is the native setup: the window's form, then the terminal setup without questions.
// The machine must be in an account first: the account is who owns it.
func (s *appServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		out := map[string]any{"name": suggestedName(), "storage_gib": 50, "relay_gib": 100, "network": "base"}
		if free := freeDiskGiB(home()); free > 1 {
			out["storage_free_gib"] = free
			out["storage_gib"] = min(200, free/2)
		}
		// The networks the registry takes payments on: real USDC on Base when it is open, else the test network.
		var cfg struct {
			Networks []struct {
				CAIP2   string  `json:"caip2"`
				Mainnet bool    `json:"mainnet"`
				Factory *string `json:"factory"`
			} `json:"networks"`
		}
		nets := []string{}
		if req, err := http.NewRequest("GET", appRegistry()+"/config", nil); err == nil && doJSON(req, &cfg) == nil {
			for _, n := range cfg.Networks {
				if n.Factory == nil || *n.Factory == "" {
					continue
				}
				for name, caip := range networks {
					if caip == n.CAIP2 {
						nets = append(nets, name)
					}
				}
			}
		}
		out["networks"] = nets
		if len(nets) > 0 && !contains(nets, "base") {
			out["network"] = nets[0]
		}
		if c, err := loadConfig(); err == nil {
			out["name"], out["storage_gib"], out["relay_gib"], out["network"] = orDefault(c.Name, suggestedName()), c.Storage, c.RelayCap, orDefault(c.Network, "base")
			out["wallet"] = c.Wallet
		}
		writeJSON(w, out)
		return
	}
	var d struct {
		Name    string `json:"name"`
		Storage int    `json:"storage_gib"`
		Relay   int    `json:"relay_gib"`
		Wallet  string `json:"wallet"`
		Network string `json:"network"`
		Terms   bool   `json:"terms"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&d)
	bad := func(msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	d.Name, d.Wallet = strings.TrimSpace(strings.ToLower(d.Name)), strings.TrimSpace(d.Wallet)
	switch {
	case !reName.MatchString(d.Name):
		bad("Name: 1 to 64 lowercase letters, digits, dots, dashes or underscores.")
		return
	case d.Storage < 0 || d.Storage > 100000 || d.Relay < 0 || d.Relay > 1000000:
		bad("Storage and bandwidth: whole numbers of GB.")
		return
	case d.Storage == 0 && d.Relay == 0:
		bad("Share some storage or some bandwidth.")
		return
	case !reEVM.MatchString(d.Wallet):
		bad("Wallet: 0x followed by 40 letters and digits. Copy it from your wallet app.")
		return
	case !d.Terms:
		bad("Agree to the provider terms first.")
		return
	}
	if _, ok := networks[d.Network]; !ok {
		d.Network = "base"
	}
	if v := s.link.state(true); !v.Linked {
		bad("Sign in to your INNERNET account first.")
		return
	}
	c := &Config{Version: "1", Port: 9443, CPUs: 1, MemMiB: 512, Prices: defaultPrices()}
	if old, err := loadConfig(); err == nil {
		c = old
	}
	if c.Wallet != "" && !strings.EqualFold(c.Wallet, d.Wallet) {
		c.Payout = "" // a new wallet: find or make its payout contract
	}
	c.Name, c.Storage, c.RelayCap, c.Network, c.Registry, c.Wallet = d.Name, d.Storage, d.Relay, d.Network, appRegistry(), d.Wallet
	if c.Prices == nil {
		c.Prices = defaultPrices()
	}
	if err := saveConfig(c); err != nil {
		bad(err.Error())
		return
	}
	argv := []string{"start", "--mode", "terminal", "--yes", "--service", "--no-browser", "--network", d.Network, "--wallet", d.Wallet}
	if alreadySetUp() {
		argv = append(argv, "--again")
	}
	s.mu.Lock()
	if s.job != nil && !s.job.Done {
		s.mu.Unlock()
		http.Error(w, "something is still running", http.StatusConflict)
		return
	}
	j := &appJob{Kind: "setup", Started: time.Now().Unix()}
	s.job, s.status = j, nil
	s.mu.Unlock()
	if err := s.runJob(j, argv); err != nil {
		s.mu.Lock()
		j.Done, j.Err = true, err.Error()
		s.mu.Unlock()
	}
	writeJSON(w, map[string]any{"ok": true})
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
