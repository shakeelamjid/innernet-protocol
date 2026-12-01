package main

// Commands the owner's INNERNET account gives a running machine from the browser. Each is signed by the account's
// machine key, and this machine checks that signature against the key it saw when it was added (owner.json).
// The registry only passes the command on; it cannot make one.

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const controlDomain = "INNERnet/REG-1/machine-control\x00"

type controlCmd struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

type controlPayload struct {
	Version  string `json:"version"`
	Provider string `json:"provider"`
	Action   string `json:"action"`
	Account  string `json:"account"`
	OwnerKey string `json:"owner_key"`
	Nonce    string `json:"nonce"`
	Issued   int64  `json:"issued_at"`
}

// checkControl returns the command when the owner's account signed it for this machine and it was not used yet.
func checkControl(raw json.RawMessage, pid string) (*controlPayload, error) {
	var c controlCmd
	if err := json.Unmarshal(raw, &c); err != nil || len(c.Payload) == 0 {
		return nil, errors.New("malformed command")
	}
	var p controlPayload
	if err := json.NewDecoder(bytes.NewReader(c.Payload)).Decode(&p); err != nil {
		return nil, errors.New("malformed command")
	}
	if p.Version != "REG-1-CONTROL" || p.Provider != pid {
		return nil, errors.New("command for another machine")
	}
	// Machines added before v0.9.0 kept no account key yet: they take the command from the account the registry
	// lists them in, unless a passkey was their owner (then the INNERNET command must be run on them once).
	if own := loadOwnerKey(); own != nil && own.Key != p.OwnerKey {
		return nil, errors.New("command not from the account this machine belongs to")
	} else if own == nil && len(loadTrustedPasskeys()) > 0 {
		return nil, errors.New("this machine was set up with a passkey; run the INNERNET command on it once")
	}
	canon, err := canonicalRaw(c.Payload)
	if err != nil {
		return nil, err
	}
	if err := edVerify(p.OwnerKey, c.Signature, append([]byte(controlDomain), canon...)); err != nil {
		return nil, err
	}
	if usedSetupNonce(p.Nonce) {
		return nil, errors.New("command already done")
	}
	return &p, nil
}

// runControl does what the owner asked. remove: INNERNET leaves this machine completely. It does not return.
func runControl(p *controlPayload) {
	rememberSetupNonce(p.Nonce)
	switch p.Action {
	case "remove":
		log.Printf("removed from %s in the browser: deleting this machine's key, settings and stored pieces, and the background service", p.Account)
		wipeProvider()
		removeOwnService() // stops this process on the way
		os.Exit(0)
	default:
		log.Printf("unknown command %q from the account; ignored", p.Action)
	}
}

// wipeProvider deletes everything INNERNET keeps on this machine: key, settings, stored pieces, key backups.
func wipeProvider() {
	dir := home()
	_ = os.RemoveAll(dir)
	if matches, err := filepath.Glob(filepath.Join(filepath.Dir(dir), "provider-backup*.json")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	_ = os.Remove(filepath.Dir(dir)) // ~/.innernet, when nothing else is in it
}

// removeOwnService takes the background service away from inside it: first so it will not start again,
// then stop (which ends this process).
func removeOwnService() {
	s, err := currentSpec()
	if err != nil {
		return
	}
	switch runtime.GOOS {
	case "linux":
		_, _ = systemctl(s, "disable", serviceName)
		_ = os.Remove(unitPath(s))
		_, _ = systemctl(s, "daemon-reload")
		_, _ = systemctl(s, "stop", serviceName)
	case "darwin":
		_ = os.Remove(plistPath())
		_, _ = run("launchctl", "bootout", "gui/"+strconv.Itoa(os.Getuid())+"/"+launchdLabel)
	case "windows":
		if out, err := run("schtasks", "/Delete", "/TN", winTask, "/F"); err != nil && !strings.Contains(out, "cannot find") {
			log.Printf("removing the scheduled task: %v %s", err, out)
		}
		_, _ = run("schtasks", "/End", "/TN", winTask)
	}
}
