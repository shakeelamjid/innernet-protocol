package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// An account setup: signed by the account's machine key, which the machine keeps when it is added (terminal open)
// and requires from then on.
func accountSetup(t *testing.T, priv ed25519.PrivateKey, acct ed25519.PrivateKey, name, nonce string) *setupStatus {
	t.Helper()
	pub := hex.EncodeToString(acct.Public().(ed25519.PublicKey))
	setup := map[string]any{"version": "REG-1-SETUP", "provider": providerID(priv), "service": true, "account": name,
		"owner_key": pub, "nonce": nonce, "issued_at": time.Now().Unix(),
		"offer": map[string]any{"name": "box", "storage_gib": 10, "network": "eip155:84532", "payout": "0x" + strings.Repeat("ab", 20)}}
	raw, _ := json.Marshal(setup)
	canon, err := canonicalRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(acct, append([]byte(setupDomain), canon...))
	return &setupStatus{Status: "submitted", Setup: raw, Auth: &passkeyAuth{Kind: "account", Account: name, Key: pub, Sig: hex.EncodeToString(sig)}}
}

func TestAccountSetupIsCheckedOnTheMachine(t *testing.T) {
	t.Setenv("INNERNET_HOME", t.TempDir())
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, asma, _ := ed25519.GenerateKey(rand.Reader)
	_, bilal, _ := ed25519.GenerateKey(rand.Reader)

	// The person is at the machine (terminal open): the account's key is kept.
	ws, err := verifySetup(accountSetup(t, priv, asma, "@asma", strings.Repeat("01", 16)), priv, nil, true)
	if err != nil || ws.Account != "@asma" {
		t.Fatalf("first setup: %v %+v", err, ws)
	}
	if o := loadOwnerKey(); o == nil || o.Account != "@asma" {
		t.Fatalf("owner not kept: %+v", o)
	}
	rememberSetupNonce(ws.Nonce)

	// From the browser later (no terminal): the same account works, another does not.
	if _, err := verifySetup(accountSetup(t, priv, asma, "@asma", strings.Repeat("02", 16)), priv, nil, false); err != nil {
		t.Fatalf("change from the same account: %v", err)
	}
	if _, err := verifySetup(accountSetup(t, priv, bilal, "@bilal", strings.Repeat("03", 16)), priv, nil, false); err == nil ||
		!strings.Contains(err.Error(), "belongs to @asma") {
		t.Fatalf("another account must be refused: %v", err)
	}
	// A setup altered after signing, or a replay, is refused.
	st := accountSetup(t, priv, asma, "@asma", strings.Repeat("04", 16))
	st.Setup = json.RawMessage(strings.Replace(string(st.Setup), `"storage_gib":10`, `"storage_gib":99`, 1))
	if _, err := verifySetup(st, priv, nil, false); err == nil {
		t.Fatal("an altered setup must be refused")
	}
	if _, err := verifySetup(accountSetup(t, priv, asma, "@asma", strings.Repeat("01", 16)), priv, nil, false); err == nil {
		t.Fatal("a used setup must be refused")
	}
	// At the machine again, it can be given to another account.
	if _, err := verifySetup(accountSetup(t, priv, bilal, "@bilal", strings.Repeat("05", 16)), priv, nil, true); err != nil {
		t.Fatalf("moving with the terminal open: %v", err)
	}
	if o := loadOwnerKey(); o.Account != "@bilal" {
		t.Fatalf("owner now @bilal, got %+v", o)
	}
}

func controlFor(t *testing.T, pid string, acct ed25519.PrivateKey, action, nonce string) json.RawMessage {
	t.Helper()
	pl := map[string]any{"version": "REG-1-CONTROL", "provider": pid, "action": action, "account": "@asma",
		"owner_key": hex.EncodeToString(acct.Public().(ed25519.PublicKey)), "nonce": nonce, "issued_at": time.Now().Unix()}
	raw, _ := json.Marshal(pl)
	canon, _ := canonicalRaw(raw)
	out, _ := json.Marshal(map[string]any{"payload": json.RawMessage(raw),
		"signature": hex.EncodeToString(ed25519.Sign(acct, append([]byte(controlDomain), canon...)))})
	return out
}

func TestRemoveCommandOnlyFromTheOwnerAccount(t *testing.T) {
	t.Setenv("INNERNET_HOME", t.TempDir())
	_ = ensureHome()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, asma, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pid := providerID(priv)
	_ = trustPasskey("cred", "cose")
	if _, err := checkControl(controlFor(t, pid, asma, "remove", strings.Repeat("aa", 16)), pid); err == nil {
		t.Fatal("a passkey machine with no account key: nothing may be removed")
	}
	_ = os.Remove(trustedPasskeysPath())
	if _, err := checkControl(controlFor(t, pid, asma, "remove", strings.Repeat("aa", 16)), pid); err != nil {
		t.Fatalf("a machine from before v0.9.0 takes its account's command: %v", err)
	}
	if err := saveOwnerKey("@asma", hex.EncodeToString(asma.Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
	if _, err := checkControl(controlFor(t, pid, other, "remove", strings.Repeat("aa", 16)), pid); err == nil {
		t.Fatal("another account's command must be refused")
	}
	if _, err := checkControl(controlFor(t, strings.Repeat("0", 64), asma, "remove", strings.Repeat("aa", 16)), pid); err == nil {
		t.Fatal("a command for another machine must be refused")
	}
	bad := controlFor(t, pid, asma, "remove", strings.Repeat("aa", 16))
	bad = json.RawMessage(strings.Replace(string(bad), `"remove"`, `"pause"`, 1))
	if _, err := checkControl(bad, pid); err == nil {
		t.Fatal("an altered command must be refused")
	}
	p, err := checkControl(controlFor(t, pid, asma, "remove", strings.Repeat("aa", 16)), pid)
	if err != nil || p.Action != "remove" {
		t.Fatalf("owner's remove: %v", err)
	}
	rememberSetupNonce(p.Nonce)
	if _, err := checkControl(controlFor(t, pid, asma, "remove", strings.Repeat("aa", 16)), pid); err == nil {
		t.Fatal("a used command must be refused")
	}
}
