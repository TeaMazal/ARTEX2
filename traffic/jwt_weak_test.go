package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func hs256JWT(t *testing.T, header, payload map[string]any, secret string) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	signing := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestTrafficSignalsWeakJWTHMACSecret(t *testing.T) {
	tr, _ := openTraffic(t)
	weakToken := hs256JWT(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "alice", "exp": 2000000000},
		"secret")
	strongToken := hs256JWT(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "bob", "exp": 2000000000},
		"a-long-random-production-secret-that-is-not-in-the-dictionary-1234")
	jsonCT := map[string]string{"Content-Type": "application/json"}
	for _, e := range []ExternalExchange{
		// Server-issued cookie signed with a common weak secret: high.
		{Method: "POST", URL: "https://jwt.example.test/login", Status: 200, ResponseHeaders: map[string]string{
			"Content-Type": "application/json", "Set-Cookie": "auth=" + weakToken + "; Path=/; Secure; HttpOnly; SameSite=Lax",
		}, ResponseBody: `{"ok":true}`},
		// Weak Authorization token on a public route: low, unverified acceptance.
		{Method: "GET", URL: "https://jwt.example.test/api/public", Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer " + weakToken},
			ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		// Weak Authorization token on a route that refuses unauthenticated calls: high.
		{Method: "GET", URL: "https://jwt.example.test/api/admin", Status: 401, ResponseHeaders: jsonCT, ResponseBody: `{"error":"unauthorized"}`},
		{Method: "GET", URL: "https://jwt.example.test/api/admin", Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer " + weakToken},
			ResponseHeaders: jsonCT, ResponseBody: `{"users":[]}`},
		// Strong HMAC secret must not be reported as a weak-secret lead.
		{Method: "POST", URL: "https://jwt.example.test/login-strong", Status: 200, ResponseHeaders: map[string]string{
			"Content-Type": "application/json", "Set-Cookie": "sid=" + strongToken + "; Path=/; Secure; HttpOnly; SameSite=Lax",
		}, ResponseBody: `{"ok":true}`},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "jwt.example.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "weak_jwt" && s.Context == "weak_hmac_secret" {
			got[s.Template+"|"+s.Param] = s
		}
	}
	if s, ok := got["/login|auth"]; !ok || s.Severity != "high" || !strings.Contains(s.Detail, "HS256") {
		t.Fatalf("server-issued weak HMAC JWT = %+v, want high", s)
	}
	if s, ok := got["/api/public|Authorization"]; !ok || s.Severity != "low" || !strings.Contains(s.Detail, "acceptance unverified") {
		t.Fatalf("weak HMAC JWT on public route = %+v, want low unverified", s)
	}
	if s, ok := got["/api/admin|Authorization"]; !ok || s.Severity != "high" || !strings.Contains(s.Detail, "answers 401/403") {
		t.Fatalf("weak HMAC JWT on refusing route = %+v, want high", s)
	}
	if _, ok := got["/login-strong|sid"]; ok {
		t.Fatalf("strong HMAC secret falsely reported as weak: %+v", got["/login-strong|sid"])
	}
}
