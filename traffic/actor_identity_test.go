package traffic

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func testJWTActor(t *testing.T, sub string, iat int) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	pb, _ := json.Marshal(map[string]any{"sub": sub, "exp": 2000000000, "iat": iat})
	signing := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte("actor-test-secret"))
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestPCActorFingerprintCanonicalizesJWTsAndCookies(t *testing.T) {
	aliceJWT1 := testJWTActor(t, "alice", 1000)
	aliceJWT2 := testJWTActor(t, "alice", 2000) // renewed token for the same subject
	bobJWT := testJWTActor(t, "bob", 1000)

	hdr := func(auth, cookie string) string {
		h := "GET /x HTTP/1.1\r\n"
		if auth != "" {
			h += "Authorization: Bearer " + auth + "\r\n"
		}
		if cookie != "" {
			h += "Cookie: " + cookie + "\r\n"
		}
		return h + "\r\n"
	}

	// Same subject, renewed token, and an extra non-session analytics cookie:
	// all one actor. The session cookie value is held the same while an
	// unrelated analytics cookie comes and goes.
	a1 := pcActorFingerprint(hdr(aliceJWT1, "session=one; _ga=123.456"))
	a2 := pcActorFingerprint(hdr(aliceJWT2, "session=one; _gid=abc"))
	if a1 != a2 {
		t.Fatalf("refreshed JWT / analytics cookie split the actor: %s vs %s", a1, a2)
	}
	// A JWT cookie renewed for the same subject is the same actor even when
	// the cookie value changes.
	j1 := pcActorFingerprint(hdr("", "token="+aliceJWT1))
	j2 := pcActorFingerprint(hdr("", "token="+aliceJWT2))
	if j1 != j2 || j1 == "anon" {
		t.Fatalf("renewed JWT cookie split the actor: %s vs %s", j1, j2)
	}
	if a1 == "anon" {
		t.Fatal("authenticated request resolved to anon")
	}

	// A different subject is a different actor.
	b := pcActorFingerprint(hdr(bobJWT, ""))
	if b == a1 {
		t.Fatalf("bob and alice collapsed to the same actor %s", a1)
	}

	// Session cookie order and rotation of an unrelated cookie must not split.
	c1 := pcActorFingerprint(hdr("", "session=alpha; csrftoken=z"))
	c2 := pcActorFingerprint(hdr("", "csrftoken=z; session=alpha"))
	if c1 != c2 || c1 == "anon" {
		t.Fatalf("cookie order split the actor: %s vs %s", c1, c2)
	}

	// Raw credential values never appear in the fingerprint.
	if a1 == aliceJWT1 || a1 == aliceJWT2 || b == bobJWT {
		t.Fatal("fingerprint leaked a raw token")
	}
}
