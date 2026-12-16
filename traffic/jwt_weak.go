package traffic

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"hash"
	"strings"
)

// weakJWTSecrets is a small offline dictionary of secrets that are widely used
// as JWT HMAC keys (framework defaults, tutorials and examples). A token whose
// HMAC signature matches one of them is a strong lead: the signer used a key
// an attacker can guess, so tokens can be forged once the algorithm is known.
// Checking is purely local and deterministic; no request is sent and the
// original secret is never sent anywhere.
var weakJWTSecrets = []string{
	"secret", "password", "123456", "1234567890", "jwt-secret", "jwt_secret",
	"jwtsecret", "your-256-bit-secret", "your-256-bit-secret-key",
	"your-secret-key", "your_secret_key", "yoursecretkey", "secretkey",
	"secret-key", "secret_key", "mysecret", "my-secret", "my_secret",
	"changeme", "change-me", "change_me", "default", "sample", "test",
	"test-secret", "test_secret", "development", "dev-secret", "dev_secret",
	"supersecret", "super-secret", "super_secret", "s3cr3t", "admin",
	"secret123", "password123", "qwerty", "letmein", "keyboard cat",
	"jwt", "token", "auth", "laravel", "app-secret", "app_secret",
	"springboot", "spring-boot", "php-jwt", "flask", "secret-token",
	"mysecretkey", "my_secret_key", "symmetric-key", "symmetric_key",
	"HS256", "hmac-secret", "hmac_secret", "json-web-token", "jwt-key",
}

// jwtHMACHash returns the hash for an HS* JWT algorithm name and whether the
// algorithm uses HMAC at all.
func jwtHMACHash(alg string) (func() hash.Hash, bool) {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "HS256":
		return sha256.New, true
	case "HS384":
		return sha512.New384, true
	case "HS512":
		return sha512.New, true
	}
	return nil, false
}

func jwtSignatureBytes(sig string) []byte {
	sig = strings.TrimSpace(sig)
	if b, err := base64.RawURLEncoding.DecodeString(sig); err == nil {
		return b
	}
	if b, err := base64.URLEncoding.DecodeString(sig); err == nil {
		return b
	}
	return nil
}

// weakJWTHMACSecret returns the first dictionary secret whose HMAC matches the
// token signature, or "" when none does or the algorithm is not HMAC.
func weakJWTHMACSecret(headerSegment, payloadSegment, signature, alg string) string {
	newHash, ok := jwtHMACHash(alg)
	if !ok {
		return ""
	}
	sigBytes := jwtSignatureBytes(signature)
	if len(sigBytes) == 0 {
		return ""
	}
	signingInput := headerSegment + "." + payloadSegment
	for _, secret := range weakJWTSecrets {
		mac := hmac.New(newHash, []byte(secret))
		mac.Write([]byte(signingInput))
		if hmac.Equal(mac.Sum(nil), sigBytes) {
			return secret
		}
	}
	return ""
}
