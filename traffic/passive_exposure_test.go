package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func slicesContainKind(m map[string]bool, prefix string) bool {
	for k := range m {
		if strings.HasPrefix(k, prefix+":") {
			return true
		}
	}
	return false
}

func TestTrafficSignalsConfigFilesHeadersAndActuatorVariants(t *testing.T) {
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	host := "https://cfg.example.test"
	const headerSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
	for _, e := range []ExternalExchange{
		{Method: "GET", URL: host + "/appsettings.json", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"ConnectionStrings":{"Default":"Server=db;User=sa;Password=RealDbPass99;"},"Logging":{"Level":"Info"}}`},
		{Method: "GET", URL: host + "/application.properties", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "server.port=8080\nspring.datasource.password=RealSpringPass99\n"},
		{Method: "GET", URL: host + "/web.config", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "application/xml"},
			ResponseBody: `<configuration><connectionStrings><add name="db" connectionString="Data Source=x;Password=RealWebPass99;" /></connectionStrings></configuration>`},
		{Method: "GET", URL: host + "/docker-compose.yml", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD=RealComposePass99\n"},
		{Method: "GET", URL: host + "/wp-config.php", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "<?php define('DB_PASSWORD', 'RealWpPass99'); ?>"},
		{Method: "GET", URL: host + "/backup/db.sql", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"},
		{Method: "GET", URL: host + "/debug/pprof/", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody: "<html>Types of profiles available:</html>"},
		{Method: "GET", URL: host + "/actuator/httpexchanges", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"exchanges":[{"request":{"method":"GET"}}]}`},
		{Method: "GET", URL: host + "/actuator/threaddump", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"threads":[{"threadName":"main"}]}`},
		// Secret in a response header must be reported redacted.
		{Method: "GET", URL: host + "/api/leaky-header", Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "application/json", "X-Debug-Token": "token " + headerSecret},
			ResponseBody:    `{}`},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "cfg.example.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	wantCtx := map[string]bool{
		"appsettings": true, "application_config": true, "web_config": true,
		"docker_compose": true, "wp_config_source": true, "sql_dump": true,
		"go_pprof": true, "spring_actuator_httpexchanges": true, "spring_actuator_threaddump": true,
	}
	gotCtx := map[string]bool{}
	headerLeak := false
	for _, s := range rep.Signals {
		if s.Kind == "exposed_file" {
			gotCtx[s.Context] = true
		}
		if s.Kind == "secret_leak" && s.Context == "response_header" && s.Param == "github_token" && s.Template == "/api/leaky-header" {
			headerLeak = true
		}
	}
	for ctx := range wantCtx {
		if !gotCtx[ctx] {
			t.Fatalf("missing exposed_file context %s; got %v", ctx, gotCtx)
		}
	}
	if !headerLeak {
		t.Fatalf("missing redacted response_header github_token leak; got %+v", rep.Signals)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), headerSecret) {
		t.Fatalf("header secret leaked in signal output")
	}
}

func TestTrafficSignalsPassiveExposureNegatives(t *testing.T) {
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	for _, e := range []ExternalExchange{
		// Plain two-line config without credential-named keys is not a .env leak.
		{Method: "GET", URL: "https://plain.example.test/.env", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "theme=dark\nlang=en\n"},
		// Ordinary query values and a short token are not sensitive parameters.
		{Method: "GET", URL: "https://plain.example.test/search?q=hello&page=2&token=ab", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		// A 404 .git/config response is not reported.
		{Method: "GET", URL: "https://plain.example.test/.git/config", Status: 404, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "[core]\n\trepositoryformatversion = 0\n"},
		// Placeholder passwords in config files must not be reported.
		{Method: "GET", URL: "https://plain.example.test/appsettings.json", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"ConnectionStrings":{"Default":"Password=<your-password>;"}}`},
		{Method: "GET", URL: "https://plain.example.test/application.properties", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "spring.datasource.password=${DB_PASSWORD}\n"},
		// An ordinary JSON document without a credential key is not reported.
		{Method: "GET", URL: "https://plain.example.test/config.json", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"theme":"dark","lang":"en"}`},
		// HTTPS credentials must not be reported as cleartext.
		{Method: "POST", URL: "https://plain.example.test/login", Status: 302,
			RequestHeaders:  map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Bearer https-token-value-123456"},
			RequestBody:     "username=alice&password=https-password-value",
			ResponseHeaders: map[string]string{"Set-Cookie": "session=https-session-value; Path=/", "Location": "/home"}},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "plain.example.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Signals {
		switch s.Kind {
		case "exposed_file", "sensitive_url_param", "cleartext_credentials":
			t.Fatalf("unexpected %s signal: %+v", s.Kind, s)
		}
	}
}

func TestTrafficSignalsExposedAssetsAndPlaintextCredentials(t *testing.T) {
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	htmlCT := map[string]string{"Content-Type": "text/html"}
	host := "https://app.example.test"
	httpHost := "http://app.example.test"
	envSecret := "DB_PASSWORD=super-secret-db-password-value"
	gitSecret := "url = https://ci:git-secret-token@git.example.test/repo.git"
	sessionSecret := "session=plain-http-session-secret; Path=/"
	fixtures := []ExternalExchange{
		// Served .env with secret-looking keys and values.
		{Method: "GET", URL: host + "/.env", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "APP_ENV=production\n" + envSecret + "\nAPI_KEY=abcdef1234567890\n"},
		// A plain two-line key=value page with no credential key is not a .env.
		{Method: "GET", URL: host + "/.env", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "theme=dark\nlang=en\n"},
		// .git/config served.
		{Method: "GET", URL: host + "/.git/config", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n" + gitSecret + "\n"},
		// phpinfo and a directory listing.
		{Method: "GET", URL: host + "/phpinfo.php", Status: 200, ResponseHeaders: htmlCT,
			ResponseBody: "<html><head><title>phpinfo()</title></head><body>PHP Version => 8.2</body></html>"},
		{Method: "GET", URL: host + "/backup/", Status: 200, ResponseHeaders: htmlCT,
			ResponseBody: "<html><head><title>Index of /backup/</title></head><body><a href=\"dump.sql\">dump.sql</a></body></html>"},
		// Spring Boot actuator env and heapdump.
		{Method: "GET", URL: host + "/actuator/env", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"hidden"}}}]}`},
		{Method: "GET", URL: host + "/actuator/heapdump", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "application/octet-stream"}},
		// OpenAPI spec and GraphQL introspection.
		{Method: "GET", URL: host + "/v3/api-docs", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"openapi":"3.0.1","paths":{"/api/users":{"get":{"summary":"list"}}}}`},
		{Method: "POST", URL: host + "/graphql", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}`},
		// Secret in the query string and userinfo in the URL.
		{Method: "GET", URL: host + "/api/data?access_token=query-secret-value-1234&page=2", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		{Method: "GET", URL: "https://admin:url-password-secret@app.example.test/admin", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		// Credentials over plain HTTP: Authorization, password form, session cookie.
		{Method: "GET", URL: httpHost + "/api/me", Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer http-bearer-secret"},
			ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		{Method: "POST", URL: httpHost + "/login", Status: 302,
			RequestHeaders:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			RequestBody:     "username=alice&password=http-form-password",
			ResponseHeaders: map[string]string{"Set-Cookie": sessionSecret, "Location": "/home"}},
		// Same over HTTPS must not be flagged as plaintext.
		{Method: "GET", URL: host + "/api/secure", Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer https-bearer-secret"},
			ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
		// Leaks in response bodies: GitLab PAT, connection string with password, Slack webhook.
		{Method: "GET", URL: host + "/debug/config", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "GITLAB_TOKEN=glpat-abcdefghij0123456789\nDB=postgres://app:db-password-secret@db.internal:5432/app\n"},
		{Method: "GET", URL: host + "/notify", Status: 200, ResponseHeaders: jsonCT,
			ResponseBody: `{"webhook":"https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnop"}`},
		// Ordinary URLs must not be flagged.
		{Method: "GET", URL: host + "/search?q=hello&page=2&token=ab", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`},
	}
	for _, e := range fixtures {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "app.example.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	var plaintext int
	var exposed = map[string]bool{}
	var kinds = map[string]bool{}
	for _, s := range rep.Signals {
		kinds[s.Kind+":"+s.Template+"|"+s.Context] = true
		if s.Kind == "exposed_file" {
			exposed[s.Template+"|"+s.Context] = true
		}
		if s.Kind == "cleartext_credentials" {
			plaintext++
			if s.Template == "/api/secure" {
				t.Fatalf("HTTPS /api/secure reported as cleartext: %+v", s)
			}
		}
	}
	wantExposed := []string{
		"/.env|dotenv", "/.git/config|git_config", "/phpinfo.php|phpinfo",
		"/backup/|directory_listing", "/actuator/env|spring_actuator_env",
		"/actuator/heapdump|spring_actuator_heapdump",
	}
	for _, want := range wantExposed {
		if !exposed[want] {
			t.Fatalf("missing exposed_file %s; got %v", want, exposed)
		}
	}
	if !kinds["api_spec_exposed:/v3/api-docs|openapi_spec"] {
		t.Fatalf("missing OpenAPI api_spec_exposed lead; got %v", kinds)
	}
	if !kinds["graphql_introspection:/graphql|introspection_response"] {
		t.Fatalf("missing GraphQL introspection lead; got %v", kinds)
	}
	if !slicesContainKind(kinds, "sensitive_url_param") || !slicesContainKind(kinds, "cleartext_credentials") {
		t.Fatalf("missing new signal kinds; got %v", kinds)
	}
	if plaintext != 3 {
		t.Fatalf("cleartext_credentials count = %d, want 3 (http Authorization + password form + Set-Cookie on POST /login)", plaintext)
	}
	for _, want := range []string{"gitlab_token", "connection_string_password", "slack_webhook_url"} {
		found := false
		for _, s := range rep.Signals {
			if s.Kind == "secret_leak" && s.Param == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing secret_leak %s", want)
		}
	}
	raw, _ := json.Marshal(rep)
	text := string(raw)
	for _, secret := range []string{"super-secret-db-password-value", "git-secret-token", "query-secret-value-1234", "url-password-secret", "http-bearer-secret", "http-form-password", "plain-http-session-secret", "db-password-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("signal output leaked %q: %s", secret, text)
		}
	}
}
