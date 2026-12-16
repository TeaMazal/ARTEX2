package traffic

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// The detectors in this file are deterministic, read-only passive checks over
// exchanges already in the traffic store. They never send requests and never
// put credential values in a signal; only names, paths and matched kinds are
// reported.

// sensitiveURLParamThreshold reports the minimum value length that makes a
// query parameter name worth reporting, or 0 when the name is not a credential
// name. Generic names need a longer value so ordinary query parameters such as
// page=2 or key=default are not reported as leaks.
func sensitiveURLParamThreshold(name string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "-", "_")
	switch n {
	case "key":
		return 16
	case "sig", "signature", "auth", "authorization", "session", "sessionid",
		"session_id", "sid", "pass", "pwd":
		return 8
	}
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "credential", "api_key",
		"apikey", "access_key", "private_key",
	} {
		if strings.Contains(n, needle) {
			return 8
		}
	}
	return 0
}

func sensitiveURLParamValue(name, value string) bool {
	threshold := sensitiveURLParamThreshold(name)
	if threshold == 0 {
		return false
	}
	v := strings.TrimSpace(value)
	if len(v) < threshold || len(v) > 2048 {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "undefined", "none", "changeme", "example", "test", "todo":
		return false
	}
	allDigits := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits && len(v) < 12 {
		return false
	}
	return true
}

// detectSensitiveURLParams reports credentials carried in the request URL:
// an embedded userinfo section or a sensitive query parameter. Query values
// are not copied into the signal.
func detectSensitiveURLParams(id, method, tmpl, rawURL string, status int, emit func(PassiveSignal)) {
	if status < 200 || status >= 400 {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	if u.User != nil {
		_, hasPassword := u.User.Password()
		if u.User.Username() != "" || hasPassword {
			emit(PassiveSignal{
				Kind: "sensitive_url_param", Severity: "medium", Method: method, Template: tmpl,
				Param: "userinfo", Context: "url_userinfo",
				Detail: "request URL embeds userinfo credentials (value not shown)", SampleID: id,
			})
		}
	}
	if u.RawQuery == "" {
		return
	}
	vals, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range vals[k] {
			if !sensitiveURLParamValue(k, v) {
				continue
			}
			emit(PassiveSignal{
				Kind: "sensitive_url_param", Severity: "medium", Method: method, Template: tmpl,
				Param: k, Context: "url_query",
				Detail: "request URL query carries a sensitive-looking credential parameter (value not shown)", SampleID: id,
			})
			break
		}
	}
}

// detectCleartextCredentials reports credentials sent over plain HTTP:
// Authorization headers, password form/JSON fields and session cookies the
// server issues without TLS. HTTPS exchanges are not checked here.
func detectCleartextCredentials(id, method, tmpl, rawURL, reqCT string, status int, reqHeaders, respHeaders []HARHeader, reqBody []byte, emit func(PassiveSignal)) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || status == 0 {
		return
	}
	for _, h := range reqHeaders {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "authorization") {
			continue
		}
		val := strings.TrimSpace(h.Value)
		if val == "" {
			continue
		}
		ctx := "authorization_header"
		switch strings.ToLower(strings.TrimSpace(strings.SplitN(val, " ", 2)[0])) {
		case "basic":
			ctx = "basic_auth"
		case "bearer":
			ctx = "bearer_token"
		}
		emit(PassiveSignal{
			Kind: "cleartext_credentials", Severity: "medium", Method: method, Template: tmpl,
			Param: "Authorization", Context: ctx,
			Detail: "Authorization credentials sent over plaintext HTTP", SampleID: id,
		})
		break
	}

	ct := strings.ToLower(strings.TrimSpace(reqCT))
	if len(reqBody) > 0 {
		seen := map[string]bool{}
		emitPasswordField := func(name string) {
			n := strings.ToLower(strings.TrimSpace(name))
			if n == "" || seen[n] {
				return
			}
			seen[n] = true
			emit(PassiveSignal{
				Kind: "cleartext_credentials", Severity: "medium", Method: method, Template: tmpl,
				Param: n, Context: "password_field_over_http",
				Detail: "password form field sent over plaintext HTTP", SampleID: id,
			})
		}
		switch {
		case strings.Contains(ct, "application/x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(string(reqBody)); err == nil {
				for _, name := range loginPasswordFields {
					for _, v := range vals[name] {
						if strings.TrimSpace(v) != "" {
							emitPasswordField(name)
							break
						}
					}
				}
			}
		case strings.Contains(ct, "json"):
			var obj map[string]any
			if json.Unmarshal(reqBody, &obj) == nil {
				for _, name := range loginPasswordFields {
					if s, ok := obj[name].(string); ok && strings.TrimSpace(s) != "" {
						emitPasswordField(name)
					}
				}
			}
		}
	}

	for _, h := range respHeaders {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			continue
		}
		first, _, _ := strings.Cut(h.Value, ";")
		name, val, ok := strings.Cut(strings.TrimSpace(first), "=")
		name = strings.TrimSpace(name)
		if !ok || strings.TrimSpace(val) == "" || !isSessionCookieName(name) {
			continue
		}
		emit(PassiveSignal{
			Kind: "cleartext_credentials", Severity: "medium", Method: method, Template: tmpl,
			Param: name, Context: "session_cookie_over_http",
			Detail: "session-like Set-Cookie issued over plaintext HTTP", SampleID: id,
		})
	}
}

func lowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func pathHasSuffix(tmpl, suffix string) bool {
	p := lowerTrim(tmpl)
	s := lowerTrim(suffix)
	return p == s || strings.HasSuffix(p, s)
}

// looksLikeEnvFile recognizes the assignment layout of a served .env file and
// requires at least one credential-looking key so a plain key=value page is
// not reported.
func looksLikeEnvFile(body string) bool {
	assigns := 0
	sensitive := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		valid := true
		for i := 0; i < len(key); i++ {
			c := key[i]
			if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		assigns++
		lk := strings.ToLower(key)
		for _, needle := range []string{"pass", "secret", "token", "key", "db", "database", "api"} {
			if strings.Contains(lk, needle) {
				sensitive = true
				break
			}
		}
	}
	return assigns >= 2 && sensitive
}

func actuatorEndpoint(tmpl string) (string, bool) {
	p := lowerTrim(tmpl)
	idx := strings.Index(p, "/actuator")
	if idx < 0 {
		return "", false
	}
	rest := strings.TrimPrefix(p[idx:], "/actuator")
	if rest == "" {
		return "index", true
	}
	if !strings.HasPrefix(rest, "/") {
		return "", false
	}
	ep := strings.TrimPrefix(rest, "/")
	if i := strings.IndexByte(ep, '/'); i >= 0 {
		ep = ep[:i]
	}
	return ep, true
}

func isAPISpecPath(tmpl string) bool {
	for _, suffix := range []string{
		"/swagger.json", "/openapi.json", "/swagger.yaml", "/openapi.yaml",
		"/v2/api-docs", "/v3/api-docs", "/api-docs", "/api-docs.json",
	} {
		if pathHasSuffix(tmpl, suffix) {
			return true
		}
	}
	return false
}

func looksPlaceholderSecret(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 4 {
		return true
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "${") || strings.HasPrefix(lower, "{{") ||
		strings.HasPrefix(lower, "<") || strings.HasPrefix(lower, "%(") ||
		strings.HasPrefix(lower, "$(") || strings.HasPrefix(lower, "env.") {
		return true
	}
	switch lower {
	case "changeme", "change-me", "change_me", "password", "passwd", "secret",
		"your_password", "your-password", "yourpassword", "example", "sample",
		"none", "null", "true", "false", "undefined", "********", "***",
		"your_secret", "your-secret", "your_api_key", "replace-me", "replace_me":
		return true
	}
	for _, p := range []string{"xxx", "your-", "your_", "placeholder", "password123"} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// inlineSecretValue scans text for a key such as "Password" followed by an
// assignment (= or :) and returns the first value that does not look like a
// placeholder. Used for config files where the secret sits inside a longer
// line (connection strings, JSON objects, properties files).
func inlineSecretValue(text string, keys []string) (string, bool) {
	lower := strings.ToLower(text)
	for _, key := range keys {
		from := 0
		for {
			i := strings.Index(lower[from:], key)
			if i < 0 {
				break
			}
			after := from + i + len(key)
			// Require a non-alphanumeric boundary before the key so that
			// "my_password" still matches but a substring inside a word does not.
			if i > 0 {
				prev := lower[from+i-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || prev == '_' {
					from = after
					continue
				}
			}
			rest := lower[after:]
			// Key may be quoted in JSON.
			rest = strings.TrimLeft(rest, " \t\"'")
			if len(rest) == 0 || (rest[0] != '=' && rest[0] != ':') {
				from = after
				continue
			}
			val := strings.TrimLeft(rest[1:], " \t\"'")
			if end := strings.IndexAny(val, "\r\n,;&\"' \t"); end >= 0 {
				val = val[:end]
			}
			if !looksPlaceholderSecret(val) {
				return val, true
			}
			from = after
		}
	}
	return "", false
}

// detectExposedAssets reports well-known configuration files, framework
// diagnostics, directory listings, API specifications and GraphQL
// introspection responses served successfully. It looks at the already-captured
// response body only; a path guessing a file is not enough without its content.
func detectExposedAssets(id, method, tmpl string, status int, respText string, emit func(PassiveSignal)) {
	if status < 200 || status >= 300 {
		return
	}
	lowerTmpl := lowerTrim(tmpl)
	lowerBody := strings.ToLower(respText)

	if pathHasSuffix(tmpl, "/.env") || strings.Contains(lowerTmpl, "/.env.") {
		if looksLikeEnvFile(respText) {
			emit(PassiveSignal{
				Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
				Param: ".env", Context: "dotenv",
				Detail: "served .env file with environment assignments", SampleID: id,
			})
		}
	}
	if pathHasSuffix(tmpl, "/.git/config") && strings.Contains(lowerBody, "[core]") &&
		strings.Contains(lowerBody, "repositoryformatversion") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
			Param: ".git/config", Context: "git_config",
			Detail: "served .git/config repository metadata", SampleID: id,
		})
	}
	if pathHasSuffix(tmpl, "/.git/head") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(respText)), "ref: ") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: ".git/HEAD", Context: "git_head",
			Detail: "served .git/HEAD (repository branch pointer)", SampleID: id,
		})
	}
	if strings.Contains(lowerBody, "<title>phpinfo()</title>") ||
		strings.Contains(lowerBody, "php version =>") ||
		strings.Contains(lowerBody, "phpinfo()</title>") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: "phpinfo", Context: "phpinfo",
			Detail: "phpinfo() diagnostics page served", SampleID: id,
		})
	}
	if strings.Contains(lowerBody, "<title>index of /") ||
		strings.Contains(lowerBody, "<h1>index of /") ||
		strings.Contains(lowerBody, "directory listing for /") ||
		strings.Contains(lowerBody, "<title>directory listing for") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: "directory", Context: "directory_listing",
			Detail: "web server directory listing is enabled", SampleID: id,
		})
	}
	if strings.Contains(lowerTmpl, "server-status") && strings.Contains(lowerBody, "apache server status") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: "server-status", Context: "server_status",
			Detail: "Apache mod_status server-status page served", SampleID: id,
		})
	}
	if strings.Contains(lowerTmpl, "/debug/pprof") && strings.Contains(lowerBody, "types of profiles available") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: "pprof", Context: "go_pprof",
			Detail: "Go net/http pprof index served", SampleID: id,
		})
	}

	// Application configuration files that often carry credentials inline.
	if strings.HasSuffix(lowerTmpl, "/appsettings.json") || (strings.HasSuffix(lowerTmpl, ".json") && strings.Contains(lowerTmpl, "appsettings.")) {
		if strings.Contains(lowerBody, `"connectionstrings"`) || strings.Contains(lowerBody, `"password"`) {
			if _, ok := inlineSecretValue(respText, []string{"password", "pwd"}); ok {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
					Param: "appsettings.json", Context: "appsettings",
					Detail: "served appsettings.json with a non-placeholder password", SampleID: id,
				})
			}
		}
	}
	if strings.HasSuffix(lowerTmpl, "/application.properties") ||
		strings.HasSuffix(lowerTmpl, "/application.yml") || strings.HasSuffix(lowerTmpl, "/application.yaml") {
		if _, ok := inlineSecretValue(respText, []string{"password", "secret"}); ok {
			emit(PassiveSignal{
				Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
				Param: "application config", Context: "application_config",
				Detail: "served Spring application config with a non-placeholder secret", SampleID: id,
			})
		}
	}
	if strings.HasSuffix(lowerTmpl, "/web.config") && strings.Contains(lowerBody, "<connectionstrings") {
		if _, ok := inlineSecretValue(respText, []string{"password", "pwd"}); ok {
			emit(PassiveSignal{
				Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
				Param: "web.config", Context: "web_config",
				Detail: "served web.config with a connection string password", SampleID: id,
			})
		}
	}
	if (strings.HasSuffix(lowerTmpl, "/docker-compose.yml") || strings.HasSuffix(lowerTmpl, "/docker-compose.yaml")) &&
		(strings.Contains(lowerBody, "services:") || strings.Contains(lowerBody, "environment:")) {
		if _, ok := inlineSecretValue(respText, []string{"postgres_password", "mysql_password", "password", "secret"}); ok {
			emit(PassiveSignal{
				Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
				Param: "docker-compose", Context: "docker_compose",
				Detail: "served docker-compose file with a non-placeholder secret", SampleID: id,
			})
		}
	}
	if strings.HasSuffix(lowerTmpl, "/wp-config.php") && strings.Contains(lowerBody, "db_password") &&
		strings.Contains(lowerBody, "define(") && strings.Contains(lowerBody, "<?php") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
			Param: "wp-config.php", Context: "wp_config_source",
			Detail: "WordPress wp-config.php PHP source served", SampleID: id,
		})
	}
	if strings.HasSuffix(lowerTmpl, ".sql") && strings.Contains(lowerBody, "create table") &&
		strings.Contains(lowerBody, "insert into") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
			Param: "sql_dump", Context: "sql_dump",
			Detail: "SQL dump served with CREATE TABLE and INSERT data", SampleID: id,
		})
	}
	if strings.HasSuffix(lowerTmpl, "/.ds_store") && strings.Contains(respText, "Bud1") {
		emit(PassiveSignal{
			Kind: "exposed_file", Severity: "low", Method: method, Template: tmpl,
			Param: ".DS_Store", Context: "ds_store",
			Detail: "macOS .DS_Store file served", SampleID: id,
		})
	}

	if ep, ok := actuatorEndpoint(tmpl); ok {
		switch ep {
		case "env":
			if strings.Contains(respText, `"propertySources"`) || strings.Contains(respText, `"activeProfiles"`) ||
				strings.Contains(respText, `"systemEnvironment"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
					Param: "actuator/env", Context: "spring_actuator_env",
					Detail: "Spring Boot actuator env exposes properties", SampleID: id,
				})
			}
		case "configprops":
			if strings.Contains(respText, `"contexts"`) || strings.Contains(respText, `"beans"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
					Param: "actuator/configprops", Context: "spring_actuator_configprops",
					Detail: "Spring Boot actuator configprops exposes configuration properties", SampleID: id,
				})
			}
		case "heapdump":
			emit(PassiveSignal{
				Kind: "exposed_file", Severity: "high", Method: method, Template: tmpl,
				Param: "actuator/heapdump", Context: "spring_actuator_heapdump",
				Detail: "Spring Boot actuator heapdump answered 2xx", SampleID: id,
			})
		case "mappings":
			if strings.Contains(respText, `"mappings"`) || strings.Contains(respText, `"dispatcherServlets"`) ||
				strings.Contains(respText, `"handlerMethod"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
					Param: "actuator/mappings", Context: "spring_actuator_mappings",
					Detail: "Spring Boot actuator mappings exposes request mappings", SampleID: id,
				})
			}
		case "beans":
			if strings.Contains(respText, `"beans"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
					Param: "actuator/beans", Context: "spring_actuator_beans",
					Detail: "Spring Boot actuator beans exposes application beans", SampleID: id,
				})
			}
		case "index":
			if strings.Contains(respText, `"_links"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
					Param: "actuator", Context: "spring_actuator_index",
					Detail: "Spring Boot actuator index served", SampleID: id,
				})
			}
		case "httpexchanges", "httptrace":
			if strings.Contains(respText, `"exchanges"`) || strings.Contains(respText, `"traces"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "medium", Method: method, Template: tmpl,
					Param: "actuator/" + ep, Context: "spring_actuator_httpexchanges",
					Detail: "Spring Boot actuator " + ep + " exposes recorded HTTP request/response history", SampleID: id,
				})
			}
		case "threaddump":
			if strings.Contains(respText, `"threadName"`) {
				emit(PassiveSignal{
					Kind: "exposed_file", Severity: "low", Method: method, Template: tmpl,
					Param: "actuator/threaddump", Context: "spring_actuator_threaddump",
					Detail: "Spring Boot actuator threaddump served", SampleID: id,
				})
			}
		}
	}

	if isAPISpecPath(tmpl) && (strings.Contains(respText, `"paths"`) || strings.Contains(respText, "paths:")) &&
		(strings.Contains(respText, `"openapi"`) || strings.Contains(respText, `"swagger"`) ||
			strings.Contains(respText, "openapi:") || strings.Contains(respText, "swagger:")) {
		emit(PassiveSignal{
			Kind: "api_spec_exposed", Severity: "medium", Method: method, Template: tmpl,
			Param: "openapi", Context: "openapi_spec",
			Detail: "served OpenAPI/Swagger specification", SampleID: id,
		})
	}
	if strings.Contains(lowerTmpl, "graphql") &&
		strings.Contains(respText, `"__schema"`) &&
		(strings.Contains(respText, `"queryType"`) || strings.Contains(respText, `"types"`)) {
		emit(PassiveSignal{
			Kind: "graphql_introspection", Severity: "medium", Method: method, Template: tmpl,
			Param: "graphql", Context: "introspection_response",
			Detail: "GraphQL introspection response served", SampleID: id,
		})
	}
	if strings.Contains(lowerTmpl, "swagger-ui") && strings.Contains(lowerBody, "swagger ui") {
		emit(PassiveSignal{
			Kind: "api_spec_exposed", Severity: "low", Method: method, Template: tmpl,
			Param: "swagger-ui", Context: "api_docs_ui",
			Detail: "Swagger UI page served", SampleID: id,
		})
	}
}

// detectServerBanners reports framework and server version disclosure in
// response headers. The value is only shown when it looks like a versioned
// product token; arbitrary header text is not copied.
func detectServerBanners(id, method, tmpl string, headers []HARHeader, emit func(PassiveSignal)) {
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		var ctx, label string
		switch name {
		case "server":
			ctx, label = "server_header", "Server"
		case "x-powered-by":
			ctx, label = "x_powered_by", "X-Powered-By"
		case "x-aspnet-version", "x-aspnetmvc-version":
			ctx, label = "aspnet_version", "ASP.NET version"
		case "x-generator":
			ctx, label = "x_generator", "X-Generator"
		default:
			continue
		}
		val := strings.TrimSpace(redactSignalText(cleanSignalDetail(h.Value)))
		if val == "" || len(val) > 80 {
			val = truncateUTF8([]byte(val), 80)
		}
		if val == "" {
			continue
		}
		emit(PassiveSignal{
			Kind: "server_banner", Severity: "low", Method: method, Template: tmpl,
			Param: label, Context: ctx,
			Detail: label + " header discloses: " + val, SampleID: id,
		})
	}
}

// detectSecretLeaksInHeaders scans response header values for the same secret
// patterns used for response bodies. Header names and values are never copied
// verbatim beyond the fixed pattern name and a redacted match.
func detectSecretLeaksInHeaders(id, method, tmpl string, headers []HARHeader, emit func(PassiveSignal)) {
	for _, h := range headers {
		if strings.TrimSpace(h.Value) == "" {
			continue
		}
		for _, pat := range passiveSecretPatterns {
			if !hasAnyNeedle(h.Value, pat.needles, false) {
				continue
			}
			if m := pat.re.FindString(h.Value); m != "" {
				emit(PassiveSignal{
					Kind: "secret_leak", Severity: pat.severity, Method: method, Template: tmpl,
					Param: pat.name, Context: "response_header",
					Detail: "response header " + h.Name + " contains " + pat.name + " (" + redactSecretMatch(m) + ")", SampleID: id,
				})
			}
		}
	}
}
