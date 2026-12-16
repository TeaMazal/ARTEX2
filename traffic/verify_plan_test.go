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

func testVerifyPlanJWT(t *testing.T, secret string) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	pb, _ := json.Marshal(map[string]any{"sub": "alice", "exp": 2000000000})
	signing := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestTrafficVerifyPlanFromSignalsAndObjectFlow(t *testing.T) {
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	host := "https://plan.example.test"
	weakToken := testVerifyPlanJWT(t, "secret")
	alice := map[string]string{"Authorization": "Bearer alice-plan-token"}
	bob := map[string]string{"Authorization": "Bearer bob-plan-token"}
	for _, e := range []ExternalExchange{
		{Method: "GET", URL: host + "/api/admin", Status: 401, ResponseHeaders: jsonCT, ResponseBody: `{"error":"unauthorized"}`},
		{Method: "GET", URL: host + "/api/admin", Status: 200, ResponseHeaders: map[string]string{
			"Content-Type": "application/json", "Set-Cookie": "auth=" + weakToken + "; Path=/; Secure; HttpOnly; SameSite=Lax",
		}, ResponseBody: `{"ok":true}`},
		{Method: "GET", URL: host + "/.env", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody: "APP_ENV=production\nDB_PASSWORD=plan-secret-password\n"},
		{Method: "GET", URL: host + "/api/orders/1001", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"order_id":"1001"}`},
		// A second account never requests /api/orders/{id} => access gap single_identity.
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := tr.VerifyPlan(context.Background(), "plan.example.test", false, 50)
	if err != nil {
		t.Fatal(err)
	}
	if plan.StepCount == 0 || len(plan.Steps) == 0 {
		t.Fatalf("verify plan is empty: %+v", plan)
	}
	var sawWeakJWT, sawEnv, sawGap bool
	for _, st := range plan.Steps {
		if st.Instruction == "" || st.Action == "" {
			t.Fatalf("step missing action/instruction: %+v", st)
		}
		if len(st.EvidenceRefs) == 0 || st.SampleID == "" {
			t.Fatalf("step missing sample/evidence ref: %+v", st)
		}
		switch {
		case st.Kind == "weak_jwt" && st.Context == "weak_hmac_secret":
			sawWeakJWT = true
			if st.Action != "forge_jwt" || !strings.Contains(st.Instruction, "Re-sign") {
				t.Fatalf("weak_jwt step = %+v", st)
			}
		case st.Kind == "exposed_file" && st.Context == "dotenv":
			sawEnv = true
			if st.Action != "confirm_fetch" {
				t.Fatalf("exposed_file step = %+v", st)
			}
		case st.Kind == "access_gap":
			sawGap = true
			if st.Action != "cross_identity_replay" && st.Action != "authz_probe" {
				t.Fatalf("access_gap step = %+v", st)
			}
		}
	}
	if !sawWeakJWT || !sawEnv || !sawGap {
		t.Fatalf("missing expected steps: weakJWT=%v env=%v gap=%v: %+v", sawWeakJWT, sawEnv, sawGap, plan.Steps)
	}
	if plan.Truncated {
		_ = bob
	}
	// Signals themselves now carry next_step.
	rep, err := tr.Signals(context.Background(), "plan.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	withNext := 0
	for _, s := range rep.Signals {
		if strings.TrimSpace(s.NextStep) != "" {
			withNext++
		}
	}
	if withNext == 0 {
		t.Fatalf("no signal carries next_step: %+v", rep.Signals)
	}
	raw, _ := json.Marshal(plan)
	for _, secret := range []string{weakToken, "alice-plan-token", "plan-secret-password"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("verify plan leaked %q: %s", secret, raw)
		}
	}

	// Limit truncation keeps the plan bounded.
	small, err := tr.VerifyPlan(context.Background(), "plan.example.test", false, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(small.Steps) != 1 || !small.PlanTruncated {
		t.Fatalf("limited plan = %+v, want 1 step truncated", small)
	}

	// Tool contract.
	var tool interface {
		Name() string
		IsReadOnly(json.RawMessage) bool
	}
	for _, candidate := range tr.Tools() {
		if candidate.Name() == "traffic_verify_plan" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("traffic_verify_plan missing from Traffic.Tools()")
	}
	if !tool.IsReadOnly(json.RawMessage(`{"host":"plan.example.test"}`)) {
		t.Fatal("traffic_verify_plan must be read-only")
	}
}

func TestVerifyPlanEmptyAndInvalidHost(t *testing.T) {
	tr, _ := openTraffic(t)
	if _, err := tr.VerifyPlan(context.Background(), "", false, 10); err == nil {
		t.Fatal("empty host must fail")
	}
	plan, err := tr.VerifyPlan(context.Background(), "empty.example.test", false, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 0 || plan.StepCount != 0 {
		t.Fatalf("empty host plan = %+v, want no steps", plan)
	}
}
