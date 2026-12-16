package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	verifyPlanDefaultLimit = 20
	verifyPlanMaxLimit     = 50
)

// VerifyStep is one deterministic next verification step derived from a
// recorded-traffic lead. It names no target outside the lead and never carries
// a credential value.
type VerifyStep struct {
	Key          string   `json:"key"`
	Kind         string   `json:"kind"`
	Severity     string   `json:"severity"`
	Host         string   `json:"host,omitempty"`
	Method       string   `json:"method,omitempty"`
	Template     string   `json:"template,omitempty"`
	Param        string   `json:"param,omitempty"`
	Context      string   `json:"context,omitempty"`
	Action       string   `json:"action"`
	Instruction  string   `json:"instruction"`
	SampleID     string   `json:"sample_id,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	Count        int      `json:"count,omitempty"`
}

// VerifyPlanReport is the bounded, read-only output of Traffic.VerifyPlan.
type VerifyPlanReport struct {
	Host          string       `json:"host"`
	Scanned       int          `json:"scanned"`
	SignalCount   int          `json:"signal_count"`
	StepCount     int          `json:"step_count"`
	Truncated     bool         `json:"truncated,omitempty"`
	PlanTruncated bool         `json:"plan_truncated,omitempty"`
	Steps         []VerifyStep `json:"steps"`
}

// verificationForSignal returns the deterministic action and instruction for a
// passive signal. The text never contains target-derived content.
func verificationForSignal(sig PassiveSignal) (action, instruction string) {
	switch sig.Kind {
	case "weak_jwt":
		switch sig.Context {
		case "weak_hmac_secret":
			return "forge_jwt", "Re-sign the captured JWT header and payload with the matched weak HMAC secret, then replay it on the same route; a protected route accepting the forged token confirms forgeable authentication."
		case "alg_none", "header_jku", "header_x5u", "suspicious_kid":
			return "craft_token", "Craft a token for the flagged JWT weakness and replay it on the same route; confirm the route checks auth (401/403 without a token) before reporting."
		default:
			return "inspect_jwt", "Inspect the sample exchange (traffic_get) and confirm the JWT evidence before reporting."
		}
	case "access_gap":
		switch sig.Context {
		case "single_identity":
			return "cross_identity_replay", "Replay the sample request with another recorded account's credentials; a cross-account 2xx confirms a BOLA/IDOR candidate."
		case "refused_only":
			return "authz_probe", "Replay the refused route with an account that never requested it; a 2xx confirms an access-control gap candidate."
		}
		return "authz_probe", "Replay the sample request with another recorded identity and compare the response."
	case "exposed_file", "api_spec_exposed", "graphql_introspection", "sourcemap_exposed":
		return "confirm_fetch", "Fetch or replay the same route and confirm the captured body marker; bind the verified sample exchange when reporting."
	case "secret_leak":
		return "validate_secret", "Confirm the leaked value is live (provider identity endpoint or replay of its use), then bind the sample exchange as evidence."
	case "sensitive_url_param", "cleartext_credentials":
		return "confirm_credential", "Replay the sample request to confirm the credential is accepted, then check its privileges and lifetime."
	case "reflected_param":
		return "confirm_reflection", "Replay the same parameter with a unique benign marker; escalate only if the marker lands unescaped in HTML, attribute or script context."
	case "cors_misconfig":
		return "cors_replay", "Replay with an attacker Origin and confirm ACAO/ACAC on a credential-bearing route."
	case "error_disclosure":
		return "reproduce_error", "Replay the same input and confirm the error text; check whether the input reaches an injection sink."
	case "cookie_flags":
		return "note_cookie", "Low severity; record as hardening unless chained with another weakness."
	case "server_banner":
		return "match_version", "Match the disclosed product and version against known CVEs, then verify the vulnerable behavior."
	}
	return "inspect", "Inspect the sample exchange (traffic_get) and confirm the lead before reporting."
}

func verifyInstruction(sig PassiveSignal) string {
	action, instruction := verificationForSignal(sig)
	return action + ": " + instruction
}

// VerifyPlan builds a bounded, deterministic verification plan from already
// recorded traffic for host: high and medium passive signals plus BOLA
// object-flow candidates. Read-only: sends no network requests and never
// returns credential values.
func (t *Traffic) VerifyPlan(ctx context.Context, host string, includeSubdomains bool, limit int) (VerifyPlanReport, error) {
	if strings.TrimSpace(host) == "" {
		return VerifyPlanReport{}, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return VerifyPlanReport{}, errors.New("traffic store is not initialized")
	}
	if limit <= 0 {
		limit = verifyPlanDefaultLimit
	}
	if limit > verifyPlanMaxLimit {
		limit = verifyPlanMaxLimit
	}

	rep, err := t.SignalsWithOptions(ctx, SignalOptions{Host: host, IncludeSubdomains: includeSubdomains, Limit: signalMaxLimit})
	if err != nil {
		return VerifyPlanReport{}, err
	}
	plan := VerifyPlanReport{
		Host:        rep.Host,
		Scanned:     rep.Scanned,
		SignalCount: rep.SignalCount,
		Truncated:   rep.ScanTruncated || rep.SignalTruncated,
	}

	seen := map[string]bool{}
	add := func(step VerifyStep) {
		if step.Key == "" || seen[step.Key] {
			return
		}
		seen[step.Key] = true
		plan.Steps = append(plan.Steps, step)
	}

	for _, sig := range rep.Signals {
		if sig.Severity != "high" && sig.Severity != "medium" {
			continue
		}
		action, instruction := verificationForSignal(sig)
		refs := []string{}
		if sig.SampleID != "" {
			refs = append(refs, sig.SampleID)
		}
		add(VerifyStep{
			Key:          sig.Key,
			Kind:         sig.Kind,
			Severity:     sig.Severity,
			Host:         sig.Host,
			Method:       sig.Method,
			Template:     sig.Template,
			Param:        sig.Param,
			Context:      sig.Context,
			Action:       action,
			Instruction:  instruction,
			SampleID:     sig.SampleID,
			EvidenceRefs: refs,
			Count:        sig.Count,
		})
	}

	// BOLA / object-flow candidates are included as verification targets too:
	// they already carry their cross-identity replay next step.
	if flow, err := t.ObjectFlow(ctx, host, pcDefaultLimit); err == nil {
		for _, c := range flow.Candidates {
			sev := "medium"
			if c.Kind == "cross_actor_2xx_overlap" {
				sev = "high"
			}
			refs := []string{}
			if c.ProducerSampleID != "" {
				refs = append(refs, c.ProducerSampleID)
			}
			if c.ConsumerSampleID != "" && c.ConsumerSampleID != c.ProducerSampleID {
				refs = append(refs, c.ConsumerSampleID)
			}
			add(VerifyStep{
				Key:          "object_flow|" + c.Kind + "|" + c.ProducerRoute + "|" + c.ConsumerRoute + "|" + c.IDField + "|" + c.ProducerActor,
				Kind:         "object_flow",
				Severity:     sev,
				Host:         flow.Host,
				Template:     c.ConsumerRoute,
				Param:        c.IDField,
				Context:      c.Kind,
				Action:       "cross_actor_replay",
				Instruction:  c.NextStep,
				SampleID:     c.ConsumerSampleID,
				EvidenceRefs: refs,
			})
		}
	}

	sort.Slice(plan.Steps, func(i, j int) bool {
		ri, rj := severityRank(plan.Steps[i].Severity), severityRank(plan.Steps[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if plan.Steps[i].Kind != plan.Steps[j].Kind {
			return plan.Steps[i].Kind < plan.Steps[j].Kind
		}
		if plan.Steps[i].Host != plan.Steps[j].Host {
			return plan.Steps[i].Host < plan.Steps[j].Host
		}
		if plan.Steps[i].Template != plan.Steps[j].Template {
			return plan.Steps[i].Template < plan.Steps[j].Template
		}
		return plan.Steps[i].Action < plan.Steps[j].Action
	})
	plan.StepCount = len(plan.Steps)
	if len(plan.Steps) > limit {
		plan.Steps = plan.Steps[:limit]
		plan.PlanTruncated = true
	}
	copied := make([]VerifyStep, len(plan.Steps))
	copy(copied, plan.Steps)
	plan.Steps = copied
	return plan, nil
}

func (t *Traffic) verifyPlanTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_verify_plan",
		Description: "Build a deterministic verification plan from already-recorded HTTP traffic for a host. " +
			"Returns bounded next verification steps (action, instruction, route, sample exchange IDs and evidence references) " +
			"for high/medium passive vulnerability leads (reflected params, error disclosures, CORS, weak JWTs and weak HMAC " +
			"secrets, cookie flags, exposed .env/.git/config/actuator/API specs/GraphQL introspection, secret leaks, " +
			"plaintext/URL credentials, access gaps) and BOLA object-flow candidates. " +
			"For each step, inspect the sample exchange with traffic_get, replay only the minimal confirming request, and " +
			"bind the verified sample exchange (sample_id / evidence_refs) when reporting with report_finding. " +
			"Read-only: sends no network requests and never exposes cookie, JWT, or secret values.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":               map[string]any{"type": "string", "description": "Filter by host (required; bare host, host:port, or full URL)"},
				"include_subdomains": map[string]any{"type": "boolean", "description": "Also match recorded traffic for subdomains of host (default false)"},
				"limit":              map[string]any{"type": "integer", "description": "Maximum number of verification steps to return (default 20, max 50)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host              string `json:"host"`
				IncludeSubdomains bool   `json:"include_subdomains"`
				Limit             int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			plan, err := t.VerifyPlan(ctx, args.Host, args.IncludeSubdomains, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(plan.Steps) == 0 {
				return actool.Text(fmt.Sprintf("No verification steps from recorded traffic for host %s (%d exchange(s) scanned).", plan.Host, plan.Scanned)), nil
			}
			raw, _ := json.Marshal(plan)
			return actool.Text(string(raw)), nil
		},
	})
}
