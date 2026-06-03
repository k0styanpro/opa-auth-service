package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/open-policy-agent/opa/rego"
)

type Authorizer struct {
	prepared    rego.PreparedEvalQuery
	tokenSecret []byte
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func NewAuthorizer(ctx context.Context, policyName string, policy string, tokenSecret []byte) (*Authorizer, error) {
	if policyName == "" {
		return nil, errors.New("policy name is required")
	}
	if policy == "" {
		return nil, errors.New("policy is required")
	}
	if len(tokenSecret) == 0 {
		return nil, errors.New("token secret is required")
	}

	prepared, err := rego.New(
		rego.Query("data.authz.allow"),
		rego.Module(policyName, policy),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare OPA query: %w", err)
	}

	return &Authorizer{
		prepared:    prepared,
		tokenSecret: append([]byte(nil), tokenSecret...),
	}, nil
}

func (a *Authorizer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}

		roles, err := ParseRoles(token, a.tokenSecret)
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "invalid bearer token")
			return
		}

		allowed, err := a.Allow(r.Context(), r.Method, r.URL.Path, roles)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "authorization_error", "authorization decision failed")
			return
		}
		if !allowed {
			writeJSONError(w, http.StatusForbidden, "forbidden", "access denied by policy")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (a *Authorizer) Allow(ctx context.Context, method string, path string, roles []string) (bool, error) {
	results, err := a.prepared.Eval(ctx, rego.EvalInput(map[string]any{
		"method": method,
		"path":   path,
		"roles":  roles,
	}))
	if err != nil {
		return false, fmt.Errorf("evaluate OPA query: %w", err)
	}
	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return false, nil
	}

	allowed, ok := results[0].Expressions[0].Value.(bool)
	if !ok {
		return false, fmt.Errorf("OPA allow decision has type %T", results[0].Expressions[0].Value)
	}

	return allowed, nil
}

func bearerToken(header string) (string, bool) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return "", false
	}

	token = strings.TrimSpace(token)
	return token, token != ""
}

func writeJSONError(w http.ResponseWriter, status int, code string, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{
		Error:   code,
		Message: message,
	})
}
