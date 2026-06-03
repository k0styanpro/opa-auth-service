package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestMiddlewareAllowsReaderGet(t *testing.T) {
	authorizer := newTestAuthorizer(t)
	token := newTestToken(t, []string{"reader"})

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	authorizer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want %d, body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if rec.Body.String() != "ok" {
		t.Fatalf("body = %q; want %q", rec.Body.String(), "ok")
	}
}

func TestMiddlewareForbidsUnknownRole(t *testing.T) {
	authorizer := newTestAuthorizer(t)
	token := newTestToken(t, []string{"guest"})
	nextCalled := false

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	authorizer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)

	if nextCalled {
		t.Fatal("next handler was called")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d; want %d, body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}

	var body errorResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response body: %v", err)
	}
	if body.Error != "forbidden" {
		t.Fatalf("error = %q; want %q", body.Error, "forbidden")
	}
	if body.Message == "" {
		t.Fatal("message is empty")
	}
}

func newTestAuthorizer(t *testing.T) *Authorizer {
	t.Helper()

	policy, err := os.ReadFile("../../policy/authz.rego")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}

	authorizer, err := NewAuthorizer(context.Background(), "authz.rego", string(policy), testSecret)
	if err != nil {
		t.Fatalf("new authorizer: %v", err)
	}

	return authorizer
}

func newTestToken(t *testing.T, roles []string) string {
	t.Helper()

	token, err := CreateToken(testSecret, roles)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	return token
}

var testSecret = []byte("test-secret")
