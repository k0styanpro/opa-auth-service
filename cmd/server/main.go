package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"opa-auth-service/internal/auth"
)

const (
	defaultAddr       = ":8080"
	defaultPolicyPath = "policy/authz.rego"
)

func main() {
	addr := envOrDefault("ADDR", defaultAddr)
	policyPath := envOrDefault("POLICY_PATH", defaultPolicyPath)
	jwtSecret := requiredEnv("JWT_SECRET")

	policy, err := os.ReadFile(policyPath)
	if err != nil {
		log.Fatalf("read policy %s: %v", policyPath, err)
	}

	authorizer, err := auth.NewAuthorizer(
		context.Background(),
		filepath.Base(policyPath),
		string(policy),
		[]byte(jwtSecret),
	)
	if err != nil {
		log.Fatalf("create authorizer: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/resource", authorizer.Middleware(http.HandlerFunc(resourceHandler)))

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("listening on %s", addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen and serve: %v", err)
	}
}

func resourceHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
			"error":   "method_not_allowed",
			"message": "resource supports GET only",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "resource granted",
	})
}

func writeJSON(w http.ResponseWriter, status int, body map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func envOrDefault(key string, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}

func requiredEnv(key string) string {
	value := os.Getenv(key)
	if value == "" {
		log.Fatalf("%s is required", key)
	}

	return value
}
