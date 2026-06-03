package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"opa-auth-service/internal/auth"
)

func main() {
	rolesFlag := flag.String("roles", "reader", "comma-separated roles to put into the JWT")
	flag.Parse()

	roles := splitRoles(*rolesFlag)
	if len(roles) == 0 {
		log.Fatal("at least one role is required")
	}

	token, err := auth.CreateToken([]byte(requiredEnv("JWT_SECRET")), roles)
	if err != nil {
		log.Fatalf("create token: %v", err)
	}

	fmt.Println(token)
}

func splitRoles(raw string) []string {
	parts := strings.Split(raw, ",")
	roles := make([]string, 0, len(parts))
	for _, part := range parts {
		role := strings.TrimSpace(part)
		if role != "" {
			roles = append(roles, role)
		}
	}

	return roles
}

func requiredEnv(key string) string {
	value := os.Getenv(key)
	if value == "" {
		log.Fatalf("%s is required", key)
	}

	return value
}
