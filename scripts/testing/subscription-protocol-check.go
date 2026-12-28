//go:build ignore

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/arkfile/Arkfile/subbridge"
)

func main() {
	if len(os.Args) < 2 {
		fatalf("usage: subscription-protocol-check <verify-start|verify-portal|fetch-snapshot|sign-callback> ...")
	}
	switch os.Args[1] {
	case "verify-start":
		if err := verifyStart(os.Args[2:]); err != nil {
			fatalf("%v", err)
		}
	case "verify-portal":
		if err := verifyPortal(os.Args[2:]); err != nil {
			fatalf("%v", err)
		}
	case "fetch-snapshot":
		if err := fetchSnapshot(os.Args[2:]); err != nil {
			fatalf("%v", err)
		}
	case "sign-callback":
		if err := signCallback(os.Args[2:]); err != nil {
			fatalf("%v", err)
		}
	default:
		fatalf("unknown command %q", os.Args[1])
	}
}

func verifyStart(args []string) error {
	flags, err := parseFlags(args, "pairing-root", "checkout-url", "checkout-id", "plan-id", "forbid-username")
	if err != nil {
		return err
	}
	keys, err := subbridge.DeriveKeys(flags["pairing-root"])
	if err != nil {
		return err
	}
	parsed, err := url.Parse(flags["checkout-url"])
	if err != nil {
		return fmt.Errorf("parse checkout_url: %w", err)
	}
	token := parsed.Query().Get("token")
	if token == "" {
		return fmt.Errorf("checkout_url missing token")
	}
	payload, err := subbridge.VerifyStartToken(keys.Token, token)
	if err != nil {
		return fmt.Errorf("verify start token: %w", err)
	}
	if payload.CheckoutID != flags["checkout-id"] {
		return fmt.Errorf("token checkout_id %q, want %q", payload.CheckoutID, flags["checkout-id"])
	}
	if payload.PlanID != flags["plan-id"] {
		return fmt.Errorf("token plan_id %q, want %q", payload.PlanID, flags["plan-id"])
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return fmt.Errorf("invalid token format")
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode token payload: %w", err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(body, &fields); err != nil {
		return fmt.Errorf("parse token payload: %w", err)
	}
	allowed := map[string]struct{}{
		"checkout_id": {},
		"plan_id":     {},
		"return_url":  {},
		"iat":         {},
		"exp":         {},
	}
	if len(fields) != len(allowed) {
		return fmt.Errorf("start token fields %v are not the protocol set", fields)
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("start token contains unexpected field %q", key)
		}
	}
	lowerBody := strings.ToLower(string(body))
	for _, forbidden := range []string{"username", "email", "account"} {
		if _, ok := fields[forbidden]; ok || strings.Contains(lowerBody, `"`+forbidden+`"`) {
			return fmt.Errorf("start token contains forbidden field %q", forbidden)
		}
	}
	if username := flags["forbid-username"]; username != "" && strings.Contains(string(body), username) {
		return fmt.Errorf("start token contains username")
	}
	fmt.Println(token)
	return nil
}

func verifyPortal(args []string) error {
	flags, err := parseFlags(args, "pairing-root", "portal-url", "subscription-ref", "forbid-username")
	if err != nil {
		return err
	}
	keys, err := subbridge.DeriveKeys(flags["pairing-root"])
	if err != nil {
		return err
	}
	parsed, err := url.Parse(flags["portal-url"])
	if err != nil {
		return fmt.Errorf("parse portal_url: %w", err)
	}
	token := parsed.Query().Get("token")
	if token == "" {
		return fmt.Errorf("portal_url missing token")
	}
	payload, err := subbridge.VerifyPortalToken(keys.Token, token)
	if err != nil {
		return fmt.Errorf("verify portal token: %w", err)
	}
	if payload.SubscriptionRef != flags["subscription-ref"] {
		return fmt.Errorf("token subscription_ref %q, want %q", payload.SubscriptionRef, flags["subscription-ref"])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return fmt.Errorf("invalid token format")
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode token payload: %w", err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(body, &fields); err != nil {
		return fmt.Errorf("parse token payload: %w", err)
	}
	allowed := map[string]struct{}{
		"subscription_ref": {},
		"return_url":       {},
		"iat":              {},
		"exp":              {},
	}
	if len(fields) != len(allowed) {
		return fmt.Errorf("portal token fields %v are not the protocol set", fields)
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("portal token contains unexpected field %q", key)
		}
	}
	lowerBody := strings.ToLower(string(body))
	for _, forbidden := range []string{"username", "email", "account"} {
		if _, ok := fields[forbidden]; ok || strings.Contains(lowerBody, `"`+forbidden+`"`) {
			return fmt.Errorf("portal token contains forbidden field %q", forbidden)
		}
	}
	if username := flags["forbid-username"]; username != "" && strings.Contains(string(body), username) {
		return fmt.Errorf("portal token contains username")
	}
	fmt.Println(token)
	return nil
}

func fetchSnapshot(args []string) error {
	flags, err := parseFlags(args, "bridge-url", "pairing-root", "subscription-ref")
	if err != nil {
		return err
	}
	keys, err := subbridge.DeriveKeys(flags["pairing-root"])
	if err != nil {
		return err
	}
	snapshot, err := subbridge.FetchSubscriptionSnapshot(flags["bridge-url"], keys.Reconcile, flags["subscription-ref"])
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(snapshot.Body, '\n'))
	return err
}

func signCallback(args []string) error {
	flags, err := parseFlags(args, "pairing-root", "body-file")
	if err != nil {
		return err
	}
	keys, err := subbridge.DeriveKeys(flags["pairing-root"])
	if err != nil {
		return err
	}
	body, err := os.ReadFile(flags["body-file"])
	if err != nil {
		return err
	}
	fmt.Println(subbridge.SignWebhook(keys.Callback, body))
	return nil
}

func parseFlags(args []string, required ...string) (map[string]string, error) {
	flags := make(map[string]string, len(required))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") || i+1 >= len(args) {
			return nil, fmt.Errorf("invalid argument %q", arg)
		}
		flags[strings.TrimPrefix(arg, "--")] = args[i+1]
		i++
	}
	for _, key := range required {
		if strings.TrimSpace(flags[key]) == "" {
			return nil, fmt.Errorf("--%s is required", key)
		}
	}
	return flags, nil
}

func fatalf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
