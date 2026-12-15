package handlers

import "testing"

func TestRedactLogPathTruncatesShareID(t *testing.T) {
	const id = "abcdefghijklmnopqrstuvwxyz0123456789ABCDE"
	got := redactLogPath("/api/public/shares/" + id + "/chunks/3?x=1")
	want := "/api/public/shares/abcdefgh.../chunks/3?x=1"
	if got != want {
		t.Fatalf("public path: got %q want %q", got, want)
	}
	got = redactLogPath("/shared/" + id)
	want = "/shared/abcdefgh..."
	if got != want {
		t.Fatalf("page path: got %q want %q", got, want)
	}
	if redactLogPath("/api/files") != "/api/files" {
		t.Fatal("unrelated path was modified")
	}
}

func TestShareLogRefLeavesAuthKeys(t *testing.T) {
	key := "auth_register_abc123"
	if shareLogRef(key) != key {
		t.Fatalf("auth key was truncated: %s", shareLogRef(key))
	}
}
