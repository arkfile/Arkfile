package billing

import (
	"strings"
	"testing"
)

func TestValidBridgeIdentifierBoundaries(t *testing.T) {
	ok160 := "subchk_" + strings.Repeat("a", 160-len("subchk_"))
	tooLong := ok160 + "a"
	cases := []struct {
		value  string
		prefix string
		want   bool
	}{
		{ok160, "subchk_", true},
		{tooLong, "subchk_", false},
		{"sub_" + strings.Repeat("b", 160-len("sub_")), "sub_", true},
		{"sub_" + strings.Repeat("b", 161-len("sub_")), "sub_", false},
		{"evt_" + strings.Repeat("c", 160-len("evt_")), "evt_", true},
		{"evt_" + strings.Repeat("c", 161-len("evt_")), "evt_", false},
		{"subchk_", "subchk_", false},
		{"sub_", "sub_", false},
		{"evt_", "evt_", false},
		{"subchk_ok.id", "subchk_", false},
		{"subchk_ok/id", "subchk_", false},
		{"subchk_ok id", "subchk_", false},
		{"subchk_café", "subchk_", false},
		{"SUBCHK_ok", "subchk_", false},
		{"subchk_ok-ID_9", "subchk_", true},
	}
	for _, tc := range cases {
		if got := validBridgeIdentifier(tc.value, tc.prefix); got != tc.want {
			t.Fatalf("validBridgeIdentifier(%q, %q) = %v, want %v", tc.value, tc.prefix, got, tc.want)
		}
	}
}
