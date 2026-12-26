package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// The Python loopback tests read the same cases. Compare the outcome of one
// exchange separately from the engines' different background retry policies.
func TestRefreshContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/refresh_contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Outcome string
		Status        int
		Body          json.RawMessage
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatal("invalid fixtures", err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			dir, path, doc := refreshFixture(t)
			next := refreshJWT("acct", time.Now().Unix()+3600)
			calls := 0
			err := diskRefreshWith(context.Background(), dir, "acct", refreshMock(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.Status == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return refreshResponse(tc.Status, strings.ReplaceAll(string(tc.Body), "$new", next)), nil
			}))
			var saved map[string]any
			data, ok := localRead(path)
			if !ok || json.Unmarshal(data, &saved) != nil || calls != 1 {
				t.Fatal("expected one exchange and readable state", calls)
			}
			_, revoked := err.(refreshRevocation)
			success := tc.Outcome == "rotated" || tc.Outcome == "retained"
			if (err == nil) != success || revoked != (tc.Outcome == "revoked") || saved["enabled"] != !revoked {
				t.Fatalf("unexpected state for %s: %v", tc.Name, err)
			}
			access, refresh := doc["accessToken"], doc["refreshToken"]
			if success {
				access = next
			}
			if tc.Outcome == "rotated" {
				refresh = "next"
			}
			if saved["accessToken"] != access || saved["refreshToken"] != refresh {
				t.Fatal("unexpected credential update")
			}
		})
	}
}
