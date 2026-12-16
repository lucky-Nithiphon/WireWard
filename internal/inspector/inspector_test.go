package inspector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInspectRequest_DetectionsAndFalsePositives(t *testing.T) {
	eng := NewEngine()

	tests := []struct {
		name       string
		method     string
		target     string
		headers    map[string]string
		body       string
		wantRuleID string // ค่าว่าง = ต้องผ่าน (ไม่โดนบล็อก)
		wantVector string
	}{
		// --- True Positives (ต้องบล็อกได้ทั้งหมด) ---
		{
			name:       "Double Encoded SQLi in Query",
			method:     http.MethodGet,
			target:     "/api/users?id=1%2527%2520OR%25201%253D1--",
			wantRuleID: "WW-SQLI-001",
			wantVector: "QUERY_PARAM",
		},
		{
			name:       "UNION SELECT SQLi in Query",
			method:     http.MethodGet,
			target:     "/index.html?id=1%20UNION%20SELECT%201,2,3",
			wantRuleID: "WW-SQLI-001",
			wantVector: "QUERY_PARAM",
		},
		{
			name:       "HTML Entity Encoded XSS in JSON Body",
			method:     http.MethodPost,
			target:     "/api/comments",
			body:       `{"text":"&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;"}`,
			wantRuleID: "WW-XSS-001",
			wantVector: "REQUEST_BODY",
		},
		{
			name:       "Double Encoded Path Traversal",
			method:     http.MethodGet,
			target:     "/download?file=%252e%252e%252fetc%252fpasswd",
			wantRuleID: "WW-PT-001",
			wantVector: "QUERY_PARAM",
		},
		{
			name:       "OS Command Injection in Query",
			method:     http.MethodGet,
			target:     "/ping?host=127.0.0.1%3B%20whoami",
			wantRuleID: "WW-CMDI-001",
			wantVector: "QUERY_PARAM",
		},
		{
			name:       "Automated Scanner User-Agent (sqlmap)",
			method:     http.MethodGet,
			target:     "/health",
			headers:    map[string]string{"User-Agent": "sqlmap/1.8.2#stable"},
			wantRuleID: "WW-UA-001",
			wantVector: "HEADER_USER_AGENT",
		},
		{
			name:       "SQLi Hidden Inside Cookie Header",
			method:     http.MethodGet,
			target:     "/dashboard",
			headers:    map[string]string{"Cookie": "session=abc'; DROP TABLE users;--"},
			wantRuleID: "WW-SQLI-001",
			wantVector: "HEADER_COOKIE",
		},

		// --- False Positive Checks (ทราฟฟิกปกติต้องไม่โดนบล็อก) ---
		{
			name:       "Benign Query With id and dir Params",
			method:     http.MethodGet,
			target:     "/api/v1/products?page=1&id=5&type=shoes&dir=asc",
			headers:    map[string]string{"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
			wantRuleID: "",
		},
		{
			name:       "Benign JSON With Apostrophe and Word Select",
			method:     http.MethodPost,
			target:     "/api/profile",
			body:       `{"name":"O'Connor","bio":"Select your favorite book and enjoy 50% off!"}`,
			headers:    map[string]string{"User-Agent": "Mozilla/5.0"},
			wantRuleID: "",
		},
		{
			name:       "Benign Clean Health Check",
			method:     http.MethodGet,
			target:     "/health",
			wantRuleID: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}

			finding, err := eng.InspectRequest(context.Background(), req, []byte(tc.body))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tc.wantRuleID == "" {
				if finding != nil {
					t.Errorf("FALSE POSITIVE: expected clean, got %+v", finding)
				}
				return
			}

			if finding == nil {
				t.Fatalf("MISSED ATTACK: expected rule %s, got nil", tc.wantRuleID)
			}
			if finding.RuleID != tc.wantRuleID || finding.Vector != tc.wantVector {
				t.Errorf("got (%s, %s); want (%s, %s)", finding.RuleID, finding.Vector, tc.wantRuleID, tc.wantVector)
			}
		})
	}
}

func BenchmarkInspectCleanRequest(b *testing.B) {
	eng := NewEngine()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/products?page=1&id=5&type=shoes&dir=asc", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eng.InspectRequest(ctx, req, nil)
	}
}

func BenchmarkInspectSQLiAttack(b *testing.B) {
	eng := NewEngine()
	req := httptest.NewRequest(http.MethodGet, "/api/users?id=1%2527%2520OR%25201%253D1--", nil)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eng.InspectRequest(ctx, req, nil)
	}
}