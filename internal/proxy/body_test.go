package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestShouldInspectBody(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		contentType string
		body        string
		want        bool
	}{
		{"POST JSON", http.MethodPost, "application/json; charset=utf-8", `{"a":1}`, true},
		{"POST Form Data", http.MethodPost, "application/x-www-form-urlencoded", "user=admin", true},
		{"POST No Content-Type", http.MethodPost, "", "raw payload", true},
		{"POST Binary Image Skip", http.MethodPost, "image/png", "binarydata", false},
		{"GET Request Skip", http.MethodGet, "application/json", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, "/api/test", bodyReader)
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			if got := ShouldInspectBody(req); got != tc.want {
				t.Errorf("ShouldInspectBody() = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestReadAndRestoreBody_SuccessAndReplay(t *testing.T) {
	payload := `{"username":"admin","bio":"hello world"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(payload))

	// 1. WAF อ่าน Body เพื่อนำไปตรวจสอบ
	inspected, err := ReadAndRestoreBody(req, 1024)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(inspected) != payload {
		t.Fatalf("inspected body = %q; want %q", string(inspected), payload)
	}

	// 2. จำลอง Backend (Upstream) อ่าน r.Body อีกรอบ — ต้องได้ข้อมูลครบเหมือนเดิมเป๊ะ
	backendBytes, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("backend failed to read restored body: %v", err)
	}
	if string(backendBytes) != payload {
		t.Errorf("restored body = %q; want %q", string(backendBytes), payload)
	}
}

func TestReadAndRestoreBody_TooLargeFastReject(t *testing.T) {
	bigPayload := strings.Repeat("A", 200)
	req := httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader(bigPayload))

	_, err := ReadAndRestoreBody(req, 100)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestReadAndRestoreBody_SpoofedChunkedLengthBlocked(t *testing.T) {
	// จำลองแฮกเกอร์ส่งแบบ Chunked (ContentLength = -1) เพื่อหลบ Fast-Reject
	bigPayload := strings.Repeat("B", 200)
	req := httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader(bigPayload))
	req.ContentLength = -1

	_, err := ReadAndRestoreBody(req, 100)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("expected ErrBodyTooLarge for chunked body, got %v", err)
	}
}