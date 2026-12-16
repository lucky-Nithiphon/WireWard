package inspector

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/lucky-nithiphon/wireward/internal/normalizer"
)

// Engine ตัวเครื่องยนต์หลักสำหรับตรวจสอบ HTTP Request ทุกมิติ
type Engine struct {
	rules []Rule
}

// NewEngine สร้าง Engine พร้อมคอมไพล์กฎทั้งหมดไว้ล่วงหน้า
func NewEngine() *Engine {
	return &Engine{
		rules: defaultRules(),
	}
}

// InspectRequest ไล่ตรวจ HTTP Request ครบ 5 จุด: User-Agent, Path, Query, Headers และ Body
// คืนค่า (*Finding, nil) หากพบการโจมตี, (nil, nil) หากปลอดภัย หรือ (nil, ctx.Err()) หากหมดเวลาตรวจ
func (e *Engine) InspectRequest(ctx context.Context, r *http.Request, body []byte) (*Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 1. ตรวจ User-Agent หาเครื่องมือสแกนอัตโนมัติ (Fast String Match)
	if ua := r.UserAgent(); ua != "" {
		if f := e.inspectUserAgent(ua); f != nil {
			return f, nil
		}
	}

	// 2. ตรวจ URL Path (ถอดรหัสซ้อนชั้นก่อนสแกน)
	if rawPath := r.URL.EscapedPath(); rawPath != "" {
		if f := e.scanText("URL_PATH", rawPath); f != nil {
			return f, nil
		}
	}

	// 3. ตรวจ Query Parameters
	if rawQuery := r.URL.RawQuery; rawQuery != "" {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f := e.scanText("QUERY_PARAM", rawQuery); f != nil {
			return f, nil
		}
	}

	// 4. ตรวจ HTTP Headers ที่แฮกเกอร์มักใช้ซ่อน Payload
	inspectHeaders := []struct {
		name   string
		vector string
	}{
		{"Referer", "HEADER_REFERER"},
		{"Cookie", "HEADER_COOKIE"},
		{"X-Forwarded-For", "HEADER_XFF"},
	}
	for _, h := range inspectHeaders {
		if val := r.Header.Get(h.name); val != "" {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if f := e.scanText(h.vector, val); f != nil {
				return f, nil
			}
		}
	}

	// 5. ตรวจ HTTP Request Body (JSON / Form Data)
	if len(body) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f := e.scanText("REQUEST_BODY", string(body)); f != nil {
			return f, nil
		}
	}

	return nil, nil
}

func (e *Engine) inspectUserAgent(ua string) *Finding {
	lowerUA := strings.ToLower(ua)
	for _, tool := range badUserAgents {
		if strings.Contains(lowerUA, tool) {
			return &Finding{
				Vector:     "HEADER_USER_AGENT",
				AttackType: "AUTOMATED_SCANNER",
				RuleID:     "WW-UA-001",
				Detail:     fmt.Sprintf("Automated scanner User-Agent detected: %s", tool),
				Matched:    truncate(ua, 120),
			}
		}
	}
	return nil
}

func (e *Engine) scanText(vector, raw string) *Finding {
	normalized := normalizer.Normalize(raw)
	if normalized == "" {
		return nil
	}
	lower := strings.ToLower(normalized)

	for _, rule := range e.rules {
		// Fast-Path: หากไม่พบอักขระหรือคำต้องสงสัยเบื้องต้น ให้ข้ามการรัน Regex ของกฎนี้ทันที
		if rule.PreFilter != nil && !rule.PreFilter(lower) {
			continue
		}

		for _, re := range rule.Patterns {
			if loc := re.FindString(normalized); loc != "" {
				return &Finding{
					Vector:     vector,
					AttackType: rule.AttackType,
					RuleID:     rule.ID,
					Detail:     rule.Detail,
					Matched:    truncate(loc, 120),
				}
			}
		}
	}

	return nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}