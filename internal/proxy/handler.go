package proxy

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/lucky-nithiphon/wireward/internal/config"
	"github.com/lucky-nithiphon/wireward/internal/inspector"
	"github.com/lucky-nithiphon/wireward/internal/logger"
)

// NewHandler สร้าง Reverse Proxy พร้อม WAF Inspection Pipeline สำหรับ Edge Gateway
func NewHandler(cfg *config.Config, secLogger *logger.SecurityLogger) (http.Handler, error) {
	targetURL, err := url.Parse(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}

	reverseProxy := httputil.NewSingleHostReverseProxy(targetURL)

	// ปรับจูน Transport แทนค่า Default ของ Go (ซึ่งเปิด Idle Conn ไว้แค่ 2 เส้นต่อ Host)
	reverseProxy.Transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// ปรับ Host Header ให้ตรงกับเซิร์ฟเวอร์ปลายทาง
	originalDirector := reverseProxy.Director
	reverseProxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = targetURL.Host
	}

	// จัดการกรณี Backend ล่มหรือไม่เปิดทำงาน ให้ตอบกลับ JSON 502 แทนหน้าว่าง
	reverseProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("[WireWard | ERROR] Upstream unreachable: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{
			"error":    "Bad Gateway",
			"message":  "Upstream backend service is currently unavailable.",
			"trace_id": r.Header.Get("X-Request-ID"),
		})
	}

	// สร้าง WAF Inspection Engine ไว้ครั้งเดียวตอนเริ่มระบบ (Pre-compiled Regex)
	engine := inspector.NewEngine()

	// Middleware Pipeline ชั้นนอกสุดที่รับทุก HTTP Request
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		clientIP := extractClientIP(r)

		// 1. สร้างหรือส่งต่อ X-Request-ID สำหรับแกะรอยข้ามระบบ (WireWard -> PyWard -> LogSentry)
		traceID := r.Header.Get("X-Request-ID")
		if traceID == "" {
			traceID = logger.NewID("trc")
			r.Header.Set("X-Request-ID", traceID)
		}
		w.Header().Set("X-Request-ID", traceID)

		// 2. อ่านและคืนค่า HTTP Request Body (เฉพาะ POST/PUT/PATCH/DELETE ที่เป็นข้อความ)
		var bodyBytes []byte
		if ShouldInspectBody(r) {
			var err error
			bodyBytes, err = ReadAndRestoreBody(r, DefaultMaxBodyBytes)
			if err != nil {
				if errors.Is(err, ErrBodyTooLarge) {
					eventID := logger.NewID("ww")
					secLogger.LogEvent(logger.SecurityEvent{
						EventID:          eventID,
						TraceID:          traceID,
						ClientIP:         clientIP,
						Method:           r.Method,
						Path:             r.URL.Path,
						InspectionVector: "REQUEST_BODY",
						AttackType:       "PAYLOAD_TOO_LARGE",
						RuleID:           "WW-BODY-001",
						Action:           "BLOCKED",
						StatusCode:       http.StatusRequestEntityTooLarge,
						LatencyUs:        time.Since(start).Microseconds(),
						Detail:           "Request body exceeded max inspection limit (1 MB)",
					})
					writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
						"error":    "Payload Too Large",
						"message":  "Request body exceeds WireWard maximum inspection size.",
						"event_id": eventID,
						"trace_id": traceID,
					})
					return
				}

				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":    "Bad Request",
					"message":  "Failed to read request body.",
					"trace_id": traceID,
				})
				return
			}
		}

		// 3. ตรวจสอบความปลอดภัยทุกมิติ (User-Agent, Path, Query, Headers, Body)
		finding, err := engine.InspectRequest(r.Context(), r, bodyBytes)
		if err != nil {
			log.Printf("[WireWard | WARN] Inspection interrupted: %v (Trace=%s)", err, traceID)
		}

		if finding != nil {
			eventID := logger.NewID("ww")
			secLogger.LogEvent(logger.SecurityEvent{
				EventID:          eventID,
				TraceID:          traceID,
				ClientIP:         clientIP,
				Method:           r.Method,
				Path:             r.URL.Path,
				Payload:          finding.Matched,
				InspectionVector: finding.Vector,
				AttackType:       finding.AttackType,
				RuleID:           finding.RuleID,
				Action:           "BLOCKED",
				StatusCode:       http.StatusForbidden,
				LatencyUs:        time.Since(start).Microseconds(),
				Detail:           finding.Detail,
			})
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":    "Forbidden",
				"message":  "Request blocked by WireWard WAF due to security policy violation.",
				"rule_id":  finding.RuleID,
				"event_id": eventID,
				"trace_id": traceID,
			})
			return
		}

		// 4. หากปลอดภัยทั้งหมด ส่งต่อทราฟฟิกไปยัง Backend Server
		reverseProxy.ServeHTTP(w, r)

		log.Printf("[WireWard | PASS] %s %s | IP=%s | Trace=%s | %d us",
			r.Method, r.URL.RequestURI(), clientIP, traceID, time.Since(start).Microseconds())
	}), nil
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// extractClientIP ตัดเลขพอร์ตท้าย RemoteAddr ออกให้เหลือแค่ IP ล้วน เช่น "127.0.0.1:54321" -> "127.0.0.1"
func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}