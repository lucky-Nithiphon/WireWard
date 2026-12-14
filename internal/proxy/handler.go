package proxy

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/lucky-nithiphon/wireward/internal/config"
	"github.com/lucky-nithiphon/wireward/internal/logger"
)

// NewHandler สร้าง Reverse Proxy ที่ปรับจูน Connection Pool สำหรับ Edge Gateway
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":    "Bad Gateway",
			"message":  "Upstream backend service is currently unavailable.",
			"trace_id": r.Header.Get("X-Request-ID"),
		})
	}

	// Middleware Pipeline ชั้นนอกสุดที่รับทุก HTTP Request
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		clientIP := extractClientIP(r)

		// สร้างหรือส่งต่อ X-Request-ID สำหรับแกะรอยข้ามระบบ (WireWard -> PyWard -> LogSentry)
		traceID := r.Header.Get("X-Request-ID")
		if traceID == "" {
			traceID = logger.NewID("trc")
			r.Header.Set("X-Request-ID", traceID)
		}
		w.Header().Set("X-Request-ID", traceID)

		// หมายเหตุ: ใน Phase 2 เราจะแทรก WAF Inspector & secLogger ตรงจุดนี้ก่อนส่งต่อ
		_ = secLogger

		// ส่งต่อทราฟฟิกไปยัง Backend Server
		reverseProxy.ServeHTTP(w, r)

		log.Printf("[WireWard | PASS] %s %s | IP=%s | Trace=%s | %d us",
			r.Method, r.URL.RequestURI(), clientIP, traceID, time.Since(start).Microseconds())
	}), nil
}

// extractClientIP ตัดเลขพอร์ตท้าย RemoteAddr ออกให้เหลือแค่ IP ล้วน เช่น "127.0.0.1:54321" -> "127.0.0.1"
func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}