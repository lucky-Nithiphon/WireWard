package logger

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// SecurityEvent โครงสร้างเหตุการณ์ความปลอดภัยที่รองรับ LogSentry SIEM
type SecurityEvent struct {
	Timestamp        string `json:"timestamp"`
	Source           string `json:"source"`
	EventID          string `json:"event_id"`
	TraceID          string `json:"trace_id,omitempty"`
	ClientIP         string `json:"client_ip"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	Payload          string `json:"payload,omitempty"`
	InspectionVector string `json:"inspection_vector"`
	AttackType       string `json:"attack_type"`
	RuleID           string `json:"rule_id"`
	Action           string `json:"action"`
	StatusCode       int    `json:"status_code"`
	LatencyUs        int64  `json:"latency_us"`
	Detail           string `json:"detail,omitempty"`
}

// SecurityLogger เขียน Log แบบ Thread-Safe ด้วย sync.Mutex
type SecurityLogger struct {
	mu            sync.Mutex
	logFile       string
	consoleFormat string
}

// NewSecurityLogger สร้างตัวจัดการ Log พร้อมระบุไฟล์ปลายทางและรูปแบบการแสดงผล
func NewSecurityLogger(logFile, consoleFormat string) *SecurityLogger {
	return &SecurityLogger{
		logFile:       logFile,
		consoleFormat: consoleFormat,
	}
}

// NewID สร้างรหัสสุ่มแบบสั้น เช่น "ww-9f8a2b1c" หรือ "trc-1a2b3c4d"
func NewID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}

// LogEvent แสดงผลบนหน้าจอและบันทึกเป็น JSON 1 บรรทัดลงไฟล์ .jsonl
func (l *SecurityLogger) LogEvent(event SecurityEvent) {
	if event.Source == "" {
		event.Source = "wireward-waf"
	}
	if event.EventID == "" {
		event.EventID = NewID("ww")
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().Format(time.RFC3339)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// 1. แสดงผลบน Console
	if l.consoleFormat == "pretty" {
		fmt.Printf("[WireWard | %s] %s (%s)\n", event.Action, event.AttackType, event.RuleID)
		fmt.Printf("  |- Request : %s %s (IP: %s | Trace: %s)\n", event.Method, event.Path, event.ClientIP, event.TraceID)
		fmt.Printf("  |- Target  : %s\n", event.InspectionVector)
		if event.Detail != "" {
			fmt.Printf("  |- Detail  : %s\n", event.Detail)
		}
		fmt.Printf("  \\_ Meta    : HTTP %d | %d us | ID: %s\n", event.StatusCode, event.LatencyUs, event.EventID)
	} else {
		if raw, err := json.Marshal(event); err == nil {
			fmt.Println(string(raw))
		}
	}

	// 2. บันทึกลงไฟล์ .jsonl สำหรับ LogSentry
	if l.logFile != "" {
		raw, err := json.Marshal(event)
		if err != nil {
			return
		}
		f, err := os.OpenFile(l.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			defer f.Close()
			_, _ = f.Write(append(raw, '\n'))
		}
	}
}