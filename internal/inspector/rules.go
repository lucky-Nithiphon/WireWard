package inspector

import (
	"regexp"
	"strings"
)

// Finding เก็บรายละเอียดเมื่อตรวจพบการโจมตี เพื่อส่งต่อไปบันทึก Log และตอบกลับ HTTP 403
type Finding struct {
	Vector     string
	AttackType string
	RuleID     string
	Detail     string
	Matched    string
}

// Rule โครงสร้างกฎแต่ละข้อ พร้อมฟังก์ชัน preFilter สำหรับทำ Fast-Path ข้าม Regex
type Rule struct {
	ID         string
	AttackType string
	Detail     string
	PreFilter  func(lower string) bool
	Patterns   []*regexp.Regexp
}

// badUserAgents รายชื่อเครื่องมือสแกนและเจาะระบบอัตโนมัติที่นิยมใช้
var badUserAgents = []string{
	"sqlmap",
	"nikto",
	"dirbuster",
	"gobuster",
	"ffuf",
	"nuclei",
	"acunetix",
	"nessus",
	"masscan",
	"wpscan",
	"zgrab",
}

// defaultRules รวมกฎตรวจจับหลักที่คอมไพล์ไว้ครั้งเดียวตอนเริ่มโปรแกรม (Go RE2 = Linear Time O(n))
func defaultRules() []Rule {
	return []Rule{
		{
			ID:         "WW-SQLI-001",
			AttackType: "SQL_INJECTION",
			Detail:     "SQL injection pattern detected",
			PreFilter: func(lower string) bool {
				return strings.ContainsAny(lower, "'\"=()") ||
					strings.Contains(lower, "union") ||
					strings.Contains(lower, "select") ||
					strings.Contains(lower, "drop") ||
					strings.Contains(lower, "delete") ||
					strings.Contains(lower, "insert")
			},
			Patterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)(?:'|")\s*(?:or|and)\s+(?:'?\w+'?\s*=\s*'?\w+'?|\d+\s*=\s*\d+|true)`),
				regexp.MustCompile(`(?i)\bunion\b(?:\s+all)?\s+\bselect\b`),
				regexp.MustCompile(`(?i)\b(?:select\s+.+\s+from|insert\s+into|delete\s+from|drop\s+(?:table|database))\b`),
				regexp.MustCompile(`(?i)(?:sleep\(\d+\)|benchmark\(|waitfor\s+delay|'\s*(?:--|#|/\*))`),
			},
		},
		{
			ID:         "WW-XSS-001",
			AttackType: "XSS",
			Detail:     "Cross-Site Scripting (XSS) payload detected",
			PreFilter: func(lower string) bool {
				return strings.ContainsAny(lower, "<") ||
					strings.Contains(lower, "javascript:") ||
					(strings.Contains(lower, "on") && strings.Contains(lower, "="))
			},
			Patterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)<\s*(?:script|iframe|object|embed|svg|math)\b`),
				regexp.MustCompile(`(?i)\bon(?:error|load|click|mouseover|focus|blur|submit)\s*=`),
				regexp.MustCompile(`(?i)javascript\s*:`),
			},
		},
		{
			ID:         "WW-PT-001",
			AttackType: "PATH_TRAVERSAL",
			Detail:     "Path traversal or sensitive file access detected",
			PreFilter: func(lower string) bool {
				return strings.Contains(lower, "..") ||
					strings.Contains(lower, "/etc/") ||
					strings.Contains(lower, "/proc/") ||
					strings.Contains(lower, "win.ini") ||
					strings.Contains(lower, ".env") ||
					strings.Contains(lower, ".git/")
			},
			Patterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)(?:\.\./|\.\.\\)`),
				regexp.MustCompile(`(?i)(?:/etc/(?:passwd|shadow)|/proc/self/environ|windows\\win\.ini|/\.(?:env|git/config))`),
			},
		},
		{
			ID:         "WW-CMDI-001",
			AttackType: "COMMAND_INJECTION",
			Detail:     "OS command injection pattern detected",
			PreFilter: func(lower string) bool {
				return strings.ContainsAny(lower, ";|&`$(")
			},
			Patterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)(?:;|&&|\|\||\||\s&\s|` + "`" + `|\$\()\s*(?:cat|ls|id|whoami|uname|pwd|nc|ncat|bash|sh|curl|wget|cmd(?:\.exe)?|powershell|dir|type)\b`),
			},
		},
	}
}