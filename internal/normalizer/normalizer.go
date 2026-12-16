package normalizer

import (
	"html"
	"strings"
)

const defaultMaxRounds = 5

// Normalize ถอดรหัสการพรางตัวหลายชั้น (URL Encoding, HTML Entities, Null Byte)
// เพื่อเปิดเผยข้อความจริงก่อนส่งให้ WAF Inspector ตรวจสอบ
func Normalize(raw string) string {
	if raw == "" {
		return ""
	}

	current := raw
	for i := 0; i < defaultMaxRounds; i++ {
		decoded := decodeSinglePass(current)
		if decoded == current {
			break
		}
		current = decoded
	}

	return cleanControlAndSpaces(current)
}

// decodeSinglePass ถอดรหัส 1 รอบ: Lenient URL Decode -> HTML Entity -> ลบ Null Byte
func decodeSinglePass(s string) string {
	s = unescapeLenient(s)
	if strings.ContainsRune(s, '&') {
		s = html.UnescapeString(s)
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}

// unescapeLenient ถอดรหัส %XX และ + แบบยืดหยุ่น (ไม่ยกเลิกทั้งประโยคหากเจอ % ที่ไม่สมบูรณ์)
func unescapeLenient(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) {
				hi := fromHex(s[i+1])
				lo := fromHex(s[i+2])
				if hi >= 0 && lo >= 0 {
					b.WriteByte(byte(hi<<4 | lo))
					i += 2
					continue
				}
			}
			// เก็บ '%' ไว้ตามเดิมหากไม่ใช่เลขฐาน 16 (เช่น "50% off" หรือแฮกเกอร์จงใจใส่ "%ZZ" หลอกให้ Error)
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}

	return b.String()
}

// fromHex แปลงตัวอักษรเลขฐาน 16 ('0'-'9', 'a'-'f', 'A'-'F') เป็นค่าตัวเลข 0-15
func fromHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

// cleanControlAndSpaces ยุบช่องว่างซ้ำ แท็บ และการขึ้นบรรทัดใหม่ให้เหลือช่องว่างเดียว
func cleanControlAndSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	inSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0 {
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteByte(c)
		inSpace = false
	}

	res := b.String()
	if len(res) > 0 && res[len(res)-1] == ' ' {
		return res[:len(res)-1]
	}
	return res
}