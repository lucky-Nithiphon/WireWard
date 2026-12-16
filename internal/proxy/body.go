package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
)

// DefaultMaxBodyBytes กำหนดเพดานสูงสุดในการดึง Body มาสแกนที่ 1 MB (1,048,576 bytes)
const DefaultMaxBodyBytes int64 = 1 << 20

// ErrBodyTooLarge แจ้งเตือนเมื่อแฮกเกอร์หรือผู้ใช้ส่ง Body ใหญ่เกินเพดานที่กำหนด
var ErrBodyTooLarge = errors.New("request body exceeds max inspection size")

// ShouldInspectBody ตรวจสอบว่า Request นี้มี Body ที่ควรดึงมาสแกนหรือไม่
func ShouldInspectBody(r *http.Request) bool {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return false
	}

	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		// อนุญาตให้ตรวจ Content-Type ต่อ
	default:
		return false
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if ct == "" {
		return true // หากไม่ได้ระบุ Content-Type ให้สแกนไว้ก่อนเพื่อความปลอดภัย
	}

	// สแกนเฉพาะข้อมูลข้อความ/API ข้ามไฟล์ Binary เช่น รูปภาพหรือวิดีโอเพื่อประหยัด CPU
	inspectableTypes := []string{
		"application/json",
		"application/x-www-form-urlencoded",
		"application/xml",
		"application/graphql",
		"text/",
	}
	for _, prefix := range inspectableTypes {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}

	return false
}

// ReadAndRestoreBody อ่าน Request Body โดยจำกัดขนาดไม่เกิน maxBytes
// แล้วสร้าง Stream ใหม่ใส่คืนกลับไปใน r.Body เพื่อให้ Backend อ่านต่อได้ครบทุกไบต์
func ReadAndRestoreBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}

	// Fast-Reject: ถ้า Header ระบุ Content-Length เกินเพดานอยู่แล้ว ให้ปฏิเสธทันทีโดยไม่ต้องอ่าน
	if r.ContentLength > maxBytes {
		return nil, ErrBodyTooLarge
	}

	origBody := r.Body
	defer origBody.Close()

	// อ่านได้สูงสุดแค่ maxBytes + 1 ไบต์ เพื่อดักจับกรณีแฮกเกอร์โกหก Content-Length หรือใช้ Chunked Encoding
	limited := io.LimitReader(origBody, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}

	if int64(len(data)) > maxBytes {
		return nil, ErrBodyTooLarge
	}

	// คืนชีพ Stream ให้ r.Body เพื่อให้ ReverseProxy ส่งต่อไปยัง Backend ได้ตามปกติ
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}