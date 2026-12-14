package config

import (
	"encoding/json"
	"os"
)

// Config เก็บค่าตั้งต้นทั้งหมดของ WireWard WAF
type Config struct {
	ListenAddr          string `json:"listen_addr"`
	UpstreamURL         string `json:"upstream_url"`
	LogFile             string `json:"log_file"`
	ConsoleFormat       string `json:"console_format"`
	InspectionTimeoutMs int    `json:"inspection_timeout_ms"`
	FailOpen            bool   `json:"fail_open"`
}

// DefaultConfig คืนค่ามาตรฐานกรณีไม่พบไฟล์ตั้งค่า
func DefaultConfig() *Config {
	return &Config{
		ListenAddr:          ":8080",
		UpstreamURL:         "http://127.0.0.1:8000",
		LogFile:             "wireward_security.jsonl",
		ConsoleFormat:       "pretty",
		InspectionTimeoutMs: 5,
		FailOpen:            true,
	}
}

// Load อ่านไฟล์ JSON Config และแปลงเป็น Struct
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}