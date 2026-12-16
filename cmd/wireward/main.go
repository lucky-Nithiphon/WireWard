package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lucky-nithiphon/wireward/internal/config"
	"github.com/lucky-nithiphon/wireward/internal/logger"
	"github.com/lucky-nithiphon/wireward/internal/proxy"
)

func main() {
	// 1. โหลดไฟล์ตั้งค่า (หากหาไฟล์ไม่เจอ ให้ถอยกลับไปใช้ค่า Default)
	cfg, err := config.Load("configs/config.json")
	if err != nil {
		log.Printf("[WireWard] Warning: using default config (%v)", err)
		cfg = config.DefaultConfig()
	}

	// 2. สร้างตัวบันทึก Security Log และตัวเครื่องยนต์ Reverse Proxy
	secLogger := logger.NewSecurityLogger(cfg.LogFile, cfg.ConsoleFormat)

	handler, err := proxy.NewHandler(cfg, secLogger)
	if err != nil {
		log.Fatalf("[WireWard] Failed to initialize proxy: %v", err)
	}

	// 3. ตั้งค่า HTTP Server พร้อม Timeout ป้องกันการเปิด Connection ค้าง (Slowloris)
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// 4. สตาร์ท Server ใน Goroutine แยก เพื่อให้ Thread หลักรอรับสัญญาณปิดเครื่องได้
	go func() {
		log.Printf("[WireWard] WAF (v0.2.0) listening on %s -> forwarding to %s", cfg.ListenAddr, cfg.UpstreamURL)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[WireWard] Server error: %v", err)
		}
	}()

	// 5. รอรับสัญญาณ Ctrl+C (SIGINT) หรือการสั่งปิด Container จาก Docker (SIGTERM)
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("[WireWard] Shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("[WireWard] Forced shutdown: %v", err)
	}
	log.Println("[WireWard] Stopped.")
}