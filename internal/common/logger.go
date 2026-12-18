package common

import (
	"fmt"
	"log/slog"
	"os"
)

// InitLogger initializes the process-wide slog logger. 显式指定 file 时打开失败
// 返回错误，由调用方决定退出；不能静默退回 stdout（systemd/nohup 下 stdout
// 常被丢弃，会让运维误以为文件日志已启用）。
func InitLogger(level, file string, maxSizeMB, maxBackups int) error {
	opts := &slog.HandlerOptions{Level: parseLogLevel(level)}

	var handler slog.Handler
	if file == "" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		writer, err := NewRotatingFileWriter(file, maxSizeMB, maxBackups)
		if err != nil {
			return fmt.Errorf("open log file %s: %w", file, err)
		}
		handler = slog.NewJSONHandler(writer, opts)
	}

	slog.SetDefault(slog.New(handler))
	return nil
}

func parseLogLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
