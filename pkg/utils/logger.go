package utils

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// ANSI color codes
const (
	colorReset   = "\033[0m"
	colorRed     = "\033[0;31m"
	colorGreen   = "\033[0;32m"
	colorYellow  = "\033[1;33m"
	colorCyan    = "\033[0;36m"
	colorMagenta = "\033[0;35m"
	colorBold    = "\033[1m"
)

// Logger writes to both stdout and a log file
type Logger struct {
	mu      sync.Mutex
	logFile *os.File
}

// NewLogger creates a logger writing to the given file path
func NewLogger(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &Logger{logFile: f}, nil
}

func (l *Logger) Close() {
	if l.logFile != nil {
		l.logFile.Close()
	}
}

func (l *Logger) write(color, prefix, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := time.Now().Format("15:04:05")
	colored := fmt.Sprintf("%s%s [%s] %s%s\n", color, prefix, ts, msg, colorReset)
	plain := fmt.Sprintf("%s [%s] %s\n", prefix, ts, msg)
	fmt.Print(colored)
	if l.logFile != nil {
		fmt.Fprint(l.logFile, plain)
	}
}

func (l *Logger) Info(msg string)    { l.write(colorCyan,    "[*]",    msg) }
func (l *Logger) Success(msg string) { l.write(colorGreen,   "[+]",    msg) }
func (l *Logger) Warn(msg string)    { l.write(colorYellow,  "[!]",    msg) }
func (l *Logger) Error(msg string)   { l.write(colorRed,     "[-]",    msg) }
func (l *Logger) Finding(msg string) { l.write(colorMagenta, "[FIND]", msg) }
func (l *Logger) Banner()            { l.write(colorBold,    "=",      "================================================================") }
func (l *Logger) Phase(msg string)   { l.write(colorBold,    ">>>",    msg) }

func (l *Logger) Infof(f string, a ...any)    { l.Info(fmt.Sprintf(f, a...)) }
func (l *Logger) Successf(f string, a ...any) { l.Success(fmt.Sprintf(f, a...)) }
func (l *Logger) Warnf(f string, a ...any)    { l.Warn(fmt.Sprintf(f, a...)) }
func (l *Logger) Errorf(f string, a ...any)   { l.Error(fmt.Sprintf(f, a...)) }
func (l *Logger) Findingf(f string, a ...any) { l.Finding(fmt.Sprintf(f, a...)) }
