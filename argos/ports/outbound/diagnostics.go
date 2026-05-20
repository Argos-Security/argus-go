package outbound

import "log"

// Diagnostics is the outbound port for SDK logs. Host apps can swap any logger.
type Diagnostics interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// LogDiagnostics is the default — forwards to the stdlib `log` package.
type LogDiagnostics struct{}

func (LogDiagnostics) Infof(f string, a ...interface{})  { log.Printf("[Argos-SDK] INFO  "+f, a...) }
func (LogDiagnostics) Warnf(f string, a ...interface{})  { log.Printf("[Argos-SDK] WARN  "+f, a...) }
func (LogDiagnostics) Errorf(f string, a ...interface{}) { log.Printf("[Argos-SDK] ERROR "+f, a...) }

// NullDiagnostics swallows everything — useful in tests.
type NullDiagnostics struct{}

func (NullDiagnostics) Infof(string, ...interface{})  {}
func (NullDiagnostics) Warnf(string, ...interface{})  {}
func (NullDiagnostics) Errorf(string, ...interface{}) {}
