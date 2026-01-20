// Package engine provides the FFI bridge to the Rust scanner
package engine

/*
#cgo LDFLAGS: -L${SRCDIR}/../../../engine/target/release -lredact_engine -ldl -lm -lpthread
#cgo CFLAGS: -I${SRCDIR}/../../../engine

#include <stdlib.h>
#include <stdint.h>

typedef struct {
    uint8_t* data;
    size_t len;
    size_t cap;
    int32_t redaction_count;
    int32_t error_code;
} ScrubResult;

extern int32_t redact_init(const char* config_json);
extern ScrubResult redact_scrub(const uint8_t* input, size_t len);
extern void redact_free(ScrubResult result);
extern int32_t redact_reload_config(const char* config_json);
extern char* redact_error_message(int32_t error_code);
extern void redact_free_string(char* s);
*/
import "C"
import (
	"errors"
	"sync"
	"unsafe"
)

// Error codes from Rust
const (
	ErrorOK                   = 0
	ErrorInvalidJSON          = 1
	ErrorEngineNotInitialized = 2
	ErrorTimeout              = 3
	ErrorInvalidUTF8          = 4
	ErrorConfigInvalid        = 5
)

var (
	ErrInvalidJSON          = errors.New("invalid JSON input")
	ErrEngineNotInitialized = errors.New("engine not initialized")
	ErrTimeout              = errors.New("operation timed out")
	ErrInvalidUTF8          = errors.New("invalid UTF-8 encoding")
	ErrConfigInvalid        = errors.New("invalid configuration")
	ErrUnknown              = errors.New("unknown error")
)

// Bridge provides the interface to the Rust engine
type Bridge struct {
	initialized bool
	mu          sync.RWMutex
}

// Result holds the scrub result
type Result struct {
	Payload        []byte
	RedactionCount int
}

// NewBridge creates a new engine bridge
func NewBridge() *Bridge {
	return &Bridge{}
}

// Init initializes the Rust engine with a JSON configuration
func (b *Bridge) Init(configJSON string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	cStr := C.CString(configJSON)
	defer C.free(unsafe.Pointer(cStr))

	result := C.redact_init(cStr)
	if result != ErrorOK {
		return errorFromCode(int(result))
	}

	b.initialized = true
	return nil
}

// Scrub processes input bytes and returns redacted output
func (b *Bridge) Scrub(input []byte) (*Result, error) {
	b.mu.RLock()
	if !b.initialized {
		b.mu.RUnlock()
		return nil, ErrEngineNotInitialized
	}
	b.mu.RUnlock()

	if len(input) == 0 {
		return &Result{Payload: input, RedactionCount: 0}, nil
	}

	// Call Rust
	cResult := C.redact_scrub(
		(*C.uint8_t)(unsafe.Pointer(&input[0])),
		C.size_t(len(input)),
	)
	defer C.redact_free(cResult)

	if cResult.error_code != ErrorOK {
		return nil, errorFromCode(int(cResult.error_code))
	}

	// Copy result back to Go memory
	output := C.GoBytes(unsafe.Pointer(cResult.data), C.int(cResult.len))

	return &Result{
		Payload:        output,
		RedactionCount: int(cResult.redaction_count),
	}, nil
}

// ReloadConfig hot-reloads the engine configuration
func (b *Bridge) ReloadConfig(configJSON string) error {
	b.mu.RLock()
	if !b.initialized {
		b.mu.RUnlock()
		return ErrEngineNotInitialized
	}
	b.mu.RUnlock()

	cStr := C.CString(configJSON)
	defer C.free(unsafe.Pointer(cStr))

	result := C.redact_reload_config(cStr)
	if result != ErrorOK {
		return errorFromCode(int(result))
	}

	return nil
}

// IsInitialized returns whether the engine has been initialized
func (b *Bridge) IsInitialized() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.initialized
}

func errorFromCode(code int) error {
	switch code {
	case ErrorOK:
		return nil
	case ErrorInvalidJSON:
		return ErrInvalidJSON
	case ErrorEngineNotInitialized:
		return ErrEngineNotInitialized
	case ErrorTimeout:
		return ErrTimeout
	case ErrorInvalidUTF8:
		return ErrInvalidUTF8
	case ErrorConfigInvalid:
		return ErrConfigInvalid
	default:
		return ErrUnknown
	}
}
