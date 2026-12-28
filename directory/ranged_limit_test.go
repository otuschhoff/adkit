package directory

import (
	"errors"
	"testing"
)

func TestAppendRangedLimitCheckedBeforeGrow(t *testing.T) {
	t.Parallel()

	oversized := make([][]byte, 1000)
	for i := range oversized {
		oversized[i] = []byte("v")
	}

	dstStrings := make([]string, 0, 2)
	if _, err := appendRangedStrings(dstStrings, oversized, 2); !errors.Is(err, ErrRangedLimitExceeded) {
		t.Fatalf("appendRangedStrings err = %v, want ErrRangedLimitExceeded", err)
	}
	if cap(dstStrings) != 2 {
		t.Fatalf("appendRangedStrings grew backing slice before limit check: cap=%d", cap(dstStrings))
	}

	dstBytes := make([][]byte, 0, 2)
	if _, err := appendRangedBytes(dstBytes, oversized, 2); !errors.Is(err, ErrRangedLimitExceeded) {
		t.Fatalf("appendRangedBytes err = %v, want ErrRangedLimitExceeded", err)
	}
	if cap(dstBytes) != 2 {
		t.Fatalf("appendRangedBytes grew backing slice before limit check: cap=%d", cap(dstBytes))
	}
}
