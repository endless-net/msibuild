//go:build !windows

package msibuild

import (
	"errors"
	"testing"
)

func TestUnsupportedPlatform(t *testing.T) {
	if !errors.Is(Build(nil, "", ""), errors.ErrUnsupported) {
		t.Fatal("expected unsupported build")
	}
	if _, err := Inspect("", nil); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal("expected unsupported inspection")
	}
}
