//go:build !windows

package msibuild

import (
	"errors"
	"io"
)

func build([]byte, string, string) error        { return errors.ErrUnsupported }
func inspect(string, io.Writer) (Tables, error) { return nil, errors.ErrUnsupported }
