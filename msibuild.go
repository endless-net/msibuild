// Package msibuild assembles per-machine x64 MSI packages on Windows.
// Use only trusted manifests: their source paths select local files.
package msibuild

import "io"

// Tables maps MSI table names to records keyed by column name.
type Tables map[string][]map[string]string

// Build compiles an Installer XML manifest. Relative payload paths are
// resolved under sourceDir. A verified MSI replaces output on success.
// The output directory must already exist.
func Build(manifest []byte, sourceDir, output string) error {
	return build(manifest, sourceDir, output)
}

// Inspect reads a package created by Build without running installer actions.
// If cabinet is non-nil, Inspect copies the embedded CAB to it.
// The caller owns the writer.
func Inspect(path string, cabinet io.Writer) (Tables, error) {
	return inspect(path, cabinet)
}
