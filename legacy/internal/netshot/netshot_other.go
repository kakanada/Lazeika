//go:build !windows

package netshot

func Capture(path string) error { return nil }
func Restore() error            { return nil }
