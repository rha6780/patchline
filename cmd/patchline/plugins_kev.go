//go:build !no_kev

package main

// Build with -tags no_kev to leave this plugin out of the binary.
import _ "github.com/rha6780/patchline/internal/source/kev"
