//go:build !no_dependencytrack

package main

// Build with -tags no_dependencytrack to leave this plugin out of the binary.
import _ "github.com/rha6780/patchline/internal/source/dependencytrack"
