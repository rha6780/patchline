//go:build !no_gitea

package main

// Build with -tags no_gitea to leave this plugin out of the binary.
import _ "github.com/rha6780/patchline/internal/source/gitea"
