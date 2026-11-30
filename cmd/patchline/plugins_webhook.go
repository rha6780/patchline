//go:build !no_webhook

package main

// Build with -tags no_webhook to leave this plugin out of the binary.
import _ "github.com/rha6780/patchline/internal/sink/webhook"
