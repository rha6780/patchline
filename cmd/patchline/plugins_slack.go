//go:build !no_slack

package main

// Build with -tags no_slack to leave this plugin out of the binary.
import _ "github.com/rha6780/patchline/internal/sink/slack"
