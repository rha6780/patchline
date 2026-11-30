package main

import (
	"reflect"
	"testing"

	"github.com/rha6780/patchline/internal/plugin"
)

// TestBuiltInPlugins: the default build links every integration in.
func TestBuiltInPlugins(t *testing.T) {
	got := plugin.Names(plugin.Available())
	if want := []string{"dependencytrack", "gitea", "kev", "slack", "webhook"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
