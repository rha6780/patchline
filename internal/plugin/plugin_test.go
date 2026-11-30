package plugin

import (
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/rha6780/patchline/internal/config"
)

// fresh replaces the registry for one test.
func fresh(t *testing.T, ps ...Plugin) {
	t.Helper()
	mu.Lock()
	saved := plugins
	plugins = map[string]Plugin{}
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); plugins = saved; mu.Unlock() })
	for _, p := range ps {
		Register(p)
	}
}

func fake(name string, configured bool, adapter any) Plugin {
	return Plugin{Name: name,
		Configured: func(config.Config) bool { return configured },
		New:        func(Deps) (Instance, error) { return Instance{Adapters: []any{adapter}}, nil }}
}

func TestEnabledDefaultsToConfigured(t *testing.T) {
	fresh(t, fake("b", true, "B"), fake("a", false, "A"), fake("c", true, "C"))
	got, err := Enabled(config.Config{})
	if err != nil || !reflect.DeepEqual(Names(got), []string{"b", "c"}) {
		t.Fatalf("got %v, %v", Names(got), err)
	}
}

func TestEnabledFromList(t *testing.T) {
	fresh(t, fake("b", true, "B"), fake("a", false, "A"))
	got, err := Enabled(config.Config{Plugins: []string{"b", "a"}})
	if err != nil || !reflect.DeepEqual(Names(got), []string{"a", "b"}) {
		t.Fatalf("got %v, %v", Names(got), err)
	}
	got, err = Enabled(config.Config{Plugins: []string{}})
	if err != nil || len(got) != 0 {
		t.Fatalf("none: got %v, %v", Names(got), err)
	}
	if _, err := Enabled(config.Config{Plugins: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), "available: a, b") {
		t.Fatalf("unknown plugin: %v", err)
	}
}

func TestStartCollects(t *testing.T) {
	fresh(t)
	in, err := Start([]Plugin{fake("a", true, "A"), fake("b", true, "B")}, Deps{Logger: slog.Default()})
	if err != nil || !reflect.DeepEqual(in.Adapters, []any{"A", "B"}) {
		t.Fatalf("got %v, %v", in.Adapters, err)
	}
	bad := Plugin{Name: "bad", Configured: func(config.Config) bool { return true },
		New: func(Deps) (Instance, error) { return Instance{}, errors.New("boom") }}
	if _, err := Start([]Plugin{bad}, Deps{}); err == nil || !strings.Contains(err.Error(), "plugin bad: boom") {
		t.Fatalf("got %v", err)
	}
}

func TestRegisterTwicePanics(t *testing.T) {
	fresh(t, fake("a", true, "A"))
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	Register(fake("a", true, "A"))
}
