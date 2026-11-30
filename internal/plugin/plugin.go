// Package plugin lets integrations attach to Patchline without the core
// knowing them. Built-in detection (the SBOM inbox, the OSV mirror and the
// Trivy engine) is the core; Dependency-Track, Slack, the outgoing webhook
// and future tools are plugins.
//
// A plugin registers itself from its own package in an init function, and
// the binary links it in with a blank import (cmd/patchline/plugins_*.go,
// each behind a no_<name> build tag). At start, Enabled picks the plugins
// to turn on from PATCHLINE_PLUGINS, and each one returns the adapters it
// adds: source ports (see package source) and notification sinks.
package plugin

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/notify"
	"github.com/rha6780/patchline/internal/store"
)

// Plugin describes an integration that can be turned on.
type Plugin struct {
	// Name is how PATCHLINE_PLUGINS names it, such as "dependencytrack".
	Name string
	// Description is shown in logs and errors.
	Description string
	// Configured reports whether the plugin's own settings are present.
	// When PATCHLINE_PLUGINS is unset, exactly the configured plugins are
	// turned on.
	Configured func(config.Config) bool
	// New starts the plugin.
	New func(Deps) (Instance, error)
}

// Deps is what a plugin gets from the core.
type Deps struct {
	Config config.Config
	Store  *store.Store
	Logger *slog.Logger
}

// Instance is what a started plugin adds.
type Instance struct {
	// Adapters implement source ports (Receiver, Reporter, DecisionWriter,
	// Linker, Advisories); each is registered under every port it
	// implements.
	Adapters []any
	// Sinks receive notifications, each with its own route.
	Sinks []Sink
}

// Sink is a notification sink and the findings it is sent.
type Sink struct {
	Sink  notify.Sink
	Route config.NotifyRoute
}

var (
	mu      sync.Mutex
	plugins = map[string]Plugin{}
)

// Register makes a plugin available. It panics on a duplicate or
// incomplete registration, which is a programming error.
func Register(p Plugin) {
	mu.Lock()
	defer mu.Unlock()
	if p.Name == "" || p.New == nil || p.Configured == nil {
		panic("plugin: Register needs Name, Configured and New")
	}
	if _, dup := plugins[p.Name]; dup {
		panic("plugin: " + p.Name + " registered twice")
	}
	plugins[p.Name] = p
}

// Available returns the registered plugins, by name.
func Available() []Plugin {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Plugin, 0, len(plugins))
	for _, p := range plugins {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Enabled returns the plugins to turn on, by name. With cfg.Plugins unset
// (nil) these are the configured ones; otherwise exactly those listed. A
// listed name that is not linked into this binary is an error.
func Enabled(cfg config.Config) ([]Plugin, error) {
	all := Available()
	if cfg.Plugins == nil {
		var out []Plugin
		for _, p := range all {
			if p.Configured(cfg) {
				out = append(out, p)
			}
		}
		return out, nil
	}
	byName := map[string]Plugin{}
	names := make([]string, 0, len(all))
	for _, p := range all {
		byName[p.Name] = p
		names = append(names, p.Name)
	}
	var out []Plugin
	for _, name := range cfg.Plugins {
		p, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("PATCHLINE_PLUGINS: unknown plugin %q (available: %s)", name, list(names))
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Start starts the enabled plugins and collects what they add.
func Start(enabled []Plugin, deps Deps) (Instance, error) {
	var all Instance
	for _, p := range enabled {
		in, err := p.New(deps)
		if err != nil {
			return Instance{}, fmt.Errorf("plugin %s: %w", p.Name, err)
		}
		all.Adapters = append(all.Adapters, in.Adapters...)
		all.Sinks = append(all.Sinks, in.Sinks...)
	}
	return all, nil
}

// Names returns the plugins' names.
func Names(ps []Plugin) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return out
}

func list(names []string) string {
	if len(names) == 0 {
		return "none in this build"
	}
	return strings.Join(names, ", ")
}
