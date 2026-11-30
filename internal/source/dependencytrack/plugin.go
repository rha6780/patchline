package dependencytrack

import (
	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/plugin"
)

func init() {
	plugin.Register(plugin.Plugin{
		Name:        Name,
		Description: "Dependency-Track: webhooks, findings, analysis write-back and links",
		Configured: func(c config.Config) bool {
			return c.DependencyTrackURL != "" || c.DependencyTrackAPIKey != "" || c.DependencyTrackUIURL != ""
		},
		New: func(d plugin.Deps) (plugin.Instance, error) {
			cfg := d.Config
			a := &Adapter{ReconcileDelay: cfg.DependencyTrackReconcileDelay, UIURL: cfg.DependencyTrackUIURL, Logger: d.Logger}
			if cfg.DependencyTrackEnabled() {
				c := NewClient(cfg.DependencyTrackURL, cfg.DependencyTrackAPIKey, nil)
				a.Client, a.Vulnerabilities, a.Analyses = c, c, c
			} else {
				d.Logger.Warn("dependencytrack: PATCHLINE_DT_URL or PATCHLINE_DT_API_KEY not set: BOM_PROCESSED events will not fetch findings")
			}
			return plugin.Instance{Adapters: []any{a}}, nil
		},
	})
}
