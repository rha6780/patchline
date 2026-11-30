package kev

import (
	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/plugin"
)

func init() {
	plugin.Register(plugin.Plugin{
		Name:        Name,
		Description: "CISA KEV: escalates findings known to be exploited",
		// PATCHLINE_KEV_URL defaults to CISA's feed; off turns it off.
		Configured: func(c config.Config) bool { return c.KEVURL != "" },
		New: func(d plugin.Deps) (plugin.Instance, error) {
			url := d.Config.KEVURL
			if url == "" {
				url = DefaultURL
			}
			return plugin.Instance{Adapters: []any{Feed{URL: url}}}, nil
		},
	})
}
