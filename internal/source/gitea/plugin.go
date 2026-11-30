package gitea

import (
	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/plugin"
)

func init() {
	plugin.Register(plugin.Plugin{
		Name:        Name,
		Description: "Gitea / Forgejo / GitHub: pull request webhooks link fix PRs to findings",
		// Needs no settings of its own (it falls back to the webhook token),
		// so it is on unless PATCHLINE_PLUGINS leaves it out.
		Configured: func(config.Config) bool { return true },
		New: func(plugin.Deps) (plugin.Instance, error) {
			return plugin.Instance{Adapters: []any{Adapter{}}}, nil
		},
	})
}
