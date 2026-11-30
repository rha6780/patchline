package slack

import (
	"errors"

	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/plugin"
)

func init() {
	plugin.Register(plugin.Plugin{
		Name:        "slack",
		Description: "Slack: one message per finding, updated as it changes",
		Configured:  func(c config.Config) bool { return c.SlackBotToken != "" },
		New: func(d plugin.Deps) (plugin.Instance, error) {
			if d.Config.SlackBotToken == "" {
				return plugin.Instance{}, errors.New("PATCHLINE_SLACK_BOT_TOKEN is not set")
			}
			return plugin.Instance{Sinks: []plugin.Sink{{Sink: New(d.Config.SlackBotToken, "", nil), Route: d.Config.SlackRoute}}}, nil
		},
	})
}
