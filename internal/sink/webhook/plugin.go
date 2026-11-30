package webhook

import (
	"errors"

	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/plugin"
)

func init() {
	plugin.Register(plugin.Plugin{
		Name:        "webhook",
		Description: "Outgoing webhook: a signed JSON event per finding change",
		Configured:  func(c config.Config) bool { return c.NotifyWebhookURL != "" },
		New: func(d plugin.Deps) (plugin.Instance, error) {
			cfg := d.Config
			if cfg.NotifyWebhookURL == "" {
				return plugin.Instance{}, errors.New("PATCHLINE_NOTIFY_WEBHOOK_URL is not set")
			}
			if cfg.NotifyWebhookSecret == "" {
				d.Logger.Warn("PATCHLINE_NOTIFY_WEBHOOK_SECRET not set: webhook notifications are not signed")
			}
			return plugin.Instance{Sinks: []plugin.Sink{{Sink: New(cfg.NotifyWebhookURL, cfg.NotifyWebhookSecret, nil), Route: cfg.WebhookRoute}}}, nil
		},
	})
}
