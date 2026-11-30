package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/rha6780/patchline/internal/finding"
	"github.com/rha6780/patchline/internal/i18n"
	"github.com/rha6780/patchline/internal/notify"
	"github.com/rha6780/patchline/internal/store"
)

const findingsBundle = "static/react/findings.js"

type filterOption struct {
	Value string
	Label string
}

type findingsSelect struct {
	Name    string
	Value   string
	Options []filterOption
}

type findingsRow struct {
	URL, Vulnerability, Aliases, Component, Severity  string
	ServiceURL, Service, Environment, State, Assignee string
	StateClass, Due                                   string
	KEV, Registered, Overdue                          bool
}

type findingsPreset struct {
	Label  string
	URL    string
	Active bool
}

func findingsReactData(l i18n.Lang, q url.Values, list []store.Finding, services, environments, branches []string, presets []preset, active []activeFilter, now time.Time, total int, pager pageLinks, empty emptyFindings) ([]byte, error) {
	labels := map[string]string{}
	for _, key := range []string{
		"findings", "filters", "filter.q", "filter.any", "filter.open_only",
		"filter.reset", "filter.apply", "filter.assignee", "previous_page", "next_page", "pagination",
		"col.severity", "col.vulnerability", "col.component", "col.service_env",
		"col.state", "col.due", "unregistered", "empty.findings",
	} {
		labels[key] = l.T("ui." + key)
	}
	if len(active) > 0 {
		labels["active_filters"] = l.T("ui.active_filters")
		labels["clear_all"] = l.T("ui.clear_all")
	}
	var selects []findingsSelect
	for _, group := range []struct {
		name   string
		values []string
	}{
		{"service", services}, {"environment", environments}, {"branch", branches},
		{"severity", severities}, {"state", nil}, {"due", []string{"overdue", "week"}},
	} {
		labels["filter."+group.name] = l.T("ui.filter." + group.name)
		options := []filterOption{{Label: labels["filter.any"]}}
		for _, value := range group.values {
			label := value
			if group.name == "due" {
				label = l.T("ui.filter." + value)
			}
			options = append(options, filterOption{Value: value, Label: label})
		}
		if group.name == "state" {
			for _, state := range states {
				value := string(state)
				options = append(options, filterOption{Value: value, Label: notify.StateLabel(l, value)})
			}
		}
		selects = append(selects, findingsSelect{Name: group.name, Value: q.Get(group.name), Options: options})
	}
	links := make([]findingsPreset, 0, len(presets))
	for _, p := range presets {
		links = append(links, findingsPreset{Label: l.T(p.Key), URL: p.URL, Active: p.Active})
	}
	rows := make([]findingsRow, 0, len(list))
	for _, f := range list {
		row := findingsRow{
			URL: findingPath(f.ID), Vulnerability: f.VulnID, Aliases: strings.Join(f.Aliases, ", "),
			Component: notify.Component(f), Severity: f.DisplaySeverity(), KEV: f.KEV,
			ServiceURL: "/services/" + url.PathEscape(f.Service), Service: f.Service,
			Environment: f.Environment, Registered: f.Registered,
			State: notify.StateLabel(l, f.State), Assignee: f.Assignee,
			StateClass: "state-" + strings.ReplaceAll(f.State, "_", "-"),
		}
		if f.DueAt != nil && finding.State(f.State).Open() {
			row.Due = notify.DueText(l, *f.DueAt, now)
			row.Overdue = f.Overdue(store.FormatTime(now))
		}
		rows = append(rows, row)
	}
	return json.Marshal(struct {
		Labels                                 map[string]string
		Query, Repository, Component, Assignee string
		Total                                  int
		Pager                                  pageLinks
		Empty                                  emptyFindings
		Open                                   bool
		Selects                                []findingsSelect
		Rows                                   []findingsRow
		Presets                                []findingsPreset
		Active                                 []activeFilter
	}{
		Labels: labels, Query: q.Get("q"), Repository: q.Get("repository"),
		Assignee: q.Get("assignee"), Component: q.Get("component"), Total: total, Pager: pager, Empty: empty, Open: q.Get("open") == "1",
		Selects: selects, Rows: rows, Presets: links, Active: active,
	})
}
