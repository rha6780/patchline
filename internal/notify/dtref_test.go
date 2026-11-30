package notify_test

import "github.com/rha6780/patchline/internal/finding"

// dtRef is how Dependency-Track names a finding in tests.
func dtRef(project, component, vuln string) finding.Ref {
	return finding.Ref{Source: finding.SourceDependencyTrack, Project: project, Component: component, Vuln: vuln}
}
