package intake

import (
	"context"
	"net/url"
	"strings"

	"github.com/rha6780/patchline/internal/source"
	"github.com/rha6780/patchline/internal/store"
)

// applyPullRequest links a reported pull request to the open findings it
// fixes (on open, and also on merge in case the opening was never seen)
// and closes the links on merge or close. It returns how many findings
// changed.
func (p *Processor) applyPullRequest(ctx context.Context, pr source.PullRequest) (int, error) {
	changed := 0
	if pr.State == source.PullRequestOpen || pr.State == source.PullRequestMerged {
		n, err := p.linkPullRequest(ctx, pr)
		if err != nil {
			return changed, err
		}
		changed += n
	}
	if pr.State == source.PullRequestMerged || pr.State == source.PullRequestClosed {
		ids, err := p.Store.ClosePullRequest(ctx, pr.Repository, pr.Number, pr.State == source.PullRequestMerged, pr.MergeCommitSHA)
		if err != nil {
			return changed, err
		}
		changed += len(ids)
	}
	p.Logger.Info("pull request processed", "repository", pr.Repository, "number", pr.Number,
		"outcome", pr.State, "findings_changed", changed)
	return changed, nil
}

// linkPullRequest links the pull request to the open findings whose
// component it updates. Findings are matched in the repository's
// environment named after the base branch (and "default").
func (p *Processor) linkPullRequest(ctx context.Context, pr source.PullRequest) (int, error) {
	if len(pr.Updates) == 0 {
		return 0, nil
	}
	envs := []string{DefaultEnvironment}
	if pr.BaseRef != "" {
		envs = append(envs, pr.BaseRef)
	}
	findings, err := p.Store.OpenFindingsInRepository(ctx, pr.Repository, envs)
	if err != nil {
		return 0, err
	}

	changed := 0
	for _, f := range findings {
		for _, u := range pr.Updates {
			if !packageMatches(f, u.Package) {
				continue
			}
			verdict, detail := p.judge(ctx, f, u.To)
			ok, err := p.Store.LinkPullRequest(ctx, store.PullRequestLink{
				FindingID: f.ID, Repository: pr.Repository, Number: pr.Number, URL: pr.URL, Title: pr.Title,
				Package: u.Package, FromVersion: u.From, ToVersion: u.To,
				Verdict: verdict, VerdictDetail: detail, HeadSHA: pr.HeadSHA,
			})
			if err != nil {
				return changed, err
			}
			if ok {
				changed++
				p.Logger.Info("pull request linked", "finding", f.ID, "repository", pr.Repository, "number", pr.Number,
					"package", u.Package, "to", u.To, "verdict", verdict)
			}
			break
		}
	}
	return changed, nil
}

// packageMatches compares a Renovate package name with the finding's
// component (group/name or the purl's namespace/name).
func packageMatches(f store.Finding, pkg string) bool {
	want := normalizePackage(pkg)
	if want == "" {
		return false
	}
	if normalizePackage(f.ComponentName) == want {
		return true
	}
	return purlName(f.ComponentRef) == want
}

// normalizePackage lowercases a package name and uses "/" as the group
// separator, so Maven "group:artifact" matches "group/artifact".
func normalizePackage(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), ":", "/")
}

// purlName returns "namespace/name" (or "name") of a purl, lowercased.
func purlName(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return ""
	}
	s := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 { // drop the type
		s = s[i+1:]
	}
	if u, err := url.PathUnescape(s); err == nil {
		s = u
	}
	return strings.ToLower(s)
}

// judge decides whether version to leaves the finding's vulnerable range.
// The sources' advisories are asked in order (the local OSV mirror first);
// the first that knows the ranges decides.
func (p *Processor) judge(ctx context.Context, f store.Finding, to string) (verdict, detail string) {
	refs, err := p.Store.FindingRefs(ctx, f.ID)
	if err != nil {
		p.Logger.Warn("could not read finding refs", "finding", f.ID, "err", err)
	}
	for _, a := range p.Sources.Advisories() {
		v, d, err := a.Verdict(ctx, f, refs, to)
		if err != nil {
			p.Logger.Warn("could not read vulnerability ranges", "finding", f.ID, "vuln", f.VulnID, "source", a.Name(), "err", err)
			continue
		}
		if v != store.VerdictUnknown {
			return v, d
		}
	}
	return store.VerdictUnknown, "vulnerability ranges not available"
}
