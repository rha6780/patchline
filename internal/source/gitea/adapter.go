package gitea

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/rha6780/patchline/internal/source"
	"github.com/rha6780/patchline/internal/store"
)

// Name is the source, webhook path and inbox source of Gitea / Forgejo /
// GitHub pull request webhooks.
const Name = "gitea"

// Adapter receives pull request webhooks (POST /webhooks/gitea) and
// reports the pull requests; intake links them to findings.
type Adapter struct{}

func (Adapter) Name() string    { return Name }
func (Adapter) Webhook() string { return Name }

// errBadSignature is an unauthorized delivery from a host that signs.
type errBadSignature struct{}

func (errBadSignature) Error() string        { return "invalid or missing webhook signature" }
func (errBadSignature) Is(target error) bool { return target == source.ErrUnauthorized }

// Accept checks the HMAC signature (or, without a signing secret, the
// webhook token) and keeps pull_request events; others are ignored.
func (Adapter) Accept(r *http.Request, body []byte, s source.Secrets) (string, string, error) {
	if s.SigningSecret != "" {
		if !VerifySignature(r.Header, body, s.SigningSecret) {
			return "", "", errBadSignature{}
		}
	} else if !source.TokenMatches(r, s.WebhookToken) {
		return "", "", source.ErrUnauthorized
	}
	event := EventType(r.Header)
	if event != EventPullRequest {
		return event, "", source.ErrIgnore
	}
	if _, err := ParsePullRequestEvent(body); err != nil {
		return "", "", err
	}
	key := DeliveryID(r.Header)
	if key == "" {
		sum := sha256.Sum256(body)
		key = hex.EncodeToString(sum[:])
	}
	return event, key, nil
}

// Handle reports the pull request of a stored delivery.
func (Adapter) Handle(_ context.Context, it store.InboxItem, _ source.Env) (source.Outcome, error) {
	if it.EventType != EventPullRequest {
		return source.Outcome{Note: "ignored: event " + it.EventType}, nil
	}
	ev, err := ParsePullRequestEvent(it.Payload)
	if err != nil {
		return source.Outcome{}, err
	}
	var state source.PullRequestState
	switch ev.Outcome() {
	case OutcomeOpen:
		state = source.PullRequestOpen
	case OutcomeMerged:
		state = source.PullRequestMerged
	case OutcomeClosed:
		state = source.PullRequestClosed
	default:
		return source.Outcome{Note: "ignored: action " + ev.Action}, nil
	}
	pr := ev.PullRequest
	out := source.PullRequest{Repository: ev.Repository.FullName, Number: pr.Number, URL: pr.HTMLURL, Title: pr.Title,
		BaseRef: pr.Base.Ref, HeadSHA: pr.Head.SHA, MergeCommitSHA: pr.MergeCommitSHA, State: state}
	for _, u := range RenovateUpdates(pr) {
		out.Updates = append(out.Updates, source.PackageUpdate{Package: u.Package, From: u.From, To: u.To})
	}
	return source.Outcome{PullRequests: []source.PullRequest{out}}, nil
}
