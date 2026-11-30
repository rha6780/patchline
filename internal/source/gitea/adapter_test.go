package gitea

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rha6780/patchline/internal/source"
	"github.com/rha6780/patchline/internal/store"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestAcceptTokenFallback: without a signing secret the webhook token is
// checked, and a delivery without a delivery id is keyed by its body.
func TestAcceptTokenFallback(t *testing.T) {
	body := fixture(t, "renovate_opened.json")
	req := func(token string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/webhooks/gitea?token="+token, nil)
		r.Header.Set("X-Gitea-Event", EventPullRequest)
		return r
	}
	if _, _, err := (Adapter{}).Accept(req("wrong"), body, source.Secrets{WebhookToken: "t"}); !errors.Is(err, source.ErrUnauthorized) {
		t.Fatalf("wrong token: %v", err)
	}
	event, key, err := (Adapter{}).Accept(req("t"), body, source.Secrets{WebhookToken: "t"})
	if err != nil || event != EventPullRequest || len(key) != 64 {
		t.Fatalf("got %q %q %v", event, key, err)
	}
}

func TestHandleReportsPullRequest(t *testing.T) {
	for fx, want := range map[string]source.PullRequestState{
		"renovate_opened.json": source.PullRequestOpen,
		"renovate_merged.json": source.PullRequestMerged,
		"renovate_closed.json": source.PullRequestClosed,
	} {
		out, err := (Adapter{}).Handle(context.Background(), store.InboxItem{EventType: EventPullRequest, Payload: fixture(t, fx)}, source.Env{})
		if err != nil || len(out.PullRequests) != 1 {
			t.Fatalf("%s: %+v %v", fx, out, err)
		}
		pr := out.PullRequests[0]
		if pr.State != want || pr.Repository == "" || pr.Number == 0 || len(pr.Updates) == 0 {
			t.Errorf("%s: %+v", fx, pr)
		}
	}
	out, err := (Adapter{}).Handle(context.Background(), store.InboxItem{EventType: "push"}, source.Env{})
	if err != nil || out.Note != "ignored: event push" {
		t.Fatalf("push: %+v %v", out, err)
	}
}
