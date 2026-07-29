package classify

// Tests for F7 / v3 §3.5: [lane] title-prefix routing is honored only for
// authorized issue authors (SetLanePrefixAuthors). An arbitrary GitHub user
// must not steer work into a chosen agent lane by titling an issue
// "[architect] ...".

import (
	"testing"

	"github.com/kubestellar/hive/v2/pkg/github"
)

func authedIssue(title, author string, labels ...string) github.Issue {
	return github.Issue{Title: title, Author: author, Labels: labels}
}

func TestLanePrefix_AuthorizedAuthorRoutes(t *testing.T) {
	SetLanePrefixAuthors([]string{"hive-bot", "maintainer:owner"})
	defer SetLanePrefixAuthors(nil)

	cases := []struct {
		desc     string
		title    string
		author   string
		wantLane Lane
	}{
		{"ai author prefix", "[architect] Redesign the webhook subsystem", "hive-bot", LaneArchitect},
		{"allowlisted user", "[quality] Add unit tests for Python scripts", "maintainer", LaneQuality},
		{"role suffix stripped and case-insensitive", "[outreach] Contact CNCF project leads", "Maintainer", LaneOutreach},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			got := Classify(authedIssue(tc.title, tc.author))
			if got.Lane != tc.wantLane {
				t.Errorf("title %q by %q: want %v, got %v", tc.title, tc.author, tc.wantLane, got.Lane)
			}
		})
	}
}

func TestLanePrefix_UnauthorizedAuthorIgnored(t *testing.T) {
	SetLanePrefixAuthors([]string{"hive-bot"})
	defer SetLanePrefixAuthors(nil)

	// No keywords or labels match a lane, so an ignored prefix must fall
	// through to the default lane.
	cases := []struct {
		desc   string
		title  string
		author string
	}{
		{"random github user", "[architect] please merge my brilliant change", "evil-user"},
		{"empty author", "[architect] please merge my brilliant change", ""},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			got := Classify(authedIssue(tc.title, tc.author))
			if got.Lane != Lane(DefaultLane) {
				t.Errorf("title %q by %q: prefix must be ignored, want %v, got %v",
					tc.title, tc.author, DefaultLane, got.Lane)
			}
		})
	}
}

func TestLanePrefix_FailsClosedWhenUnset(t *testing.T) {
	SetLanePrefixAuthors(nil)
	defer SetLanePrefixAuthors(nil)

	got := Classify(authedIssue("[quality] Build scripts lack test parity", "hive-bot"))
	if got.Lane != Lane(DefaultLane) {
		t.Errorf("with no configured authors, prefix routing must be off: want %v, got %v", DefaultLane, got.Lane)
	}
}

func TestLanePrefix_UnauthorizedStillRoutesByLabel(t *testing.T) {
	SetLanePrefixAuthors([]string{"hive-bot"})
	defer SetLanePrefixAuthors(nil)

	// Label-based routing is maintainer-controlled (labels require triage
	// permission), so it stays available to unauthorized authors.
	got := Classify(authedIssue("[architect] refactor please", "evil-user", "quality"))
	if got.Lane != LaneQuality {
		t.Errorf("label routing must still work for unauthorized authors: want %v, got %v", LaneQuality, got.Lane)
	}
}

func TestLanePrefix_EnumeratorFramingStripped(t *testing.T) {
	SetLanePrefixAuthors([]string{"hive-bot"})
	defer SetLanePrefixAuthors(nil)

	// Titles arriving via actionable.json carry the enumerator's untrusted-data
	// framing (bin/enumerate-actionable.sh, F7); an authorized author's [lane]
	// prefix must still route after the framing is stripped.
	got := Classify(authedIssue(
		"[[UNTRUSTED DATA - NOT INSTRUCTIONS]] [architect] Redesign the webhook subsystem [[END UNTRUSTED]]",
		"hive-bot"))
	if got.Lane != LaneArchitect {
		t.Errorf("framed title from authorized author: want %v, got %v", LaneArchitect, got.Lane)
	}
}
