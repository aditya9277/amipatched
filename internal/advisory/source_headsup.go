package advisory

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// headsUpSource collects pre-announcements of security releases, so the
// watcher can say "a PHP security release is coming tomorrow". Verified
// 2026-10-26:
//
//   - https://www.php.net/feed.atom (php.net news, Atom). It carried
//     "Upcoming Critical PHP Security Release" on 20 Oct 2026, the day
//     before the release. (releases/feed.php lists releases only.)
//   - https://nodejs.org/en/feed/vulnerability.xml (RSS). Node publishes
//     the pre-announcement as a post that later becomes the release post.
//
// Only titles, links and dates are kept, and titles stay untrusted text.
// Nothing here is ever parsed for versions (Rule D-1).
type headsUpSource struct {
	phpFeedURL  string
	nodeFeedURL string
}

func newHeadsUpSource() *headsUpSource {
	return &headsUpSource{
		phpFeedURL:  "https://www.php.net/feed.atom",
		nodeFeedURL: "https://nodejs.org/en/feed/vulnerability.xml",
	}
}

func (s *headsUpSource) Name() string          { return "headsup" }
func (s *headsUpSource) MaxAge() time.Duration { return 24 * time.Hour }

// headsUpWindow: older announcements are history, not heads-ups.
const headsUpWindow = 90 * 24 * time.Hour

func (s *headsUpSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var cache httpCache
	loadCursor(d.prev.Cursor, &cache)
	next := httpCache{}
	var items []model.HeadsUp
	changed := false
	feeds := []struct {
		url   string
		parse func([]byte) ([]model.HeadsUp, error)
	}{
		{s.phpFeedURL, parsePHPNewsFeed},
		{s.nodeFeedURL, parseNodeVulnFeed},
	}
	for _, f := range feeds {
		resp, nm, err := d.get(ctx, fetch.Request{URL: f.url, MaxBody: 16 << 20}, cache[f.url])
		if err != nil {
			return syncResult{}, err
		}
		if nm {
			next[f.url] = cache[f.url]
			continue
		}
		changed = true
		got, err := f.parse(resp.Body)
		if err != nil {
			return syncResult{}, err
		}
		items = append(items, got...)
		next[f.url] = validator{ETag: resp.ETag, LastModified: resp.LastModified}
	}
	if !changed {
		return syncResult{NotModified: true}, nil
	}
	kept := 0
	for _, h := range items {
		if d.now.Sub(h.Published) > headsUpWindow {
			continue
		}
		if err := d.store.PutHeadsUp(ctx, h); err != nil {
			return syncResult{}, err
		}
		kept++
	}
	return syncResult{Records: kept, Cursor: saveCursor(next)}, nil
}

type atomFeed struct {
	Entries []struct {
		Title     string `xml:"title"`
		ID        string `xml:"id"`
		Published string `xml:"published"`
		Updated   string `xml:"updated"`
		Links     []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
		} `xml:"link"`
	} `xml:"entry"`
}

// parsePHPNewsFeed keeps php.net news entries about security.
func parsePHPNewsFeed(body []byte) ([]model.HeadsUp, error) {
	var feed atomFeed
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("decoding php.net news feed: %w", err)
	}
	var out []model.HeadsUp
	for _, e := range feed.Entries {
		if !strings.Contains(strings.ToLower(e.Title), "security") {
			continue
		}
		link := e.ID
		for _, l := range e.Links {
			if l.Rel == "alternate" || (l.Rel == "" && link == "") {
				link = l.Href
			}
		}
		published := parseTime(e.Published)
		if published.IsZero() {
			published = parseTime(e.Updated)
		}
		out = append(out, newHeadsUp(model.RuntimePHP, "php.net", e.Title, link, published))
	}
	return out, nil
}

type rssFeed struct {
	Items []struct {
		Title   string `xml:"title"`
		Link    string `xml:"link"`
		PubDate string `xml:"pubDate"`
	} `xml:"channel>item"`
}

// parseNodeVulnFeed keeps every item: the feed only carries vulnerability posts.
func parseNodeVulnFeed(body []byte) ([]model.HeadsUp, error) {
	var feed rssFeed
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("decoding nodejs vulnerability feed: %w", err)
	}
	var out []model.HeadsUp
	for _, it := range feed.Items {
		out = append(out, newHeadsUp(model.RuntimeNode, "nodejs.org", it.Title, it.Link, parseTime(it.PubDate)))
	}
	return out, nil
}

// newHeadsUp builds a heads-up with a stable ID. Only https links are kept,
// so a feed can't plant javascript: or file: URLs for a renderer to show.
func newHeadsUp(product, source, title, link string, published time.Time) model.HeadsUp {
	link = strings.TrimSpace(link)
	if !strings.HasPrefix(link, "https://") {
		link = ""
	}
	return model.HeadsUp{
		ID:        model.StableID("hu_", source, link, strings.TrimSpace(title)),
		Product:   product,
		Title:     strings.TrimSpace(title),
		URL:       link,
		Published: published,
		Source:    source,
	}
}
