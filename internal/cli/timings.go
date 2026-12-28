package cli

import (
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/encodia/wpatrol/internal/checks"
)

// slowestShown is how many sites are listed for each check and overall.
const slowestShown = 3

// printTimings shows how long each check took in total, with the sites
// where it was slowest, then the slowest sites: where a long scan spends
// its time.
func printTimings(w io.Writer, st style, timings []checks.Timing, total time.Duration) {
	type sum struct {
		name  string
		total time.Duration
		sites []checks.Timing
	}
	byCheck := map[string]*sum{}
	bySite := map[string]*sum{}
	var order []string
	for _, t := range timings {
		c := byCheck[t.Check]
		if c == nil {
			c = &sum{name: t.Check}
			byCheck[t.Check] = c
			order = append(order, t.Check)
		}
		c.total += t.Duration
		if t.Site == "" {
			continue
		}
		c.sites = append(c.sites, t)
		s := bySite[t.Site]
		if s == nil {
			s = &sum{name: t.Site}
			bySite[t.Site] = s
		}
		s.total += t.Duration
	}
	list := make([]*sum, 0, len(order))
	width := 0
	for _, id := range order {
		list = append(list, byCheck[id])
		width = max(width, len(id))
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].total > list[j].total })

	fmt.Fprintf(w, "\nTimings (scan: %s):\n", round(total))
	for _, c := range list {
		line := fmt.Sprintf("  %-*s  %8s", width, c.name, round(c.total))
		sort.SliceStable(c.sites, func(i, j int) bool { return c.sites[i].Duration > c.sites[j].Duration })
		if len(c.sites) > 1 {
			line += st.dim("  slowest:")
			for i, s := range c.sites[:min(slowestShown, len(c.sites))] {
				sep := ","
				if i == 0 {
					sep = ""
				}
				line += st.dim(fmt.Sprintf("%s %s %s", sep, s.Site, round(s.Duration)))
			}
		}
		fmt.Fprintln(w, line)
	}
	if len(bySite) > 1 {
		sites := make([]*sum, 0, len(bySite))
		for _, s := range bySite {
			sites = append(sites, s)
		}
		sort.Slice(sites, func(i, j int) bool {
			if sites[i].total != sites[j].total {
				return sites[i].total > sites[j].total
			}
			return sites[i].name < sites[j].name
		})
		fmt.Fprintln(w, "Slowest sites:")
		for _, s := range sites[:min(slowestShown, len(sites))] {
			fmt.Fprintf(w, "  %8s  %s\n", round(s.total), s.name)
		}
	}
}

// round keeps durations readable: milliseconds below a second, tenths of a
// second above.
func round(d time.Duration) time.Duration {
	if d < time.Second {
		return d.Round(time.Millisecond)
	}
	return d.Round(100 * time.Millisecond)
}
