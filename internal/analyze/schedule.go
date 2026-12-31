package analyze

import (
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// pause returns the longest time between two runs of a CronJob's schedule. ok
// is false when the schedule cannot be read or never comes.
//
// It walks four years from a leap year on, in UTC: a time zone moves every run
// alike but for the hour of a clock change, and needs a database of zones that
// an image may lack.
func pause(schedule string) (longest time.Duration, ok bool) {
	if strings.HasPrefix(schedule, "TZ=") || strings.HasPrefix(schedule, "CRON_TZ=") {
		_, schedule, _ = strings.Cut(schedule, " ")
	}
	s, err := cron.ParseStandard(strings.TrimSpace(schedule))
	if err != nil {
		return 0, false
	}
	if every, ok := s.(cron.ConstantDelaySchedule); ok {
		return every.Delay, true
	}
	const day = 24 * time.Hour
	begin := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	first := s.Next(begin.Add(-time.Second))
	if first.IsZero() {
		return 0, false
	}
	// A schedule runs at the same times on each day it runs on.
	last := first
	for next := s.Next(last); next.Truncate(day).Equal(first.Truncate(day)); next = s.Next(last) {
		longest, last = max(longest, next.Sub(last)), next
	}
	overnight := day - last.Sub(first)
	for at := first; at.Before(begin.AddDate(4, 0, 0)); {
		next := s.Next(at.Truncate(day).Add(day - time.Second))
		if next.IsZero() {
			return 0, false
		}
		longest, at = max(longest, next.Sub(at)-day+overnight), next
	}
	return longest, true
}
