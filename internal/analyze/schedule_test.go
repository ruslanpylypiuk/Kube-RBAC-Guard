package analyze

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
)

func TestPause(t *testing.T) {
	const day = 24 * time.Hour
	for schedule, want := range map[string]time.Duration{
		"* * * * *":                     time.Minute,
		"*/7 * * * *":                   7 * time.Minute,
		"0 * * * *":                     time.Hour,
		"@hourly":                       time.Hour,
		"@every 36h":                    36 * time.Hour,
		"30 2 * * *":                    day,
		"@daily":                        day,
		"0 9-17 * * *":                  16 * time.Hour,
		"0 9,17 * * *":                  16 * time.Hour,
		"0 3 * * 1-5":                   3 * day,
		"0 3 * * MON,THU":               4 * day,
		"0 3 * * 0":                     7 * day,
		"0 3 ? * SUN":                   7 * day,
		"@weekly":                       7 * day,
		"0 3 1 * *":                     31 * day,
		"@monthly":                      31 * day,
		"0 3 31 * *":                    61 * day, // no two months without a 31st follow each other
		"0 9,17 1 * *":                  31*day - 8*time.Hour,
		"0 0 1 */3 *":                   92 * day,
		"@yearly":                       366 * day,
		"0 0 29 2 *":                    1461 * day,
		"0 0 1 * 1":                     7 * day, // the first or a Monday, whichever comes
		"0 0 1-7 * *":                   25 * day,
		"TZ=Europe/Kyiv 0 3 1 * *":      31 * day,
		"CRON_TZ=Mars/Phobos 0 3 * * *": day,
	} {
		if got, ok := pause(schedule); !ok || got != want {
			t.Errorf("%s: %v, %v; want %v", schedule, got, ok, want)
		}
	}
	for _, schedule := range []string{"", "never", "0 3 * *", "0 0 3 * * *", "61 * * * *", "@reboot", "0 0 30 2 *", "0 0 , * *", "TZ=UTC", "CRON_TZ=UTC ", "@every x"} {
		if got, ok := pause(schedule); ok {
			t.Errorf("%q: %v, want none", schedule, got)
		}
	}
}

// pause skips from day to day. Walking every run finds the same.
func TestPauseEqualsAWalk(t *testing.T) {
	const seed = 20261230
	rng := rand.New(rand.NewSource(seed))
	pick := func(from ...string) string { return from[rng.Intn(len(from))] }
	for range 60 {
		schedule := strings.Join([]string{pick("0", "7", "*/30", "59"), pick("0", "3", "*/8", "9-11", "23", "1,22"),
			pick("*", "*", "1", "31", "*/10", "1-7", "15,30"), pick("*", "*", "2", "*/5", "JAN,JUN"), pick("*", "*", "?", "1", "1-5", "0,3")}, " ")
		s, err := cron.ParseStandard("TZ=UTC " + schedule)
		if err != nil {
			t.Fatal(err)
		}
		at := s.Next(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Second))
		var want time.Duration
		for at.Year() < 2028 && !at.IsZero() {
			next := s.Next(at)
			want, at = max(want, next.Sub(at)), next
		}
		if got, ok := pause(schedule); ok == at.IsZero() || ok && got != want {
			t.Errorf("%s: %v, %v; a walk finds %v, %v", schedule, got, ok, want, !at.IsZero())
		}
	}
}

// No schedule that a store may hold makes it panic or gives no time.
func FuzzPause(f *testing.F) {
	for _, s := range []string{"*/5 8-18 * * 1-5", "0 3 1 * *", "15 0,12 */10 * *", "@every 90m", "TZ=UTC 1 1 1 1 1", "0 0 29 2 *", "@weekly"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, schedule string) {
		if got, ok := pause(schedule); ok && got <= 0 {
			t.Errorf("%q: %v", schedule, got)
		}
	})
}

func BenchmarkPause(b *testing.B) {
	for _, s := range []string{"* * * * *", "0 3 * * *", "0 3 1 * *"} {
		b.Run(s, func(b *testing.B) {
			for b.Loop() {
				pause(s)
			}
		})
	}
}
