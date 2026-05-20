package outbound

import "time"

// Clock is the outbound port for "now". Tests can substitute.
type Clock interface {
	Now() time.Time
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
