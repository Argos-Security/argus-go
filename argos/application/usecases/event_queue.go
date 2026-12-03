package usecases

import (
	"sync"
	"time"

	"github.com/Argos-Security/argus-go/argos/domain/configuration"
	"github.com/Argos-Security/argus-go/argos/domain/models"
	"github.com/Argos-Security/argus-go/argos/ports/outbound"
)

type queuedEvent struct {
	payload  map[string]interface{}
	metadata map[string]string
}

// EventQueueUseCase is a bounded in-memory queue with periodic flushing.
// Delivery is at-most-once: failed flushes are re-queued, a crash loses
// whatever is in memory. Overflow drops the oldest event.
type EventQueueUseCase struct {
	cfg    *configuration.Config
	ingest *IngestEventUseCase
	batch  *IngestBatchUseCase
	diag   outbound.Diagnostics

	mu      sync.Mutex
	flushMu sync.Mutex
	queue   []queuedEvent
	stop    chan struct{}
	running bool
	closed  bool
}

func NewEventQueueUseCase(
	cfg *configuration.Config,
	ingest *IngestEventUseCase,
	batch *IngestBatchUseCase,
	diag outbound.Diagnostics,
) *EventQueueUseCase {
	return &EventQueueUseCase{cfg: cfg, ingest: ingest, batch: batch, diag: diag, stop: make(chan struct{})}
}

func (u *EventQueueUseCase) Start() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.running || u.closed || u.cfg.FlushInterval <= 0 {
		return
	}
	u.running = true
	go u.loop()
}

// Stop stops the worker and flushes anything still queued. Safe to call more
// than once.
func (u *EventQueueUseCase) Stop() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	running := u.running
	if running {
		close(u.stop)
	}
	u.mu.Unlock()

	// Give the worker a moment to leave its current flush, then drain.
	if running {
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = u.Flush()
}

func (u *EventQueueUseCase) Enqueue(payload map[string]interface{}, metadata map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	if u.cfg.QueueSize > 0 && len(u.queue) >= u.cfg.QueueSize {
		u.queue = u.queue[1:]
	}
	u.queue = append(u.queue, queuedEvent{payload: payload, metadata: metadata})
}

// Flush sends queued events in chunks of cfg.BatchSize. On error the unsent
// chunk (and everything after it) is re-queued and the error is returned.
func (u *EventQueueUseCase) Flush() ([]models.Event, error) {
	u.flushMu.Lock()
	defer u.flushMu.Unlock()

	u.mu.Lock()
	if len(u.queue) == 0 {
		u.mu.Unlock()
		return nil, nil
	}
	drained := make([]queuedEvent, len(u.queue))
	copy(drained, u.queue)
	u.queue = nil
	u.mu.Unlock()

	batchSize := u.cfg.BatchSize
	if batchSize <= 0 {
		batchSize = len(drained)
	}
	var out []models.Event
	for offset := 0; offset < len(drained); offset += batchSize {
		end := offset + batchSize
		if end > len(drained) {
			end = len(drained)
		}
		chunk := drained[offset:end]
		payloads := make([]map[string]interface{}, len(chunk))
		metas := make([]map[string]string, len(chunk))
		for i, e := range chunk {
			payloads[i] = e.payload
			metas[i] = e.metadata
		}
		var (
			events []models.Event
			err    error
		)
		if len(chunk) == 1 {
			var one *models.Event
			one, err = u.ingest.Execute(payloads[0], metas[0])
			if one != nil {
				events = []models.Event{*one}
			}
		} else {
			events, err = u.batch.Execute(payloads, metas)
		}
		if err != nil {
			u.requeue(drained[offset:])
			return out, err
		}
		out = append(out, events...)
	}
	return out, nil
}

func (u *EventQueueUseCase) requeue(events []queuedEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()
	rest := append(append([]queuedEvent{}, events...), u.queue...)
	if u.cfg.QueueSize > 0 && len(rest) > u.cfg.QueueSize {
		rest = rest[len(rest)-u.cfg.QueueSize:]
	}
	u.queue = rest
}

func (u *EventQueueUseCase) loop() {
	t := time.NewTicker(u.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if _, err := u.Flush(); err != nil {
				u.diag.Warnf("queue flush failed: %v", err)
			}
		case <-u.stop:
			return
		}
	}
}
