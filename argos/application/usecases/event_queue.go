package usecases

import (
	"sync"
	"time"

	"gitlab.com/argossecops/argos-go/argos/domain/configuration"
	"gitlab.com/argossecops/argos-go/argos/domain/models"
	"gitlab.com/argossecops/argos-go/argos/ports/outbound"
)

type queuedEvent struct {
	payload  map[string]interface{}
	metadata map[string]string
}

// EventQueueUseCase is a bounded in-memory queue with periodic flushing.
type EventQueueUseCase struct {
	cfg     *configuration.Config
	ingest  *IngestEventUseCase
	batch   *IngestBatchUseCase
	diag    outbound.Diagnostics
	mu      sync.Mutex
	queue   []queuedEvent
	stop    chan struct{}
	running bool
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
	if u.running || u.cfg.FlushInterval <= 0 {
		u.mu.Unlock()
		return
	}
	u.running = true
	u.mu.Unlock()
	go u.loop()
}

func (u *EventQueueUseCase) Stop() {
	u.mu.Lock()
	if !u.running {
		u.mu.Unlock()
		return
	}
	u.running = false
	u.mu.Unlock()
	close(u.stop)
	_, _ = u.Flush()
}

func (u *EventQueueUseCase) Enqueue(payload map[string]interface{}, metadata map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.queue) >= u.cfg.QueueSize {
		u.queue = u.queue[1:]
	}
	u.queue = append(u.queue, queuedEvent{payload: payload, metadata: metadata})
}

func (u *EventQueueUseCase) Flush() ([]models.Event, error) {
	u.mu.Lock()
	if len(u.queue) == 0 {
		u.mu.Unlock()
		return nil, nil
	}
	drained := make([]queuedEvent, len(u.queue))
	copy(drained, u.queue)
	u.queue = nil
	u.mu.Unlock()

	payloads := make([]map[string]interface{}, len(drained))
	metas := make([]map[string]string, len(drained))
	for i, e := range drained {
		payloads[i] = e.payload
		metas[i] = e.metadata
	}
	return u.batch.Execute(payloads, metas)
}

func (u *EventQueueUseCase) loop() {
	t := time.NewTicker(u.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			_, _ = u.Flush()
		case <-u.stop:
			return
		}
	}
}
