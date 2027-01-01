// Package traceloom exports errors and spans through a bounded, in-memory queue.
package traceloom

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	envelopePath = "/v1/ingest/envelope"
	spansPath    = "/v1/ingest/spans"
)

// Config specifies a collector origin and service. Zero queue and timing
// settings select defaults. HTTPClient optionally supplies a test transport.
type Config struct {
	Endpoint                  string
	IngestKey                 string `json:"-"`
	Service                   string
	ReleaseSHA                string
	AllowInsecureHTTPLoopback bool
	QueueCapacity             int
	MaxRetries                int
	BaseBackoff               time.Duration
	MaxBackoff                time.Duration
	RequestTimeout            time.Duration
	HTTPClient                *http.Client
}

func (Config) String() string     { return "traceloom.Config{IngestKey:[REDACTED]}" }
func (c Config) GoString() string { return c.String() }

func (cfg *Config) validate() error {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(cfg.Endpoint, "?#") {
		return errors.New("traceloom: invalid collector endpoint")
	}
	authority := u.Host
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return errors.New("traceloom: invalid collector port")
		}
		authority = strings.TrimSuffix(authority, ":"+port)
	} else if strings.HasSuffix(authority, ":") {
		return errors.New("traceloom: empty collector port")
	}
	// Hostname alone would also accept bracketed DNS names and IPv4.
	loopback := authority == "127.0.0.1" || authority == "[::1]" ||
		len(authority) == len("localhost") && strings.EqualFold(authority, "localhost")
	if u.Scheme != "https" && !(cfg.AllowInsecureHTTPLoopback && u.Scheme == "http" && loopback) {
		return errors.New("traceloom: HTTPS required except for explicit loopback HTTP")
	}
	cfg.Endpoint = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if !validIngestKey(cfg.IngestKey) {
		return errors.New("traceloom: invalid ingest key")
	}
	if len(cfg.Service) > 64 || strings.TrimSpace(scrub(cfg.Service, 64)) == "" || len(cfg.ReleaseSHA) > 64 {
		return errors.New("traceloom: invalid service or release")
	}
	if cfg.QueueCapacity == 0 {
		cfg.QueueCapacity = 1024
	}
	if cfg.QueueCapacity < 16 || cfg.QueueCapacity > 16384 {
		return errors.New("traceloom: queue capacity outside 16..16384")
	}
	if cfg.MaxRetries < 0 || uint64(cfg.MaxRetries) > math.MaxUint32 ||
		cfg.BaseBackoff < 0 || cfg.MaxBackoff < 0 || cfg.RequestTimeout < 0 {
		return errors.New("traceloom: invalid retry or timeout settings")
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.BaseBackoff == 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	return nil
}

func (cfg Config) httpClient() *http.Client {
	client := &http.Client{
		Timeout: cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if cfg.HTTPClient != nil && cfg.HTTPClient.Transport != nil {
		client.Transport = cfg.HTTPClient.Transport
		return client
	}
	dialer := &net.Dialer{Timeout: cfg.RequestTimeout}
	cleartext := strings.HasPrefix(cfg.Endpoint, "http://")
	client.Transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Never resolve a cleartext localhost collector through DNS.
			host, port, err := net.SplitHostPort(addr)
			if err == nil && strings.EqualFold(host, "localhost") && cleartext {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
				if err == nil {
					return conn, nil
				}
				addr = net.JoinHostPort("::1", port)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    cfg.RequestTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true,
	}
	return client
}

type queuedItem struct {
	path string
	body string
}

// Client is safe for concurrent use. Call Shutdown to drain it before exiting.
type Client struct {
	service    string
	releaseSHA string
	queue      chan queuedItem
	admission  sync.RWMutex
	closed     bool
	cancel     context.CancelFunc
	done       chan struct{}

	enqueued               atomic.Uint64
	sent                   atomic.Uint64
	deduplicated           atomic.Uint64
	droppedQueueFull       atomic.Uint64
	droppedTransportFailed atomic.Uint64
	droppedPermanent4xx    atomic.Uint64
	droppedReentrant       atomic.Uint64
}

func (*Client) String() string     { return "traceloom.Client{IngestKey:[REDACTED]}" }
func (c *Client) GoString() string { return c.String() }

// Stats counts accepted queue items, transport outcomes and skipped captures.
// Deduplicated counts individual events or spans reported by the collector.
type Stats struct {
	Enqueued               uint64
	Sent                   uint64
	Deduplicated           uint64
	DroppedQueueFull       uint64
	DroppedTransportFailed uint64
	DroppedPermanent4xx    uint64
	DroppedReentrant       uint64
}

func (c *Client) Stats() Stats {
	return Stats{
		Enqueued:               c.enqueued.Load(),
		Sent:                   c.sent.Load(),
		Deduplicated:           c.deduplicated.Load(),
		DroppedQueueFull:       c.droppedQueueFull.Load(),
		DroppedTransportFailed: c.droppedTransportFailed.Load(),
		DroppedPermanent4xx:    c.droppedPermanent4xx.Load(),
		DroppedReentrant:       c.droppedReentrant.Load(),
	}
}

// New validates cfg and starts one exporter with a shared connection pool.
func New(cfg Config) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		service:    cfg.Service,
		releaseSHA: cfg.ReleaseSHA,
		queue:      make(chan queuedItem, cfg.QueueCapacity),
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	client := cfg.httpClient()
	ownsTransport := cfg.HTTPClient == nil || cfg.HTTPClient.Transport == nil
	// Suppress capture across clients even in transport goroutines, while
	// still forwarding exporter logs to the application's downstream handler.
	ctx = context.WithValue(ctx, captureKey{c}, true)
	ctx = context.WithValue(ctx, suppressCaptureKey{}, true)
	go func() {
		defer close(c.done)
		defer cancel()
		if ownsTransport {
			defer client.CloseIdleConnections()
		}
		for item := range c.queue {
			c.export(ctx, cfg, client, item)
		}
	}()
	return c, nil
}

func eventID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// CaptureError returns the assigned ID even if the queue is full.
func (c *Client) CaptureError(errorType, message string) string {
	id := eventID()
	c.CaptureEnvelope(Envelope{EventID: id, ErrorType: errorType, Message: message})
	return id
}

// CaptureEnvelope fills missing defaults and queues a scrubbed snapshot.
func (c *Client) CaptureEnvelope(env Envelope) bool {
	if env.Schema == "" {
		env.Schema = EnvelopeSchema
	}
	if env.EventID == "" {
		env.EventID = eventID()
	}
	if env.TimestampNS == 0 {
		env.TimestampNS = uint64(time.Now().UnixNano())
	}
	if env.Service == "" {
		env.Service = c.service
	}
	if env.ReleaseSHA == "" {
		env.ReleaseSHA = c.releaseSHA
	}
	if env.ErrorType == "" {
		env.ErrorType = "Error"
	}
	if env.Level == "" {
		env.Level = "error"
	}
	body, ok := env.encode()
	return ok && c.enqueue(queuedItem{envelopePath, body})
}

// CaptureSpans queues a scrubbed snapshot of a native span batch.
func (c *Client) CaptureSpans(batch SpanBatch) bool {
	if batch.Schema == "" {
		batch.Schema = SpansSchema
	}
	if batch.Service == "" {
		batch.Service = c.service
	}
	body, ok := batch.encode()
	return ok && c.enqueue(queuedItem{spansPath, body})
}

func (c *Client) enqueue(item queuedItem) bool {
	// Shutdown is the only writer. Never wait behind it or send after close.
	if !c.admission.TryRLock() {
		return false
	}
	defer c.admission.RUnlock()
	if c.closed {
		return false
	}
	select {
	case c.queue <- item:
		c.enqueued.Add(1)
		return true
	default:
		c.droppedQueueFull.Add(1)
		return false
	}
}

// Shutdown closes admission once. An expired context aborts pending exports.
// Subsequent calls can wait for the worker to finish accounting for drops.
func (c *Client) Shutdown(ctx context.Context) error {
	c.admission.Lock()
	if !c.closed {
		c.closed = true
		close(c.queue)
	}
	c.admission.Unlock()

	select {
	case <-c.done:
		return nil
	default:
	}
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		c.cancel()
		return ctx.Err()
	}
}

func (c *Client) export(ctx context.Context, cfg Config, client *http.Client, item queuedItem) {
	for attempt := uint32(0); ctx.Err() == nil; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint+item.path, strings.NewReader(item.body))
		if err != nil {
			break
		}
		req.Header.Set("Authorization", "Bearer "+cfg.IngestKey)
		req.Header.Set("Content-Type", "application/json")
		var retryAfter *time.Duration
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
			resp.Body.Close()
			switch ClassifyHTTPStatus(resp.StatusCode) {
			case RetryActionAccept:
				if resp.StatusCode == http.StatusAccepted && readErr == nil && len(body) <= 4096 {
					c.deduplicated.Add(receiptCount(item.path, body))
				}
				c.sent.Add(1)
				return
			case RetryActionDropPermanent4xx:
				c.droppedPermanent4xx.Add(1)
				return
			case RetryActionRetry:
				if delay, ok := ParseRetryAfter(resp.Header.Get("Retry-After"), cfg.MaxBackoff, time.Now()); ok {
					retryAfter = &delay
				}
			}
		}
		if attempt == uint32(cfg.MaxRetries) || ctx.Err() != nil {
			break
		}
		var jitter [1]byte
		rand.Read(jitter[:])
		delay := ComputeBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff, retryAfter, jitter[0])
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	c.droppedTransportFailed.Add(1)
}

func receiptCount(path string, body []byte) uint64 {
	if path == spansPath {
		var receipt struct {
			Accepted     *uint64 `json:"accepted"`
			Deduplicated uint64  `json:"deduplicated"`
		}
		if json.Unmarshal(body, &receipt) == nil && receipt.Accepted != nil {
			return receipt.Deduplicated
		}
	} else {
		var receipt struct {
			Deduplicated bool `json:"deduplicated"`
		}
		if json.Unmarshal(body, &receipt) == nil && receipt.Deduplicated {
			return 1
		}
	}
	return 0
}
