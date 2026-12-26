package auth

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	LoginWindow            = 10 * time.Minute
	LoginBanTime           = 6 * LoginWindow
	LoginLimit             = 8
	LoginGlobalLimit       = 200
	MaxBans                = 200
	MaxLoginInflight       = 16
	SubscriptionWindow     = time.Minute
	SubscriptionLimit      = 30
	MaxSubscriptionClients = 2048
)

type Ban struct {
	Until int64 `json:"until"`
	Fails int   `json:"fails"`
}

// LoginLimiter preserves per-IP and global failure rate limits and persistent
// bans. Begin/Finish reserves an in-flight slot so parallel attempts cannot
// all proceed past a stale failure count.
type LoginLimiter struct {
	mu            sync.Mutex
	failures      map[string][]time.Time
	global        []time.Time
	inflight      map[string]int
	inflightTotal int
	bans          map[string]Ban
	path          string
}

func NewLoginLimiter(path string) (*LoginLimiter, error) {
	l := &LoginLimiter{failures: make(map[string][]time.Time), inflight: make(map[string]int), bans: make(map[string]Ban), path: path}
	if path == "" {
		return l, nil
	}
	b, err := readPrivate(path, 1<<20)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &l.bans); err != nil || l.bans == nil {
		return nil, errors.New("invalid login bans state")
	}
	return l, nil
}
func trimTimes(list []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(list) && list[i].Before(cutoff) {
		i++
	}
	return list[i:]
}
func (l *LoginLimiter) prune(now time.Time) {
	cutoff := now.Add(-LoginWindow)
	l.global = trimTimes(l.global, cutoff)
	for client, bucket := range l.failures {
		bucket = trimTimes(bucket, cutoff)
		if len(bucket) == 0 {
			delete(l.failures, client)
		} else {
			l.failures[client] = bucket
		}
	}
	for client, ban := range l.bans {
		if ban.Until <= now.Unix() {
			delete(l.bans, client)
		}
	}
}
func (l *LoginLimiter) blocked(client string, now time.Time) bool {
	return len(l.failures[client])+l.inflight[client] >= LoginLimit ||
		len(l.global)+l.inflightTotal >= LoginGlobalLimit ||
		l.inflightTotal >= MaxLoginInflight || l.bans[client].Until > now.Unix()
}
func (l *LoginLimiter) Blocked(client string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(now)
	return l.blocked(client, now)
}
func (l *LoginLimiter) persist() error {
	if l.path == "" {
		return nil
	}
	if len(l.bans) > MaxBans {
		type item struct {
			client string
			until  int64
		}
		items := make([]item, 0, len(l.bans))
		for c, b := range l.bans {
			items = append(items, item{c, b.Until})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].until != items[j].until {
				return items[i].until < items[j].until
			}
			return items[i].client < items[j].client
		})
		for i := 0; i < len(items)-MaxBans; i++ {
			delete(l.bans, items[i].client)
		}
	}
	b, err := json.Marshal(l.bans)
	if err != nil {
		return err
	}
	return writePrivate(l.path, b)
}
func (l *LoginLimiter) failed(client string, now time.Time) error {
	l.prune(now)
	if len(l.global) < LoginGlobalLimit {
		l.global = append(l.global, now)
	}
	if len(l.failures[client]) < LoginLimit {
		l.failures[client] = append(l.failures[client], now)
	}
	if len(l.failures[client]) >= LoginLimit {
		l.bans[client] = Ban{Until: now.Add(LoginBanTime).Unix(), Fails: len(l.failures[client])}
		return l.persist()
	}
	return nil
}
func (l *LoginLimiter) Failed(client string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failed(client, now)
}
func (l *LoginLimiter) succeeded(client string) error {
	delete(l.failures, client)
	if _, ok := l.bans[client]; ok {
		delete(l.bans, client)
		return l.persist()
	}
	return nil
}
func (l *LoginLimiter) Succeeded(client string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.succeeded(client)
}

// Outcome distinguishes invalid credentials from malformed/cancelled requests.
// Call finish exactly once; repeated calls are safe.
type LoginOutcome int

const (
	LoginAborted LoginOutcome = iota
	LoginFailed
	LoginSucceeded
)

func (l *LoginLimiter) Begin(client string, now time.Time) (finish func(LoginOutcome, time.Time) error, allowed bool) {
	l.mu.Lock()
	l.prune(now)
	if l.blocked(client, now) {
		l.mu.Unlock()
		return nil, false
	}
	l.inflight[client]++
	l.inflightTotal++
	l.mu.Unlock()
	var once sync.Once
	var result error
	return func(outcome LoginOutcome, when time.Time) error {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.inflight[client]--
			if l.inflight[client] <= 0 {
				delete(l.inflight, client)
			}
			l.inflightTotal--
			switch outcome {
			case LoginFailed:
				result = l.failed(client, when)
			case LoginSucceeded:
				result = l.succeeded(client)
			}
		})
		return result
	}, true
}

type subBucket struct {
	start time.Time
	count int
}
type SubscriptionLimiter struct {
	mu      sync.Mutex
	clients map[string]subBucket
}

func (l *SubscriptionLimiter) Allow(client string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.clients == nil {
		l.clients = make(map[string]subBucket)
	}
	for k, b := range l.clients {
		if b.start.Before(now.Add(-SubscriptionWindow)) {
			delete(l.clients, k)
		}
	}
	b, ok := l.clients[client]
	if !ok {
		if len(l.clients) >= MaxSubscriptionClients {
			return false
		}
		b.start = now
	}
	b.count++
	l.clients[client] = b
	return b.count <= SubscriptionLimit
}
