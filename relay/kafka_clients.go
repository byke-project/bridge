package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/byke-project/bridge/protocol"
)

// Kafka clients are kept between calls (since v0.2.2): byke's triggers read every few seconds, and a new client each
// time would sign in and shake hands with every broker again. A client is kept per cluster, sign-in and authority (for
// sends, offsets and commits), and a consumer per those and a topic and group (moved to each read's offsets); each
// closes after kafkaIdle unused, and at most kafkaMaxClients are kept (the longest unused closes first).
const (
	kafkaIdle       = 5 * time.Minute
	kafkaMaxClients = 64
)

type keptClient struct {
	cl *kgo.Client
	// mu holds the client for one call at a time where that matters (a consumer: one read at a time).
	mu   sync.Mutex
	used time.Time
	// consuming: a consumer's partitions now (direct consuming), so a read can move them.
	consuming map[int32]bool
}

type kafkaClients struct {
	mu   sync.Mutex
	kept map[string]*keptClient
}

func (r *Relay) clients() *kafkaClients {
	r.kafkaOnce.Do(func() { r.kafkaKept = &kafkaClients{kept: map[string]*keptClient{}} })
	return r.kafkaKept
}

// kafkaKey tells one cluster, sign-in and authority from another (a hash: never the sign-in as written).
func kafkaKey(call protocol.KafkaCall) string {
	b, _ := json.Marshal(struct {
		Brokers []string             `json:"b"`
		SignIn  protocol.KafkaSignIn `json:"s"`
		TLS     bool                 `json:"t"`
		CA      string               `json:"c"`
	}{call.Brokers, call.SignIn, call.TLS, call.CA})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// client is the kept client for key, made with opts when there is none (fresh true: it has not reached the cluster yet).
func (k *kafkaClients) client(key string, opts []kgo.Opt) (*keptClient, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closeIdle(key)
	if c, ok := k.kept[key]; ok {
		c.used = time.Now()
		return c, false, nil
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, false, err
	}
	c := &keptClient{cl: cl, used: time.Now(), consuming: map[int32]bool{}}
	k.kept[key] = c
	return c, true, nil
}

// drop closes and forgets key's client (one whose sign-in or TLS failed is made anew next time).
func (k *kafkaClients) drop(key string) {
	k.mu.Lock()
	c, ok := k.kept[key]
	delete(k.kept, key)
	k.mu.Unlock()
	if ok {
		go c.cl.Close()
	}
}

// closeIdle closes clients unused for kafkaIdle, and the longest unused past kafkaMaxClients (never keep's, never one
// in use). Called with k.mu held.
func (k *kafkaClients) closeIdle(keep string) {
	type aged struct {
		key  string
		used time.Time
	}
	var all []aged
	for key, c := range k.kept {
		all = append(all, aged{key, c.used})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].used.Before(all[j].used) })
	over := len(all) - kafkaMaxClients + 1
	for _, a := range all {
		if a.key == keep {
			continue
		}
		c := k.kept[a.key]
		if time.Since(a.used) < kafkaIdle && over <= 0 {
			continue
		}
		if !c.mu.TryLock() {
			continue
		}
		delete(k.kept, a.key)
		c.mu.Unlock()
		go c.cl.Close()
		over--
	}
}

// close closes every kept client (the relay stopping).
func (k *kafkaClients) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, c := range k.kept {
		delete(k.kept, key)
		go c.cl.Close()
	}
}
