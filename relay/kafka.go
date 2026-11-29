package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/oauth"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/byke-project/bridge/protocol"
)

// Limits on a Kafka call, as byke's bridge job keeps them.
const (
	maxKafkaMessages = 500
	maxKafkaWait     = 20 * time.Second
	maxKafkaTimeout  = 60 * time.Second
	maxReadBytes     = 16 << 20
)

// kafka serves a kafka stream: the cluster's address is checked against the allow list as a connect's is, then the
// relay sends or reads the messages itself, every broker it dials (the bootstrap ones, and every one the cluster names)
// checked against the allow list too.
func (r *Relay) kafka(s net.Conn, o protocol.Open) {
	started := time.Now()
	log := r.cfg.Log.With("call", o.Call, "target", o.Target, "address", o.Address(), "kind", "kafka")
	if _, ok := r.allowed(o.Host, o.Port); !ok {
		_ = protocol.WriteLine(s, protocol.Opened{Code: "not_allowed", Error: "this relay's allow list does not name " + o.Address()})
		log.Warn("refused", "outcome", "not_allowed")
		return
	}
	if err := protocol.WriteLine(s, protocol.Opened{OK: true}); err != nil {
		return
	}
	_ = s.SetReadDeadline(time.Now().Add(30 * time.Second))
	var call protocol.KafkaCall
	if err := protocol.ReadLine(s, &call); err != nil {
		return
	}
	_ = s.SetReadDeadline(time.Time{})
	timeout := time.Duration(call.TimeoutMs) * time.Millisecond
	if timeout <= 0 || timeout > maxKafkaTimeout {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	answer := r.kafkaCall(ctx, call)
	_ = protocol.WriteLine(s, answer)
	outcome := "done"
	if !answer.OK {
		outcome = answer.Code
	}
	log.Info("kafka", "op", call.Op, "topic", call.Topic, "outcome", outcome, "messages", len(answer.Messages),
		"duration_ms", time.Since(started).Milliseconds())
}

func failed(code, msg string) protocol.KafkaAnswer {
	return protocol.KafkaAnswer{Code: code, Error: msg}
}

func (r *Relay) kafkaCall(ctx context.Context, call protocol.KafkaCall) protocol.KafkaAnswer {
	if len(call.Brokers) == 0 || call.Topic == "" {
		return failed("invalid_request", "a Kafka call names its brokers and its topic")
	}
	for _, b := range call.Brokers {
		host, port, err := splitHostPort(b)
		if err != nil {
			return failed("invalid_request", "a broker is host:port")
		}
		if _, ok := r.allowed(host, port); !ok {
			return failed("not_allowed", "this relay's allow list does not name the broker "+b)
		}
	}
	opts, err := r.kafkaOptions(call)
	if err != nil {
		return failed("invalid_request", err.Error())
	}
	switch call.Op {
	case "send":
		return r.kafkaSend(ctx, call, opts)
	case "read":
		return r.kafkaRead(ctx, call, opts)
	case "commit":
		return r.kafkaCommit(ctx, call, opts)
	}
	return failed("invalid_request", "op is send, read or commit")
}

// kafkaOptions are the client's: the brokers, a dialer held to the allow list, TLS, and the sign-in.
func (r *Relay) kafkaOptions(call protocol.KafkaCall) ([]kgo.Opt, error) {
	var tlsCfg *tls.Config
	if call.TLS {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		if strings.TrimSpace(call.CA) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(call.CA)) {
				return nil, errors.New("the certificate authority is not PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
		if call.SignIn.Certificate != "" {
			pair, err := tls.X509KeyPair([]byte(call.SignIn.Certificate), []byte(call.SignIn.Key))
			if err != nil {
				return nil, errors.New("the client certificate and key could not be read")
			}
			tlsCfg.Certificates = []tls.Certificate{pair}
		}
	}
	dialTimeout := r.cfg.DialTimeout
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := splitHostPort(address)
		if err != nil {
			return nil, err
		}
		addr, ok := r.allowed(host, port)
		if !ok {
			// A broker the cluster names that the allow list does not: never dialled.
			return nil, fmt.Errorf("this relay's allow list does not name the broker %s", address)
		}
		d := net.Dialer{Timeout: dialTimeout}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil || tlsCfg == nil {
			return c, err
		}
		cfg := tlsCfg.Clone()
		cfg.ServerName = host // the broker's name, checked against its certificate
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return tc, nil
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(call.Brokers...),
		kgo.Dialer(dial),
		kgo.ClientID("byke-bridge"),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerBatchMaxBytes(1<<20 + 64<<10),
		kgo.FetchIsolationLevel(kgo.ReadCommitted()),
	}
	var mech sasl.Mechanism
	switch strings.ToUpper(call.SignIn.Mechanism) {
	case "":
	case "PLAIN":
		mech = plain.Auth{User: call.SignIn.Username, Pass: call.SignIn.Password}.AsMechanism()
	case "SCRAM-SHA-256":
		mech = scram.Auth{User: call.SignIn.Username, Pass: call.SignIn.Password}.AsSha256Mechanism()
	case "SCRAM-SHA-512":
		mech = scram.Auth{User: call.SignIn.Username, Pass: call.SignIn.Password}.AsSha512Mechanism()
	case "OAUTHBEARER":
		mech = oauth.Auth{Token: call.SignIn.Token, Extensions: call.SignIn.Extensions}.AsMechanism()
	default:
		return nil, fmt.Errorf("a SASL mechanism is plain, scram-sha-256, scram-sha-512 or oauthbearer")
	}
	if mech != nil {
		opts = append(opts, kgo.SASL(mech))
	}
	return opts, nil
}

func (r *Relay) kafkaSend(ctx context.Context, call protocol.KafkaCall, opts []kgo.Opt) protocol.KafkaAnswer {
	if len(call.Messages) == 0 || len(call.Messages) > maxKafkaMessages {
		return failed("invalid_request", fmt.Sprintf("a send has 1 to %d messages", maxKafkaMessages))
	}
	// As Kafka's Java producer (byke's direct sends): a topic the cluster creates on first use is created.
	key := kafkaKey(call) + "|p"
	kc, fresh, err := r.clients().client(key, append(opts, kgo.AllowAutoTopicCreation()))
	if err != nil {
		return failed("invalid_request", err.Error())
	}
	cl := kc.cl
	if fresh {
		if a, bad := ping(ctx, cl); bad {
			r.clients().drop(key)
			return a
		}
	}
	records := make([]*kgo.Record, 0, len(call.Messages))
	for _, m := range call.Messages {
		rec := &kgo.Record{Topic: call.Topic, Key: m.Key, Value: m.Value}
		for k, v := range m.Headers {
			rec.Headers = append(rec.Headers, kgo.RecordHeader{Key: k, Value: v})
		}
		records = append(records, rec)
	}
	results := cl.ProduceSync(ctx, records...)
	out := protocol.KafkaAnswer{OK: true, Topic: call.Topic}
	for _, res := range results {
		if res.Err != nil {
			return r.dropOn(key, kafkaFailure(res.Err))
		}
		out.Messages = append(out.Messages, protocol.KafkaMessage{Partition: res.Record.Partition, Offset: res.Record.Offset,
			TimestampMs: res.Record.Timestamp.UnixMilli()})
	}
	return out
}

func (r *Relay) kafkaRead(ctx context.Context, call protocol.KafkaCall, opts []kgo.Opt) protocol.KafkaAnswer {
	rd := call.Read
	if rd == nil {
		return failed("invalid_request", "a read names its group, or a partition and offset")
	}
	if rd.Max < 1 || rd.Max > maxKafkaMessages {
		rd.Max = 100
	}
	wait := time.Duration(rd.WaitMs) * time.Millisecond
	if wait > maxKafkaWait {
		wait = maxKafkaWait
	}
	if wait < 300*time.Millisecond {
		wait = 300 * time.Millisecond
	}
	adminKey := kafkaKey(call) + "|p"
	kc, fresh, err := r.clients().client(adminKey, append(opts, kgo.AllowAutoTopicCreation()))
	if err != nil {
		return failed("invalid_request", err.Error())
	}
	if fresh {
		if a, bad := ping(ctx, kc.cl); bad {
			r.clients().drop(adminKey)
			return a
		}
	}
	adm := kadm.NewClient(kc.cl)
	topics, err := adm.ListTopics(ctx, call.Topic)
	if err != nil {
		return kafkaFailure(err)
	}
	td, ok := topics[call.Topic]
	if !ok || td.Err != nil {
		return failed("kafka_unknown_topic", "the cluster has no topic "+call.Topic)
	}
	start := map[int32]kgo.Offset{}
	switch {
	case rd.Partition != nil && rd.Offset != nil:
		if _, ok := td.Partitions[*rd.Partition]; !ok {
			return failed("invalid_request", fmt.Sprintf("the topic has no partition %d", *rd.Partition))
		}
		start[*rd.Partition] = kgo.NewOffset().At(*rd.Offset)
	case rd.Group != "":
		committed, err := adm.FetchOffsets(ctx, rd.Group)
		if err != nil && !errors.Is(err, kerr.GroupIDNotFound) {
			return kafkaFailure(err)
		}
		var none []int32
		for p := range td.Partitions {
			if o, ok := committed.Lookup(call.Topic, p); ok && o.Err == nil && o.At >= 0 {
				start[p] = kgo.NewOffset().At(o.At)
			} else {
				none = append(none, p)
			}
		}
		if len(none) > 0 {
			// A group with no offset yet for a partition is anchored where this read starts, committed now: a later read
			// (a trigger's next, after a peek) starts there, not at a later end.
			var listed kadm.ListedOffsets
			if rd.From == "earliest" {
				listed, err = adm.ListStartOffsets(ctx, call.Topic)
			} else {
				listed, err = adm.ListEndOffsets(ctx, call.Topic)
			}
			if err != nil {
				return kafkaFailure(err)
			}
			anchor := kadm.Offsets{}
			for _, p := range none {
				lo, ok := listed.Lookup(call.Topic, p)
				if !ok || lo.Err != nil {
					return failed("kafka_failed", fmt.Sprintf("the cluster did not say where partition %d starts or ends", p))
				}
				start[p] = kgo.NewOffset().At(lo.Offset)
				anchor.Add(kadm.Offset{Topic: call.Topic, Partition: p, At: lo.Offset, LeaderEpoch: -1})
			}
			resp, err := adm.CommitOffsets(ctx, rd.Group, anchor)
			if err == nil {
				err = resp.Error()
			}
			if err != nil {
				return kafkaFailure(err)
			}
		}
	default:
		return failed("invalid_request", "a read names its group, or a partition and offset")
	}
	// The consumer of this cluster, topic and group (or replay), kept: moved to this read's offsets, one read at a time.
	who := rd.Group
	if who == "" {
		who = "~replay"
	}
	consumerKey := kafkaKey(call) + "|c|" + call.Topic + "|" + who
	cc, cfresh, err := r.clients().client(consumerKey, append(opts, kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{call.Topic: start})))
	if err != nil {
		return failed("invalid_request", err.Error())
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	consumer := cc.cl
	if cfresh {
		for p := range start {
			cc.consuming[p] = true
		}
	} else {
		// Every partition it consumed is let go (what it had fetched past the last read is dropped) and taken again at
		// this read's offsets.
		var gone []int32
		for p := range cc.consuming {
			gone = append(gone, p)
		}
		if len(gone) > 0 {
			consumer.RemoveConsumePartitions(map[string][]int32{call.Topic: gone})
		}
		consumer.AddConsumePartitions(map[string]map[int32]kgo.Offset{call.Topic: start})
		cc.consuming = map[int32]bool{}
		for p := range start {
			cc.consuming[p] = true
		}
	}
	out := protocol.KafkaAnswer{OK: true, Topic: call.Topic}
	next := map[int32]int64{}
	bytes := 0
	until := time.Now().Add(wait)
	for len(out.Messages) < rd.Max && time.Now().Before(until) {
		pctx, pcancel := context.WithDeadline(ctx, until)
		fetches := consumer.PollRecords(pctx, rd.Max-len(out.Messages))
		pcancel()
		if err := fetchError(fetches); err != nil {
			r.clients().drop(consumerKey)
			return r.dropOn(adminKey, kafkaFailure(err))
		}
		full := false
		fetches.EachRecord(func(rec *kgo.Record) {
			if full || len(out.Messages) >= rd.Max {
				return
			}
			if bytes+len(rec.Key)+len(rec.Value) > maxReadBytes && len(out.Messages) > 0 {
				full = true
				return
			}
			bytes += len(rec.Key) + len(rec.Value)
			m := protocol.KafkaMessage{Partition: rec.Partition, Offset: rec.Offset, TimestampMs: rec.Timestamp.UnixMilli(),
				Key: rec.Key, Value: rec.Value}
			for _, h := range rec.Headers {
				if m.Headers == nil {
					m.Headers = map[string][]byte{}
				}
				m.Headers[h.Key] = h.Value
			}
			out.Messages = append(out.Messages, m)
			next[rec.Partition] = rec.Offset + 1
		})
		if full || ctx.Err() != nil {
			break
		}
	}
	if rd.Group != "" && rd.Commit && len(next) > 0 {
		offsets := kadm.Offsets{}
		for p, o := range next {
			offsets.Add(kadm.Offset{Topic: call.Topic, Partition: p, At: o, LeaderEpoch: -1})
		}
		resp, err := adm.CommitOffsets(ctx, rd.Group, offsets)
		if err == nil {
			err = resp.Error()
		}
		if err != nil {
			return kafkaFailure(err)
		}
	}
	return out
}

// kafkaCommit moves a group's offsets (a read made with commit false, committed once its messages are taken care of).
func (r *Relay) kafkaCommit(ctx context.Context, call protocol.KafkaCall, opts []kgo.Opt) protocol.KafkaAnswer {
	c := call.Commit
	if c == nil || c.Group == "" {
		return failed("invalid_request", "a commit names its consumer group and its offsets")
	}
	key := kafkaKey(call) + "|p"
	kc, fresh, err := r.clients().client(key, append(opts, kgo.AllowAutoTopicCreation()))
	if err != nil {
		return failed("invalid_request", err.Error())
	}
	cl := kc.cl
	if fresh {
		if a, bad := ping(ctx, cl); bad {
			r.clients().drop(key)
			return a
		}
	}
	out := protocol.KafkaAnswer{OK: true, Topic: call.Topic}
	if len(c.Offsets) == 0 {
		return out
	}
	offsets := kadm.Offsets{}
	for _, o := range c.Offsets {
		offsets.Add(kadm.Offset{Topic: call.Topic, Partition: o.Partition, At: o.Offset, LeaderEpoch: -1})
		out.Messages = append(out.Messages, protocol.KafkaMessage{Partition: o.Partition, Offset: o.Offset})
	}
	resp, err := kadm.NewClient(cl).CommitOffsets(ctx, c.Group, offsets)
	if err == nil {
		err = resp.Error()
	}
	if err != nil {
		return kafkaFailure(err)
	}
	return out
}

// dropOn forgets key's kept client when a's failure says it would fail again as it is (its sign-in, its TLS): it is
// made anew, signing in again, next time.
func (r *Relay) dropOn(key string, a protocol.KafkaAnswer) protocol.KafkaAnswer {
	if a.Code == "kafka_auth_failed" || a.Code == "kafka_tls_failed" {
		r.clients().drop(key)
	}
	return a
}

// ping reaches the cluster once (connecting signs in), so a refused sign-in or TLS is said at once, not retried until
// the call's time is up.
func ping(ctx context.Context, cl *kgo.Client) (protocol.KafkaAnswer, bool) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := cl.Ping(pctx); err != nil {
		return kafkaFailure(err), true
	}
	return protocol.KafkaAnswer{}, false
}

// fetchError is a fetch's first error that is not the poll's own deadline.
func fetchError(f kgo.Fetches) error {
	for _, e := range f.Errors() {
		if errors.Is(e.Err, context.DeadlineExceeded) || errors.Is(e.Err, context.Canceled) {
			continue
		}
		return e.Err
	}
	return nil
}

// kafkaFailure says a client's error in the bridge's words.
func kafkaFailure(err error) protocol.KafkaAnswer {
	msg := firstLine(err.Error())
	switch {
	case errors.Is(err, kerr.SaslAuthenticationFailed), errors.Is(err, kerr.IllegalSaslState),
		errors.Is(err, kerr.UnsupportedSaslMechanism):
		return failed("kafka_auth_failed", "the Kafka cluster refused the sign-in: "+msg)
	case errors.Is(err, kerr.TopicAuthorizationFailed), errors.Is(err, kerr.ClusterAuthorizationFailed):
		return failed("kafka_not_allowed", "the sign-in may not use this topic")
	case errors.Is(err, kerr.GroupAuthorizationFailed):
		return failed("kafka_not_allowed", "the sign-in may not use this consumer group")
	case errors.Is(err, kerr.UnknownMemberID), errors.Is(err, kerr.IllegalGeneration), errors.Is(err, kerr.RebalanceInProgress):
		return failed("kafka_group_busy", "the consumer group has members of its own, so byke can't commit for it: give byke a group of its own")
	case errors.Is(err, kerr.UnknownTopicOrPartition):
		return failed("kafka_unknown_topic", "the cluster has no such topic")
	case errors.Is(err, kerr.MessageTooLarge), errors.Is(err, kerr.RecordListTooLarge):
		return failed("body_too_large", "the cluster refused a message as too large")
	case errors.Is(err, context.DeadlineExceeded):
		return failed("timeout", "the Kafka cluster did not answer in time")
	case strings.Contains(msg, "allow list does not name"):
		return failed("not_allowed", msg)
	case strings.Contains(strings.ToLower(msg), "x509") || strings.Contains(strings.ToLower(msg), "tls"):
		return failed("kafka_tls_failed", "the Kafka cluster's TLS was not accepted: "+msg)
	}
	return failed("kafka_failed", "the Kafka cluster: "+msg)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func splitHostPort(address string) (string, int, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("a port is 1-65535")
	}
	return host, port, nil
}
