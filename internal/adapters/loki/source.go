package loki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

const (
	// DefaultPageSize is used when Source.PageSize is zero.
	DefaultPageSize = 1000
	// DefaultQuietLookback is the span before a window's end in which the selector must
	// have returned an entry for an empty window to be quiet.
	DefaultQuietLookback = 24 * time.Hour
)

// ErrUnparsable is returned (wrapped) by a Mapper for a line that is not in the format
// the mapper reads. The source counts it in Stats.Unparsable and goes on; any other
// mapper error stops the fetch.
var ErrUnparsable = errors.New("loki: line does not parse")

// Mapper turns the raw document of one entry into a normalised event.
type Mapper func(doc map[string]any) (core.Event, error)

// Stats are the counts of the most recent Fetch. Loki returns no total, so there is no
// HitsTotal: a number the server did not give is never reported.
type Stats struct {
	// Fetched is how many distinct entries were mapped and yielded.
	Fetched int
	// Unparsable counts entries the mapper refused with ErrUnparsable.
	Unparsable int
	// Pages is the number of query requests the fetch sent (not the probe).
	Pages int
	// Probed is true when a fetch with a line filter matched nothing and the same window
	// without the filter returned an entry, so the selector is alive.
	Probed bool
}

// Source streams the entries of one selector for a window, paging forward by timestamp.
type Source struct {
	Client *Client
	// Label names the source in events, run ids and output. Empty means DefaultLabel(Selector, SelectorRegex).
	Label    string
	Selector map[string]string
	// SelectorRegex are label matchers written name=~"re" beside the equality ones. Loki
	// anchors a regex to the whole label value. The config guarantees Selector holds at least
	// one equality matcher, so these can only narrow a stream set, never widen it.
	SelectorRegex map[string]string
	Contains      []string
	Map           Mapper           // defaults to DefaultMap
	Batch         core.BatchMapper // when set, replaces Map (an out-of-process plugin mapper)
	PageSize      int              // defaults to DefaultPageSize
	// FoldContains writes each Contains phrase as a case-insensitive regex line filter.
	FoldContains bool
	// EmptyIsQuiet makes an empty window a quiet answer when the selector returned an
	// entry in the QuietLookback before the window's end. Zero QuietLookback means DefaultQuietLookback.
	EmptyIsQuiet  bool
	QuietLookback time.Duration

	mu    sync.Mutex
	stats Stats
}

var (
	_ core.Source           = (*Source)(nil)
	_ core.DocScoped        = (*Source)(nil)
	_ core.ParseCounter     = (*Source)(nil)
	_ core.LivenessReporter = (*Source)(nil)
)

// DefaultLabel is "loki:" and the selector as sorted name=value pairs, then the regex
// matchers as sorted name=~regex pairs, so two sources that differ only in a regex have
// different labels.
func DefaultLabel(sel, selRe map[string]string) string {
	return "loki:" + selectorText(sel, selRe)
}

func selectorText(sel, selRe map[string]string) string {
	var parts []string
	for _, n := range sortedNames(sel) {
		parts = append(parts, n+"="+sel[n])
	}
	for _, n := range sortedNames(selRe) {
		parts = append(parts, n+"=~"+selRe[n])
	}
	return strings.Join(parts, ",")
}

func sortedNames(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Name identifies the source in events and errors.
func (s *Source) Name() string {
	if s.Label != "" {
		return s.Label
	}
	return DefaultLabel(s.Selector, s.SelectorRegex)
}

// DocScope is the endpoint this source reads, so Hunt counts an entry once when two
// sources on the same endpoint both return it.
func (s *Source) DocScope() string { return s.Client.URL }

// Stats reports the counts of the most recent Fetch.
func (s *Source) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Unparsable is Stats().Unparsable (core.ParseCounter).
func (s *Source) Unparsable() int { return s.Stats().Unparsable }

// Liveness reports that a fetch with a line filter matched nothing and the selector was
// shown alive. Loki gives no count, so IndexTotal stays 0: it means "not counted".
func (s *Source) Liveness() core.Liveness { return core.Liveness{Probed: s.Stats().Probed} }

// Close releases the batch mapper's resources (a plugin's child process) if it holds any.
func (s *Source) Close() error {
	if c, ok := s.Batch.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (s *Source) setStats(st Stats) {
	s.mu.Lock()
	s.stats = st
	s.mu.Unlock()
}

// quote writes v as a LogQL double-quoted string. The config refuses control characters,
// so only the backslash and the double quote need an escape; a control character that
// reaches here anyway is escaped as \x.. and cannot end the string.
func quote(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// BuildQuery writes the LogQL of a selector and its line filters: {a="b",c=~"d.*"} |= "x".
// The equality matchers come first, then the regex ones, each by sorted name. Label names
// must be valid (the config checks them); values, regexes and filter text are quoted, so
// none can end its string.
func BuildQuery(sel, selRe map[string]string, contains []string) string {
	return BuildQueryFold(sel, selRe, contains, false)
}

// BuildQueryFold is BuildQuery with an option to fold case. With fold, each phrase is
// written as the RE2 line filter |~ "(?i)<phrase>": the phrase goes through
// regexp.QuoteMeta first, so it stays a literal, and then through quote like every other
// value, so a backslash or a double quote in it (or one QuoteMeta added) cannot end the
// LogQL string. Every phrase is still its own filter, so they are ANDed as before.
func BuildQueryFold(sel, selRe map[string]string, contains []string, fold bool) string {
	var b strings.Builder
	b.WriteByte('{')
	first := true
	add := func(name, op, v string) {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(name + op + quote(v))
	}
	for _, n := range sortedNames(sel) {
		add(n, "=", sel[n])
	}
	for _, n := range sortedNames(selRe) {
		add(n, "=~", selRe[n])
	}
	b.WriteByte('}')
	for _, c := range contains {
		if fold {
			b.WriteString(" |~ " + quote("(?i)"+regexp.QuoteMeta(c)))
		} else {
			b.WriteString(" |= " + quote(c))
		}
	}
	return b.String()
}

// DefaultMap puts @timestamp in Time and the whole document in Fields and Raw.
func DefaultMap(doc map[string]any) (core.Event, error) {
	ts, _ := doc["@timestamp"].(string)
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return core.Event{}, fmt.Errorf("loki: bad or missing @timestamp: %w", err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return core.Event{}, fmt.Errorf("loki: marshal raw: %w", err)
	}
	return core.Event{Time: t, Fields: doc, Raw: raw}, nil
}

// DocKey is the identity of one entry: loki: and the SHA-256 of the stream labels (sorted
// by name), the nanosecond timestamp and the line, each length-prefixed so no value can
// be read as another. Two entries with the same labels, timestamp and line are one
// document (Loki returns them once too); a different timestamp makes a different one.
func DocKey(labels map[string]string, ts int64, line string) string {
	h := sha256.New()
	put := func(s string) { fmt.Fprintf(h, "%d:%s;", len(s), s) }
	for _, n := range sortedNames(labels) {
		put(n)
		put(labels[n])
	}
	put(strconv.FormatInt(ts, 10))
	put(line)
	return "loki:" + hex.EncodeToString(h.Sum(nil))
}

// document builds the raw document the mappers read: the shape of a Filebeat line.
func document(e entry) map[string]any {
	labels := make(map[string]any, len(e.Labels))
	doc := map[string]any{
		"@timestamp": time.Unix(0, e.TS).UTC().Format(time.RFC3339Nano),
		"message":    e.Line,
	}
	for k, v := range e.Labels {
		labels[k] = v
		doc["label."+k] = v
	}
	doc["labels"] = labels
	return doc
}

// Fetch streams every entry in the half-open window [From, To). It pages forward: each
// request asks for PageSize entries from the greatest timestamp seen (inclusive), and an
// entry already read is dropped by its document key. A full page that cannot move the
// cursor is an error, never a skip. A window with no entry yields core.ErrNoRecords.
func (s *Source) Fetch(ctx context.Context, w core.Window) iter.Seq2[core.Event, error] {
	return func(yield func(core.Event, error) bool) {
		s.setStats(Stats{})
		mp := s.Map
		if mp == nil {
			mp = DefaultMap
		}
		size := s.PageSize
		if size <= 0 {
			size = DefaultPageSize
		}
		size = min(size, MaxPageSize)
		logql := BuildQueryFold(s.Selector, s.SelectorRegex, s.Contains, s.FoldContains)
		fromNs, toNs := w.From.UnixNano(), w.To.UnixNano()

		seen := map[string]struct{}{}
		var st Stats
		cursor := fromNs
		for {
			if err := ctx.Err(); err != nil {
				yield(core.Event{}, err)
				return
			}
			entries, err := s.Client.queryRange(ctx, logql, cursor, toNs, size)
			if err != nil {
				yield(core.Event{}, err)
				return
			}
			st.Pages++
			// Streams follow each other in a page, so it is not in time order: sort it.
			// Ties break on the key so the order is the same on every read.
			maxTS := int64(-1)
			type keyed struct {
				e   entry
				key string
			}
			fresh := make([]keyed, 0, len(entries))
			for _, e := range entries {
				if e.TS < cursor || e.TS >= toNs {
					yield(core.Event{}, fmt.Errorf("%w: loki returned an entry outside the requested window", core.ErrSourceUnavailable))
					return
				}
				maxTS = max(maxTS, e.TS)
				k := DocKey(e.Labels, e.TS, e.Line)
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				fresh = append(fresh, keyed{e, k})
			}
			sort.Slice(fresh, func(i, j int) bool {
				if fresh[i].e.TS != fresh[j].e.TS {
					return fresh[i].e.TS < fresh[j].e.TS
				}
				return fresh[i].key < fresh[j].key
			})

			docs := make([]map[string]any, len(fresh))
			for i, f := range fresh {
				docs[i] = document(f.e)
			}
			var batch []core.MapResult
			if s.Batch != nil && len(docs) > 0 {
				var berr error
				batch, berr = s.Batch.MapBatch(ctx, docs)
				if berr != nil {
					yield(core.Event{}, fmt.Errorf("map page of %d entries: %w", len(docs), berr))
					return
				}
				if len(batch) != len(docs) {
					yield(core.Event{}, fmt.Errorf("map page: mapper returned %d results for %d entries", len(batch), len(docs)))
					return
				}
			}
			for i, f := range fresh {
				var ev core.Event
				var merr error
				if batch != nil {
					if batch[i].Unparsable {
						merr = ErrUnparsable
					} else {
						ev = batch[i].Event
						if raw, jerr := json.Marshal(docs[i]); jerr != nil {
							merr = fmt.Errorf("loki: marshal raw: %w", jerr)
						} else {
							ev.Raw = raw
						}
					}
				} else {
					ev, merr = mp(docs[i])
				}
				if errors.Is(merr, ErrUnparsable) {
					st.Unparsable++
					s.setStats(st)
					continue
				}
				if merr != nil {
					yield(core.Event{}, fmt.Errorf("map entry: %w", merr))
					return
				}
				if ev.Source == "" {
					ev.Source = s.Name()
				}
				ev.DocKey = f.key
				st.Fetched++
				s.setStats(st)
				if !yield(ev, nil) {
					return
				}
			}
			s.setStats(st)
			if len(entries) < size {
				break // a short page is the end of the window
			}
			// A full page may be cut: Loki says nothing about what lies beyond it. Go on
			// from its greatest timestamp, inclusive, and drop what was read.
			if maxTS <= cursor {
				yield(core.Event{}, fmt.Errorf("loki: a full page of %d entries shares the timestamp %d ns; cannot page past it (raise page_size, up to %d, or narrow the window)", size, cursor, MaxPageSize))
				return
			}
			cursor = maxTS
		}

		if st.Fetched == 0 && st.Unparsable > 0 {
			yield(core.Event{}, fmt.Errorf("%w: %s returned %d unparsable entries and none that parsed for [%s, %s); the mapper does not match this selector",
				core.ErrNoRecords, s.Name(), st.Unparsable, w.From.UTC().Format(time.RFC3339), w.To.UTC().Format(time.RFC3339)))
			return
		}
		if st.Fetched == 0 && len(s.Contains) > 0 {
			// A line filter makes "nothing matched" a normal answer, but only if the
			// selector is shown to be alive in the same window: ask for one entry
			// without the filter. A silent selector still fails below as no records.
			probe, err := s.Client.queryRange(ctx, BuildQuery(s.Selector, s.SelectorRegex, nil), fromNs, toNs, 1)
			if err != nil {
				yield(core.Event{}, fmt.Errorf("loki: liveness probe for an empty filtered window: %w", err))
				return
			}
			if len(probe) > 0 {
				st.Probed = true
				s.setStats(st)
				return
			}
		}
		if st.Fetched == 0 && s.EmptyIsQuiet {
			// Opted in: an empty window is quiet only if the same selector (no line
			// filter) returned an entry in the lookback that ends where the window ends.
			// A failed probe is an error; a selector with nothing in the lookback is dead
			// and falls through to no_records.
			look := s.QuietLookback
			if look <= 0 {
				look = DefaultQuietLookback
			}
			probe, err := s.Client.queryRange(ctx, BuildQuery(s.Selector, s.SelectorRegex, nil), toNs-look.Nanoseconds(), toNs, 1)
			if err != nil {
				yield(core.Event{}, fmt.Errorf("loki: liveness probe over the last %s for an empty window: %w", look, err))
				return
			}
			if len(probe) > 0 {
				st.Probed = true
				s.setStats(st)
				return
			}
		}
		if st.Fetched == 0 {
			yield(core.Event{}, fmt.Errorf("%w: %s returned no entries for [%s, %s)",
				core.ErrNoRecords, s.Name(), w.From.UTC().Format(time.RFC3339), w.To.UTC().Format(time.RFC3339)))
		}
	}
}
