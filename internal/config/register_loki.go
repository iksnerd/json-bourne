package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/iksnerd/json-bourne/internal/adapters/kibana"
	"github.com/iksnerd/json-bourne/internal/adapters/loki"
	"github.com/iksnerd/json-bourne/internal/core"
)

// lokiSpec is `type: loki` (RFC 0020): a Loki, or a Grafana data source proxy in front of
// one. The config is data, as it is for kibana: a label selector and optional line
// filters, which jb writes into LogQL. There is no raw LogQL key.
type lokiSpec struct {
	// URL is the base: a Loki root, or a Grafana proxy base such as
	// https://grafana.example.com/api/datasources/proxy/uid/<uid>.
	URL string `yaml:"url"`
	// TokenEnv names the environment variable that holds the bearer token. Optional for a
	// Loki that needs none; required when the url is a Grafana data source proxy.
	TokenEnv string `yaml:"token_env"`
	// Tenant is sent as X-Scope-OrgID. One tenant; the a|b multi-tenant form is refused.
	Tenant string `yaml:"tenant"`
	// DatasourceUIDs are the Grafana data source UIDs this source may read. Required when
	// the url names one (/api/datasources/proxy/uid/<uid>), and the UID must be in it; refused
	// when the url names none.
	DatasourceUIDs []string `yaml:"datasource_uids"`
	// Name labels the source in events, run ids and output. Default "loki:" and the selector.
	Name string `yaml:"name"`
	// Selector is the stream labels to read by equality: at least 1 pair; with selector_regex, at most 8 matchers in all.
	Selector map[string]string `yaml:"selector"`
	// SelectorRegex are regex label matchers (name=~"re"), RE2, anchored to the whole value
	// by Loki. They count toward the 8-matcher cap and need at least one `selector` pair.
	SelectorRegex map[string]string `yaml:"selector_regex"`
	// Contains are line filters; every string must appear in the line (AND).
	Contains []string `yaml:"contains"`
	// ContainsFold makes every contains phrase match in any letter case: each is sent as
	// the RE2 line filter |~ "(?i)<phrase>" with the phrase quoted as a literal. Default
	// false: a case-sensitive substring. Needs contains.
	ContainsFold bool `yaml:"contains_fold"`
	// EmptyIsQuiet opts this source in to a quiet answer: a window with no entry is quiet
	// (complete, exit 0) when the same selector returned an entry in the QuietLookback
	// that ends where the window ends; with none it stays no_records. A detector's own
	// empty_is_quiet is accepted over a loki source only when this is true.
	EmptyIsQuiet bool `yaml:"empty_is_quiet"`
	// QuietLookback is how far back the liveness check looks: 1m to 7d, "24h" when empty.
	// Needs empty_is_quiet.
	QuietLookback string `yaml:"quiet_lookback"`
	Mapper        string `yaml:"mapper"`
	// MapperConfig is handed to a mapper that takes one, as for kibana.
	MapperConfig map[string]any `yaml:"mapper_config"`
	PageSize     int            `yaml:"page_size"`
}

const (
	maxSelector      = 8
	maxSelectorText  = 512
	maxContains      = 8
	maxContainsText  = 256
	maxDatasources   = 16
	minQuietLookback = time.Minute
	maxQuietLookback = 7 * 24 * time.Hour
)

var (
	lokiLabelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)
	lokiTenant    = regexp.MustCompile(`^[A-Za-z0-9!_.*'()-]{1,150}$`)
	lokiUID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func registerLoki(m map[string]func(*yaml.Node) (sourceSpec, error)) {
	m["loki"] = func(n *yaml.Node) (sourceSpec, error) {
		var s lokiSpec
		if err := decodeNode(n, &s); err != nil {
			return nil, err
		}
		if err := s.validate(); err != nil {
			return nil, err
		}
		return s, nil
	}
}

func (s lokiSpec) label() string {
	if s.Name != "" {
		return s.Name
	}
	return loki.DefaultLabel(s.Selector, s.SelectorRegex)
}

func (s lokiSpec) mapperDeclared() (string, map[string]any) { return s.Mapper, s.MapperConfig }

func cleanText(where, v string, max int) error {
	if v == "" || len(v) > max {
		return fmt.Errorf("%s: must be 1-%d characters", where, max)
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%s: must not contain control or format characters", where)
		}
	}
	return nil
}

func (s lokiSpec) validate() error {
	if s.Name != "" && !sourceName.MatchString(s.Name) {
		return errors.New("name must match ^[a-z][a-z0-9_.:-]{0,63}$ (lower case, no slash)")
	}
	if s.PageSize < 0 || s.PageSize > loki.MaxPageSize {
		return fmt.Errorf("page_size %d outside 0..%d", s.PageSize, loki.MaxPageSize)
	}
	if len(s.Selector) == 0 {
		return fmt.Errorf("selector needs 1 to %d label=value pairs; selector_regex alone is refused, a regex can match the empty value and select every stream", maxSelector)
	}
	if len(s.Selector)+len(s.SelectorRegex) > maxSelector {
		return fmt.Errorf("selector and selector_regex hold %d matchers, at most %d", len(s.Selector)+len(s.SelectorRegex), maxSelector)
	}
	for k, v := range s.Selector {
		if !lokiLabelName.MatchString(k) {
			return fmt.Errorf("selector: label name %q must match [a-zA-Z_][a-zA-Z0-9_]*", k)
		}
		if err := cleanText("selector."+k, v, maxSelectorText); err != nil {
			return err
		}
	}
	for k, v := range s.SelectorRegex {
		if !lokiLabelName.MatchString(k) {
			return fmt.Errorf("selector_regex: label name %q must match [a-zA-Z_][a-zA-Z0-9_]*", k)
		}
		if _, dup := s.Selector[k]; dup {
			return fmt.Errorf("selector_regex.%s: the label is already in selector; one matcher per label", k)
		}
		if err := cleanText("selector_regex."+k, v, maxSelectorText); err != nil {
			return err
		}
		if _, err := regexp.Compile(v); err != nil {
			return fmt.Errorf("selector_regex.%s: not a valid RE2 regular expression: %v", k, err)
		}
	}
	if len(s.Contains) > maxContains {
		return fmt.Errorf("contains: %d strings, at most %d", len(s.Contains), maxContains)
	}
	if s.Contains != nil && len(s.Contains) == 0 {
		return errors.New("contains: an empty list; remove the key or add a string")
	}
	for i, c := range s.Contains {
		if err := cleanText(fmt.Sprintf("contains[%d]", i), c, maxContainsText); err != nil {
			return err
		}
	}
	if s.ContainsFold && len(s.Contains) == 0 {
		return errors.New("contains_fold needs contains: with no line filter there is nothing to fold")
	}
	if _, err := s.quietLookback(); err != nil {
		return err
	}
	if s.Tenant != "" && !lokiTenant.MatchString(s.Tenant) {
		return errors.New("tenant must be one tenant id of letters, digits and !_.*'()- (the a|b multi-tenant form is not supported)")
	}
	if err := (kibanaSpec{Mapper: s.Mapper, MapperConfig: s.MapperConfig}).validateMapper(); err != nil {
		return err
	}
	if s.TokenEnv != "" && !envName.MatchString(s.TokenEnv) {
		return errors.New("token_env must name an environment variable (upper-case letters, digits, underscore); put the variable's name here, never the token")
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" {
		return errors.New("url must be an absolute https URL")
	}
	// The token travels in a header; refuse to send it in clear except to this machine.
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("url must use https (http is allowed for loopback only)")
	}
	if u.User != nil {
		return errors.New("url must not carry credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("url must carry no query string and no fragment")
	}
	return s.validateDatasources()
}

// quietLookback reads quiet_lookback: zero when unset (the adapter's default applies),
// else 1m to 7d. It is an error to set it without empty_is_quiet.
func (s lokiSpec) quietLookback() (time.Duration, error) {
	if s.QuietLookback == "" {
		return 0, nil
	}
	if !s.EmptyIsQuiet {
		return 0, errors.New("quiet_lookback needs empty_is_quiet: true on this source; it sets how far back the liveness check looks")
	}
	d, err := ParseAge(s.QuietLookback)
	if err != nil {
		return 0, fmt.Errorf("quiet_lookback: %v", err)
	}
	if d < minQuietLookback || d > maxQuietLookback {
		return 0, fmt.Errorf("quiet_lookback %s outside %s..%s", s.QuietLookback, minQuietLookback, maxQuietLookback)
	}
	return d, nil
}

// validateDatasources is the scope stop at load: the data source UID the url names must be
// one the case lists, so a mistyped or swapped url cannot read another environment's logs.
func (s lokiSpec) validateDatasources() error {
	uid, named, err := loki.DatasourceUID(s.URL)
	if err != nil {
		return fmt.Errorf("url: %v", err)
	}
	if len(s.DatasourceUIDs) > maxDatasources {
		return fmt.Errorf("datasource_uids: %d entries, at most %d", len(s.DatasourceUIDs), maxDatasources)
	}
	for i, d := range s.DatasourceUIDs {
		if !lokiUID.MatchString(d) {
			return fmt.Errorf("datasource_uids[%d]: a data source UID is 1-64 characters of letters, digits, _ and -", i)
		}
	}
	if !named {
		if len(s.DatasourceUIDs) > 0 {
			return errors.New("datasource_uids is set but url names no data source (/api/datasources/proxy/uid/<uid>); the list would guard nothing")
		}
		return nil
	}
	if s.TokenEnv == "" {
		return errors.New("a Grafana data source proxy url needs token_env: Grafana answers 401 without a token")
	}
	if len(s.DatasourceUIDs) == 0 {
		return fmt.Errorf("url names the data source %q; datasource_uids is required and must list it", uid)
	}
	if !slices.Contains(s.DatasourceUIDs, uid) {
		return fmt.Errorf("url names the data source %q, which is not in datasource_uids", uid)
	}
	return nil
}

func (s lokiSpec) build(env Env) (core.Source, error) {
	token := ""
	if s.TokenEnv != "" {
		v, ok := env(s.TokenEnv)
		if !ok || v == "" {
			return nil, errEnvNotSet(s.TokenEnv)
		}
		token = v
	}
	src := &loki.Source{
		Client:        loki.New(s.URL, token, s.Tenant, s.DatasourceUIDs),
		Label:         s.Name,
		Selector:      s.Selector,
		SelectorRegex: s.SelectorRegex,
		Contains:      s.Contains,
		PageSize:      s.PageSize,
		FoldContains:  s.ContainsFold,
		EmptyIsQuiet:  s.EmptyIsQuiet,
	}
	src.QuietLookback, _ = s.quietLookback() // validated at load
	m, batch, err := buildMapper(s.Mapper, s.MapperConfig, env)
	if err != nil {
		return nil, err
	}
	if m != nil {
		// The mappers are the Kibana ones and report their refusals as kibana.ErrUnparsable;
		// the loki source counts loki.ErrUnparsable. Translate here, in the layer that knows both.
		src.Map = func(doc map[string]any) (core.Event, error) {
			ev, err := m(doc)
			if errors.Is(err, kibana.ErrUnparsable) {
				return core.Event{}, fmt.Errorf("%w: %s", loki.ErrUnparsable, strings.TrimPrefix(err.Error(), kibana.ErrUnparsable.Error()+": "))
			}
			return ev, err
		}
	}
	src.Batch = batch
	return src, nil
}

func (s lokiSpec) describe() ServiceInfo {
	host := hostOf(s.URL)
	leaves := "the log query (selector, line filters, window)"
	if s.TokenEnv != "" {
		leaves += " and the bearer token"
	}
	leaves += ", to " + host + "; read-only: GET only, one route"
	if name, ok := pluginName(s.Mapper); ok {
		leaves += "; every fetched line, to the local plugin " + name + " (a child process on this machine; jb grants it no network but does not enforce that)"
	}
	var env []string
	if s.TokenEnv != "" {
		env = []string{s.TokenEnv}
	}
	return ServiceInfo{Kind: "source", Type: "loki", Name: s.label(), Enabled: true, EnvVars: env, Host: hostPort(s.URL), Leaves: leaves}
}

func (s lokiSpec) describeSource() SourceDescription {
	opts := map[string]any{"selector": plainValue(s.Selector)}
	if len(s.SelectorRegex) > 0 {
		opts["selector_regex"] = plainValue(s.SelectorRegex)
	}
	if len(s.Contains) > 0 {
		opts["contains"] = slices.Clone(s.Contains)
	}
	if s.ContainsFold {
		opts["contains_fold"] = true
	}
	if s.EmptyIsQuiet {
		opts["empty_is_quiet"] = true
		if s.QuietLookback != "" {
			opts["quiet_lookback"] = s.QuietLookback
		}
	}
	if s.Tenant != "" {
		opts["tenant"] = s.Tenant
	}
	if len(s.DatasourceUIDs) > 0 {
		opts["datasource_uids"] = slices.Clone(s.DatasourceUIDs)
	}
	if s.PageSize != 0 {
		opts["page_size"] = s.PageSize
	}
	if s.Mapper != "" {
		opts["mapper"] = s.Mapper
	}
	if len(s.MapperConfig) > 0 {
		keys := make([]string, 0, len(s.MapperConfig))
		for k := range s.MapperConfig {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		opts["mapper_config_keys"] = keys
	}
	return SourceDescription{Name: s.label(), URL: stripURL(s.URL), CredentialEnv: s.TokenEnv, Options: opts}
}
