package wake

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Redacted replaces a value whose key or path matches a rule.
const Redacted = "[REDACTED]"

// Pattern finds secrets or personal data inside string values.
type Pattern struct {
	// Name labels the replacement, "[REDACTED:<name>]", unless Replace is
	// set.
	Name string
	// Re matches the text to replace.
	Re *regexp.Regexp
	// Replace, when set, returns the replacement of a match, such as a
	// masked email address. It must not return the secret.
	Replace func(match string) string
}

// basicCredential reports whether token is the base64 of "user:password",
// with or without padding.
func basicCredential(token string) bool {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(token, "="))
	return err == nil && utf8.Valid(b) && strings.IndexByte(string(b), ':') > 0
}

func (p Pattern) apply(s string) string {
	if p.Replace != nil {
		return p.Re.ReplaceAllStringFunc(s, p.Replace)
	}
	return p.Re.ReplaceAllLiteralString(s, "[REDACTED:"+p.Name+"]")
}

// Built-in patterns. DefaultPatterns holds all but Emails.
var (
	// JWTs finds JSON Web Tokens and other dotted base64url tokens that
	// start with a JSON header.
	JWTs = Pattern{Name: "jwt", Re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)}
	// Bearer finds credentials after an HTTP authentication scheme. After
	// "Basic" it only replaces base64 that decodes to "user:password", so
	// that prose such as "basic understanding" is kept.
	Bearer = Pattern{Name: "credential", Re: regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
		Replace: func(m string) string {
			// The match is the scheme, spaces and a token without spaces.
			f := strings.Fields(m)
			if strings.EqualFold(f[0], "basic") && !basicCredential(f[1]) {
				return m
			}
			return "[REDACTED:credential]"
		}}
	// APIKeys finds keys with the well-known prefixes of common providers:
	// sk-, pk_live_, ghp_, github_pat_, xoxb-, AKIA, AIza, glpat- and more.
	APIKeys = Pattern{Name: "api_key", Re: regexp.MustCompile(
		`\b(?:sk|rk|pk)[-_](?:live_|test_|proj-|ant-)?[A-Za-z0-9_-]{16,}` +
			`|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}` +
			`|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bA(?:KIA|SIA)[0-9A-Z]{16}\b` +
			`|\bAIza[0-9A-Za-z_-]{30,}|\bglpat-[A-Za-z0-9_-]{20,}`)}
	// Assignments finds "key=value" and "key: value" pairs whose key names
	// a secret, as in query strings, form bodies and error messages.
	Assignments = Pattern{Name: "secret", Re: regexp.MustCompile(
		`(?i)\b[a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)["']?\s*[=:]\s*["']?[^\s"'&,;}]+`),
		Replace: func(m string) string {
			i := strings.IndexAny(m, "=:")
			return m[:i+1] + Redacted
		}}
	// PrivateKeys finds PEM-encoded private keys.
	PrivateKeys = Pattern{Name: "private_key", Re: regexp.MustCompile(
		`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)}
	// URLPasswords finds the password in the user information of a URL,
	// such as postgres://app:s3cret@db/app.
	URLPasswords = Pattern{Name: "password", Re: regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*:)[^\s/@]+@`),
		Replace: func(m string) string {
			i := strings.Index(m, "://") + 3
			i += strings.IndexByte(m[i:], ':')
			return m[:i+1] + Redacted + "@"
		}}
	// Emails masks email addresses, keeping the first character of the local
	// part and the domain: ada@example.com becomes a***@example.com. It is
	// not a default: add it where addresses are personal data the audit log
	// does not need.
	Emails = Pattern{Name: "email", Re: regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
		Replace: func(m string) string {
			_, domain, _ := strings.CutLast(m, "@")
			_, n := utf8.DecodeRuneInString(m)
			return m[:n] + "***@" + domain
		}}
)

// DefaultKeys are the attribute key suffixes whose values are always
// replaced, unless Rules.NoDefaults is set. A key matches when its
// normalized form, lower case without '-', '_', '.' and spaces, ends with
// one of them: "X-Api-Key" and "refresh_token" match, "token_count" does
// not.
var DefaultKeys = []string{
	"password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey",
	"privatekey", "credential", "credentials", "authorization", "cookie", "setcookie",
	"signature", "otp", "totp", "recoverycode", "recoverycodes", "cvv", "cardnumber",
}

// DefaultPatterns are the value patterns applied unless Rules.NoDefaults
// is set.
var DefaultPatterns = []Pattern{PrivateKeys, JWTs, Bearer, APIKeys, URLPasswords, Assignments}

// Rules declare what Redact removes before an event is stored. The zero
// value is the safe default: DefaultKeys, DefaultPatterns, 1024-rune
// strings and 16 KiB of attributes.
type Rules struct {
	// Keys are more attribute key suffixes whose values are replaced with
	// Redacted, at any depth, matched as DefaultKeys are.
	Keys []string
	// Paths are dotted attribute paths whose values are replaced, such as
	// "request.headers.x-tenant-secret". A "*" segment matches any key.
	// Arrays are transparent: "items.price" matches the price of every
	// item. Paths match keys exactly, case included.
	Paths []string
	// Allow lists key suffixes that DefaultKeys or Keys would otherwise
	// match but that hold no secret, such as "next_page_token". Allowed
	// values still go through the patterns.
	Allow []string
	// Patterns are more value patterns, applied after the defaults to every
	// string attribute value and to Reason. Add Emails here to mask
	// addresses.
	Patterns []Pattern
	// NoDefaults drops DefaultKeys and DefaultPatterns. Leave it unset
	// unless the replacement rules cover every secret the events can carry.
	NoDefaults bool
	// MaxValue cuts longer strings in attributes to this many runes,
	// ending them with "…". Zero means 1024; negative, no limit.
	MaxValue int
	// MaxAttrs is the most bytes of canonical JSON the attributes of one
	// event may take after redaction. Record fails beyond it. Zero means
	// 16 KiB; negative, no limit.
	MaxAttrs int
}

// Redactor applies Rules. It is safe for concurrent use.
type Redactor struct {
	keys     []string
	allow    []string
	paths    [][]string
	patterns []Pattern
	maxValue int
	maxAttrs int
}

// NewRedactor checks rules and returns their redactor. It fails with
// ErrInvalid for an empty key, path or pattern name, or a nil pattern.
func NewRedactor(r Rules) (*Redactor, error) {
	red := &Redactor{maxValue: r.MaxValue, maxAttrs: r.MaxAttrs}
	if red.maxValue == 0 {
		red.maxValue = 1024
	}
	if red.maxAttrs == 0 {
		red.maxAttrs = 16 << 10
	}
	keys := r.Keys
	patterns := r.Patterns
	if !r.NoDefaults {
		keys = append(slices.Clone(DefaultKeys), keys...)
		patterns = append(slices.Clone(DefaultPatterns), patterns...)
	}
	for _, k := range keys {
		if k = normalizeKey(k); k == "" {
			return nil, invalidf("empty redaction key")
		}
		red.keys = append(red.keys, k)
	}
	for _, k := range r.Allow {
		if k = normalizeKey(k); k == "" {
			return nil, invalidf("empty allowed key")
		}
		red.allow = append(red.allow, k)
	}
	for _, p := range r.Paths {
		segs := strings.Split(p, ".")
		if slices.Contains(segs, "") {
			return nil, invalidf("redaction path %q has an empty segment", p)
		}
		red.paths = append(red.paths, segs)
	}
	for _, p := range patterns {
		if p.Re == nil || (p.Name == "" && p.Replace == nil) {
			return nil, invalidf("redaction pattern needs a regexp and a name or Replace")
		}
		red.patterns = append(red.patterns, p)
	}
	return red, nil
}

var defaultRedactor = mustRedactor(Rules{})

func mustRedactor(r Rules) *Redactor {
	red, err := NewRedactor(r)
	if err != nil {
		panic(err)
	}
	return red
}

// DefaultRedactor returns the redactor of the zero Rules.
func DefaultRedactor() *Redactor { return defaultRedactor }

func normalizeKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', '.', ' ':
			return -1
		}
		return r
	}, strings.ToLower(k))
}

func hasSuffix(set []string, key string) bool {
	return slices.ContainsFunc(set, func(s string) bool { return strings.HasSuffix(key, s) })
}

// SecretKey reports whether r replaces the values under key wherever it
// appears.
func (r *Redactor) SecretKey(key string) bool {
	k := normalizeKey(key)
	return hasSuffix(r.keys, k) && !hasSuffix(r.allow, k)
}

// String applies the patterns to s and cuts it to MaxValue runes.
func (r *Redactor) String(s string) string {
	return r.cut(r.scrub(s), r.maxValue)
}

func (r *Redactor) scrub(s string) string {
	for _, p := range r.patterns {
		s = p.apply(s)
	}
	return s
}

func (r *Redactor) cut(s string, n int) string {
	if n < 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	i, count := 0, 0
	for i = range s {
		if count == n-1 {
			break
		}
		count++
	}
	return s[:i] + "…"
}

// Attrs returns a redacted copy of attrs, which must already be decoded
// JSON: maps, slices, strings, numbers, bools and nil.
func (r *Redactor) Attrs(attrs map[string]any) map[string]any {
	return r.walk(attrs, nil).(map[string]any)
}

func (r *Redactor) walk(v any, path []string) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			p := append(path[:len(path):len(path)], k)
			if r.SecretKey(k) || r.pathMatch(p) {
				out[k] = Redacted
				continue
			}
			out[k] = r.walk(child, p)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = r.walk(child, path)
		}
		return out
	case string:
		return r.String(v)
	}
	return v
}

func (r *Redactor) pathMatch(path []string) bool {
	return slices.ContainsFunc(r.paths, func(rule []string) bool {
		if len(rule) != len(path) {
			return false
		}
		for i, seg := range rule {
			if seg != "*" && seg != path[i] {
				return false
			}
		}
		return true
	})
}
