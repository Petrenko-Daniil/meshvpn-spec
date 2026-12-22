package localapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

// forbiddenAgentKeys enumerates field names that must never appear anywhere in
// an agent -> app message (ADR-0039 §10).
var forbiddenAgentKeys = map[string]struct{}{
	"private_key":          {},
	"device_key":           {},
	"box_key":              {},
	"sign_key":             {},
	"master_secret":        {},
	"pseudo_secret":        {},
	"sub_secret":           {},
	"k_n":                  {},
	"cred_n":               {},
	"uuid":                 {},
	"ss2022_key":           {},
	"awg_private_key":      {},
	"psk":                  {},
	"hysteria2_auth":       {},
	"obfs_password":        {},
	"bundle_token":         {},
	"sub_token":            {},
	"invite_token":         {},
	"invite_secret":        {},
	"payload":              {},
	"server_ip":            {},
	"ip":                   {},
	"port":                 {},
	"hostname":             {},
	"sni":                  {},
	"reality_public_key":   {},
	"reality_pub":          {},
	"short_id":             {},
	"xhttp_path":           {},
	"paths_json":           {},
	"meshbox_config":       {},
	"authority_url":        {},
	"authority_urls":       {},
	"network_bundle":       {},
	"client_view":          {},
	"sealed_view":          {},
	"network_id":           {},
	"device_id":            {},
	"stack_trace":          {},
	"transition_detail":    {},
	"raw_error":            {},
	"control_proxy_secret": {},
}

var (
	urlSchemeRegexp = regexp.MustCompile(`(?i)(?:\b(?:https?|socks5h?|wss?|meshvpn-invite|vless|vmess|trojan|hysteria2|hy2|awg|wg|ss):|[a-z][a-z0-9+.-]*://)`)
	stackRegexp     = regexp.MustCompile(`(?m)\bgoroutine \d+ \[|panic:|runtime/[a-z_]+\.go:\d+`)
	unixPathRegexp  = regexp.MustCompile(`(?:/var/lib/meshvpn|/etc/meshvpn|/run/meshvpn|/root/|/home/[^/\s]+/)`)
	winPathRegexp   = regexp.MustCompile(`(?i)\b[A-Z]:\\(?:ProgramData|Users|Windows)\\`)
	ipv4Regexp      = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	// labelRegexp matches a leading "name:" whose name cannot be an IPv6 group.
	labelRegexp = regexp.MustCompile(`^[^:]*[^0-9a-fA-F:][^:]*:`)
)

// AuditAgentMessage checks ADR-0039 §10 redaction rules on an agent -> app
// JSON message:
//   - the message is at most MaxAgentFrameBytes;
//   - no forbidden secret or infrastructure key names anywhere in the JSON tree;
//   - no URLs, invite URIs, share-link schemes, IPv4/IPv6 addresses, privileged
//     filesystem paths, or stack traces in any string value or field name. The
//     only exception is a well-formed top-level "id", which the client chose;
//   - no control chars or oversized text (> 512 bytes) in free-text fields
//     (error.message, status.last_error, status.warning, and event
//     warning/error message).
//
// This check is separate from DecodeResponse/DecodeEvent, which ignore unknown
// optional fields per ADR-0039 §5.
func AuditAgentMessage(raw []byte) error {
	if len(raw) > MaxAgentFrameBytes {
		return newPayloadTooLargeError(MaxAgentFrameBytes, "agent frame exceeds 64 KiB cap")
	}
	obj, err := parseStrictObject(raw)
	if err != nil {
		return err
	}
	if err := auditObject(obj, ""); err != nil {
		return err
	}
	return auditFreeTextFields(obj)
}

func auditObject(obj map[string]json.RawMessage, prefix string) error {
	for k, v := range obj {
		// The key is checked first so that error paths never repeat a leak.
		if err := auditContent(joinPath(prefix, "<field name>"), k); err != nil {
			return err
		}
		path := joinPath(prefix, k)
		if _, bad := forbiddenAgentKeys[strings.ToLower(k)]; bad {
			return fmt.Errorf("forbidden field %q in agent->app message", path)
		}
		if path == "id" {
			if id, ok := parseStrictString(v); ok && IsValidID(id) {
				continue
			}
		}
		if err := auditValue(v, path); err != nil {
			return err
		}
	}
	return nil
}

func auditValue(raw json.RawMessage, path string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	switch trimmed[0] {
	case '{':
		sub, err := parseStrictObject(trimmed)
		if err != nil {
			return err
		}
		return auditObject(sub, path)
	case '[':
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			return err
		}
		for _, elem := range elems {
			if err := auditValue(elem, path+"[]"); err != nil {
				return err
			}
		}
	case '"':
		s, ok := parseStrictString(trimmed)
		if !ok {
			return fmt.Errorf("%s: invalid string", path)
		}
		return auditContent(path, s)
	}
	return nil
}

func auditFreeTextFields(obj map[string]json.RawMessage) error {
	if errRaw, ok := obj["error"]; ok {
		if errObj, err := parseStrictObject(errRaw); err == nil {
			if m, ok := parseStrictString(errObj["message"]); ok {
				if err := auditFreeText("error.message", m); err != nil {
					return err
				}
			}
		}
	}
	if resRaw, ok := obj["result"]; ok {
		if resObj, err := parseStrictObject(resRaw); err == nil {
			if err := auditStatusObj(resObj, "result"); err != nil {
				return err
			}
			if stRaw, ok := resObj["status"]; ok {
				if stObj, err := parseStrictObject(stRaw); err == nil {
					if err := auditStatusObj(stObj, "result.status"); err != nil {
						return err
					}
				}
			}
		}
	}
	if evRaw, ok := obj["event"]; ok {
		evType, _ := parseStrictString(evRaw)
		if dRaw, ok := obj["data"]; ok {
			if dObj, err := parseStrictObject(dRaw); err == nil {
				switch evType {
				case EventStatusChanged:
					if err := auditStatusObj(dObj, "data"); err != nil {
						return err
					}
				case EventWarning, EventError:
					if m, ok := parseStrictString(dObj["message"]); ok {
						if err := auditFreeText("data.message", m); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func auditStatusObj(obj map[string]json.RawMessage, prefix string) error {
	if m, ok := parseStrictString(obj["last_error"]); ok && m != "" {
		if err := auditFreeText(prefix+".last_error", m); err != nil {
			return err
		}
	}
	if m, ok := parseStrictString(obj["warning"]); ok && m != "" {
		if err := auditFreeText(prefix+".warning", m); err != nil {
			return err
		}
	}
	return nil
}

func auditFreeText(field, msg string) error {
	if err := validateSanitizedMessage(msg); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	return auditContent(field, msg)
}

// auditContent rejects infrastructure and diagnostic data in any string.
func auditContent(field, s string) error {
	if urlSchemeRegexp.MatchString(s) {
		return fmt.Errorf("%s: contains URL or share/invite scheme", field)
	}
	if stackRegexp.MatchString(s) {
		return fmt.Errorf("%s: contains stack trace", field)
	}
	if unixPathRegexp.MatchString(s) || winPathRegexp.MatchString(s) {
		return fmt.Errorf("%s: contains privileged filesystem path", field)
	}
	if containsIPAddress(s) {
		return fmt.Errorf("%s: contains IP address", field)
	}
	return nil
}

func containsIPAddress(s string) bool {
	// IPv4 is matched anywhere, also when glued to other text.
	for _, cand := range ipv4Regexp.FindAllString(s, -1) {
		if _, err := netip.ParseAddr(cand); err == nil {
			return true
		}
	}
	// IPv6: brackets, "/", "@" and "=" separate an address from its port,
	// prefix length or label.
	for _, tok := range strings.FieldsFunc(s, isAddressSeparator) {
		tok = strings.TrimRight(tok, ".")
		if strings.Count(tok, ":") < 2 || !strings.ContainsAny(tok, "0123456789abcdefABCDEF") {
			continue
		}
		unlabeled := labelRegexp.ReplaceAllString(tok, "")
		for _, cand := range []string{tok, strings.TrimSuffix(tok, ":"), unlabeled, strings.TrimSuffix(unlabeled, ":")} {
			if _, err := netip.ParseAddr(cand); err == nil {
				return true
			}
		}
	}
	return false
}

func isAddressSeparator(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("[](){}<>,;=|/@\\\"'`", r)
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}
