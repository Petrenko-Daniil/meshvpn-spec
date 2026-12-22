package localapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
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
	urlSchemeRegexp = regexp.MustCompile(`(?i)\b(?:https?|socks5h?|wss?|meshvpn-invite|vless|vmess|trojan|hysteria2|hy2|awg|wg|ss):`)
	stackRegexp     = regexp.MustCompile(`(?m)\bgoroutine \d+ \[|panic:|runtime/[a-z_]+\.go:\d+`)
	unixPathRegexp  = regexp.MustCompile(`(?:/var/lib/meshvpn|/etc/meshvpn|/run/meshvpn|/root/|/home/[^/\s]+/)`)
	winPathRegexp   = regexp.MustCompile(`(?i)\b[A-Z]:\\(?:ProgramData|Users|Windows)\\`)
	addrTrimChars   = "[](),;:\"'<>"
	addrPortTrim    = "(),;:\"'<>"
)

// AuditAgentMessage checks ADR-0039 §10 redaction rules on an agent -> app
// JSON message:
//   - no forbidden secret or infrastructure key names anywhere in the JSON tree;
//   - no control chars, oversized text (> 512 bytes), URLs, invite URIs,
//     share-link schemes, IPv4/IPv6 addresses, privileged filesystem paths, or
//     stack traces in free-text fields (error.message, status.last_error,
//     status.warning, and event warning/error message).
//
// This check is separate from DecodeResponse/DecodeEvent, which ignore unknown
// optional fields per ADR-0039 §5.
func AuditAgentMessage(raw []byte) error {
	obj, err := parseStrictObject(raw)
	if err != nil {
		return err
	}
	if err := auditObjectKeys(obj, ""); err != nil {
		return err
	}
	return auditFreeTextFields(obj)
}

func auditObjectKeys(obj map[string]json.RawMessage, prefix string) error {
	for k, v := range obj {
		lk := strings.ToLower(k)
		if _, bad := forbiddenAgentKeys[lk]; bad {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			return fmt.Errorf("forbidden field %q in agent->app message", path)
		}
		if err := auditValueKeys(v, joinPath(prefix, k)); err != nil {
			return err
		}
	}
	return nil
}

func auditValueKeys(raw json.RawMessage, prefix string) error {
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
		return auditObjectKeys(sub, prefix)
	case '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if _, err := dec.Token(); err != nil {
			return err
		}
		for dec.More() {
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return err
			}
			if err := auditValueKeys(elem, prefix+"[]"); err != nil {
				return err
			}
		}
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
	if urlSchemeRegexp.MatchString(msg) {
		return fmt.Errorf("%s: contains URL or share/invite scheme", field)
	}
	if stackRegexp.MatchString(msg) {
		return fmt.Errorf("%s: contains stack trace", field)
	}
	if unixPathRegexp.MatchString(msg) || winPathRegexp.MatchString(msg) {
		return fmt.Errorf("%s: contains privileged filesystem path", field)
	}
	if containsIPAddress(msg) {
		return fmt.Errorf("%s: contains IP address", field)
	}
	return nil
}

func containsIPAddress(msg string) bool {
	for _, tok := range strings.Fields(msg) {
		apCand := strings.Trim(tok, addrPortTrim)
		if apCand != "" {
			if ap, err := netip.ParseAddrPort(apCand); err == nil {
				if ap.Addr().Is4() || ap.Addr().Is6() {
					return true
				}
			}
			if pfx, err := netip.ParsePrefix(apCand); err == nil {
				if pfx.Addr().Is4() || pfx.Addr().Is6() {
					return true
				}
			}
		}
		cand := strings.Trim(tok, addrTrimChars)
		if cand == "" {
			continue
		}
		if addr, err := netip.ParseAddr(cand); err == nil {
			if addr.Is4() || addr.Is6() {
				return true
			}
		}
	}
	return false
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}
