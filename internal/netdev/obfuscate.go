package netdev

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Building blocks shared by the patterns below.
const (
	// typeTokens matches the optional encryption type and hash algorithm words
	// that can sit between a keyword and its value, e.g. "7", "sha512", "md5 7".
	// Type codes are limited to two digits so an all-digit secret is never
	// mistaken for one.
	typeTokens = `(?:\s+(?:\d{1,2}|md5|sha\d*|sha-\d+))*` //nolint:gosec // G101: a regular expression, not a credential
	// quoted matches a double-quoted secret and captures its contents.
	// Backslash escapes are honoured, so an escaped \" does not end the value.
	quoted = `"((?:[^"\\]|\\.)*)"`
	// value matches a secret that is either quoted or a single word. Both
	// alternatives are capture groups; only the one that matched is hashed.
	value = `(?:` + quoted + `|(\S+))`
	// boundary anchors a keyword at the start of a line or after whitespace,
	// so one pattern covers JunOS hierarchy and "display set" output.
	boundary = `(?:^|\s)`
	// fortiOSSecretFields names the FortiOS fields whose quoted, unencrypted
	// value is a secret. Encrypted values need no list: FortiOS marks them
	// with ENC whatever the field is called.
	fortiOSSecretFields = `(?:passwd|password|passphrase|auth-passwd|group-password|psksecret(?:-remote|-local)?|ppk-secret|secret|private-key|local-key|peer-key|server-key|client-key|key)`
)

// sensitivePattern locates secrets in a line. Every capture group in re is a
// secret; use non-capturing groups for everything else.
type sensitivePattern struct {
	re *regexp.Regexp
	// skip lists captured words that are keywords rather than secrets, for
	// lines that share a pattern's shape but carry no secret.
	skip []string
}

func pattern(expr string, skip ...string) sensitivePattern {
	return sensitivePattern{re: regexp.MustCompile(`(?i)` + expr), skip: skip}
}

// sensitivePatterns covers Arista EOS, Cisco NX-OS, Cisco IOS/IOS-XE, Juniper
// JunOS, FortiOS and Cumulus Linux 4.x and 5.x syntax. Every pattern is applied to every line, so their
// order does not matter and a line can hold several secrets.
var sensitivePatterns = []sensitivePattern{
	// $nvsec$... anywhere: an NVUE encrypted secret
	pattern(`(\$nvsec\$[^\s"';,]+)`),
	// enable secret|password [level N] [type] <value>  (Arista, Cisco)
	pattern(`^\s*enable\s+(?:secret|password)(?:\s+level\s+\d+)?` + typeTokens + `\s+` + value),
	// username NAME [privilege N] [role R] secret|password [type] <value>  (Arista, Cisco)
	pattern(`^\s*username\s+\S+(?:\s+\S+)*?\s+(?:secret|password)` + typeTokens + `\s+` + value),
	// snmp-server community <name> ...  (Arista, Cisco)
	pattern(`^\s*snmp-server\s+community\s+` + value),
	// snmp-server host IP [informs|traps] [vrf V] [version 1|2c|3 [auth|noauth|priv]] <community>  (Arista, Cisco)
	pattern(`^\s*snmp-server\s+host\s+\S+(?:\s+(?:informs|traps|vrf\s+\S+|version\s+(?:1|2c|3(?:\s+(?:auth|noauth|priv))?)))*\s+`+value,
		"use-vrf", "filter-vrf", "source-interface"),
	// snmp-server user NAME ... auth ALGO <authpw>  (Arista, Cisco)
	pattern(`^\s*snmp-server\s+user\s+.*?\sauth\s+\S+\s+` + value),
	// snmp-server user NAME ... priv [ALGO [BITS]] <privpw>  (Arista, Cisco)
	pattern(`^\s*snmp-server\s+user\s+.*?\spriv(?:\s+(?:aes-?\d+|aes|3des|des|\d{3}))*\s+` + value),
	// Community name: <value> / Community: <value>  (show snmp community output)
	pattern(`^\s*Community(?:\s+name)?:\s+` + value),
	// tacacs-server|radius-server [host IP [options]] key [type] <value>  (Arista, Cisco)
	pattern(`^\s*(?:tacacs|radius)-server\s+(?:host\s+\S+\s+(?:\S+\s+)*?)?key` + typeTokens + `\s+` + value),
	// key <type> <value> in a tacacs/radius server block  (Cisco IOS-XE)
	pattern(`^\s*key\s+\d{1,2}\s+` + value + `\s*$`),
	// key <value> in a tacacs/radius server block; not a numeric key-chain ID  (Cisco IOS-XE)
	pattern(`^\s*key\s+(\S*[^\d\s]\S*)\s*$`),
	// pac key [type] <value>  (Cisco IOS-XE radius server block)
	pattern(`^\s*pac\s+key` + typeTokens + `\s+` + value),
	// ntp authentication-key ID ALGO [type] <value>  (Arista, Cisco)
	pattern(`^\s*ntp\s+authentication-key\s+\d+\s+\S+` + typeTokens + `\s+` + value),
	// key-string [type] <value>  (key chains, HSRP, Arista, Cisco)
	pattern(boundary + `key-string` + typeTokens + `\s+` + value),
	// Key N -- text [type] <value>  (show key chain output, Cisco IOS/IOS-XE)
	pattern(`^\s*key\s+\d+\s+--\s+text\s+(?:\d+\s+)?` + value),
	// [ip] ospf authentication-key [type] <value>  (Arista, Cisco)
	pattern(`^\s*(?:ip\s+)?ospf\s+authentication-key` + typeTokens + `\s+` + value),
	// [ip] ospf message-digest-key ID ALGO [type] <value>  (Arista, Cisco)
	pattern(`^\s*(?:ip\s+)?ospf\s+message-digest-key\s+\d+\s+\S+` + typeTokens + `\s+` + value),
	// [isis] authentication key [type] <value>  (Arista, Cisco)
	pattern(`^\s*(?:isis\s+)?authentication\s+key` + typeTokens + `\s+` + value),
	// isis password / area-password / domain-password [type] <value>  (Cisco)
	pattern(`^\s*(?:isis\s+password|area-password|domain-password)` + typeTokens + `\s+` + value),
	// crypto isakmp key [type] <value> address|hostname ...  (Cisco IKEv1)
	pattern(`^\s*crypto\s+isakmp\s+key` + typeTokens + `\s+` + value),
	// pre-shared-key address|hostname X [mask] key [type] <value>  (Cisco IKEv1 keyring)
	pattern(`^\s*pre-shared-key\s+(?:address|hostname)\s+\S+(?:\s+\S+)*?\s+key` + typeTokens + `\s+` + value),
	// pre-shared-key [local|remote] [type] <value>  (Cisco IKEv2 keyring). The
	// value must end the line, so JunOS "pre-shared-key ascii-text ..." is not
	// mistaken for it.
	pattern(`^\s*pre-shared-key(?:\s+(?:local|remote))?` + typeTokens + `\s+([^\s"]\S*)\s*$`),
	// ppp chap password / ppp pap sent-username U password [type] <value>  (Cisco)
	pattern(`^\s*ppp\s+(?:chap|pap\s+sent-username\s+\S+)\s+password` + typeTokens + `\s+` + value),
	// password [type] <value>  (Cisco line vty/con/aux, NX-OS BGP neighbor block)
	pattern(`^\s*password` + typeTokens + `\s+` + value),

	// JunOS: encrypted-password "<hash>"  (login users, root-authentication)
	pattern(boundary + `encrypted-password\s+` + value),
	// JunOS: authentication-key "<key>"  (BGP, OSPF, IS-IS, ...)
	pattern(boundary + `authentication-key\s+` + quoted),
	// JunOS: authentication-key ID type ALGO value "<key>"  (NTP)
	pattern(boundary + `authentication-key\s+\d+\s+type\s+\S+\s+value\s+` + value),
	// JunOS: md5 N key "<key>"  (OSPF MD5 authentication)
	pattern(boundary + `md5\s+\d+\s+key\s+` + value),
	// JunOS: pre-shared-key ascii-text|hexadecimal "<key>"  (IKE)
	pattern(boundary + `pre-shared-key\s+(?:ascii-text|hexadecimal)\s+` + value),
	// JunOS: authentication-password / privacy-password "<key>"  (SNMPv3)
	pattern(boundary + `(?:authentication|privacy)-password\s+` + value),
	// JunOS: secret "<key>"  (tacplus-server, radius-server)
	pattern(boundary + `secret\s+` + quoted),
	// JunOS: community <name> { or community <name>;  (SNMP, hierarchy format)
	pattern(`^\s*community\s+` + value + `\s*[\{;]`),
	// JunOS: set snmp community <name> ...  (display set format)
	pattern(boundary + `snmp\s+community\s+` + value),

	// FortiOS: set <field> ENC <value>  (every encrypted value: passwords,
	// passphrases, PSKs, API keys, RADIUS secondary secrets, key material).
	// FortiOS encrypts only secrets, so the field name does not matter.
	pattern(`^\s*set\s+\S+\s+ENC\s+(\S+)`),
	// FortiOS: set community "<name>" / set snmp-community "<name>"  (SNMP community names)
	pattern(`^\s*set\s+(?:community|snmp-community)\s+` + quoted),
	// FortiOS: set key "<value>" / set password "<value>"  (clear-text key-like
	// values; one spanning several lines is found by textPatterns)
	pattern(`^\s*set\s+` + fortiOSSecretFields + `\s+` + quoted),

	// Cumulus Linux 4.x: NCLU commands and block form
	// [net add ...] neighbor IP|IFACE|GROUP password [type] <value>  (BGP; also
	// Arista and Cisco, which have no prefix)
	pattern(boundary + `neighbor\s+\S+\s+password` + typeTokens + `\s+` + value),
	// [net add ...] ospf message-digest-key ID ALGO <value>  (OSPF)
	pattern(boundary + `ospf\s+message-digest-key\s+\d+\s+\S+` + typeTokens + `\s+` + value),
	// [net add ...] ospf authentication-key <value>  (OSPF)
	pattern(boundary + `ospf\s+authentication-key` + typeTokens + `\s+` + value),
	// [net add snmp-server] readonly-community[-v6] <value> access ...  (SNMP)
	pattern(boundary + `(?:readonly|readwrite)-community(?:-v6)?\s+` + value),
	// [net add snmp-server trap-destination IP [vrf V]] community-password <value>  (SNMP)
	pattern(boundary + `community-password\s+` + value),
	// [net add snmp-server] username NAME auth-md5|auth-sha <value> [encrypt-des|encrypt-aes <value>]
	// (SNMPv3, also on trap-destination ... username ... lines)
	pattern(boundary + `auth-(?:md5|sha)\s+` + value),
	pattern(boundary + `encrypt-(?:des|aes)\s+` + value),
	// [net add dot1x radius] shared-secret <value>  (802.1X RADIUS)
	pattern(boundary + `shared-secret\s+` + value),
	// [net add dot1x radius das-client-ip IP [vrf V]] das-client-secret <value>  (802.1X RADIUS)
	pattern(boundary + `das-client-secret\s+` + value),

	// Cumulus Linux 4.x: snmpd.conf and /etc/tacplus_servers
	// rocommunity|rwcommunity[6] [-Cn CONTEXT] <value> [source] [-V view]  (snmpd.conf)
	pattern(`^\s*r[ow]community6?\s+(?:-Cn\s+\S+\s+)?` + value),
	// createUser [-e ENGINEID] NAME [AUTHALGO] [-m|-l] <authpass> [PRIVALGO [-m|-l] <privpass>]  (snmpd.conf, SNMPv3)
	pattern(`^\s*createuser\s+(?:-e\s+\S+\s+)?\S+\s+(?:(?:md5|sha\S*)\s+)?(?:-[ml]\s+)?` + value + `(?:\s+(?:des|aes\S*)\s+(?:-[ml]\s+)?` + value + `)?`),
	// trapsink|trap2sink|informsink HOST <value> [port]  (snmpd.conf). The
	// community is required, so "trapsink HOST" is left alone.
	pattern(`^\s*(?:trap|trap2|inform)sink\s+\S+\s+` + value),
	// trapcommunity <value>  (snmpd.conf)
	pattern(`^\s*trapcommunity\s+` + value),
	// authcommunity TYPES <value> [source] [-V view]  (snmpd.conf)
	pattern(`^\s*authcommunity\s+\S+\s+` + value),
	// com2sec[6] [-Cn CONTEXT] SECNAME SOURCE <value>  (snmpd.conf)
	pattern(`^\s*com2sec6?\s+(?:-Cn\s+\S+\s+)?\S+\s+\S+\s+` + value),
	// trapsess ... -c <community> | -A <authpass> | -X <privpass> ...  (snmpd.conf). The
	// flags are case-sensitive: -a and -x name algorithms, not secrets.
	pattern(`^\s*trapsess\s(?:.*\s)?(?-i:-c)\s+` + value),
	pattern(`^\s*trapsess\s(?:.*\s)?(?-i:-A)\s+` + value),
	pattern(`^\s*trapsess\s(?:.*\s)?(?-i:-X)\s+` + value),
	// secret=<value>  (/etc/tacplus_servers). The value runs to the end of the line and may hold spaces.
	pattern(boundary + `secret=(.*\S)`),

	// Catch-all: any quoted value on a line JunOS marks as secret. Covers
	// secret-bearing statements that have no specific pattern above.
	pattern(quoted + `\s*;?\s*##\s*SECRET-DATA`),
	// Catch-all: crypt-style and JunOS $9$ values wherever they appear
	// ($1$, $5$, $6$, $8$, $9$, $y$ ...).
	pattern(`(\$[0-9a-z]{1,2}\$[^\s";]+)`),
}

// textPatterns locate secrets that can span several lines, so they are
// matched against the whole text rather than line by line. Every capture
// group is a secret.
var textPatterns = []*regexp.Regexp{
	// FortiOS: set private-key "<PEM block>" and the other secret fields,
	// whose quoted value can run over many lines.
	regexp.MustCompile(`(?mi)^[ \t]*set[ \t]+` + fortiOSSecretFields + `[ \t]+` + quoted),
	// A PEM private key block on any platform (RSA, EC, OPENSSH, ENCRYPTED, ...).
	regexp.MustCompile(`(?s)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----)`),
}

// textSpans returns a span for every secret textPatterns find in text.
func textSpans(text string) []span {
	var spans []span
	for _, re := range textPatterns {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 && m[g] < m[g+1] {
					spans = append(spans, span{start: m[g], end: m[g+1]})
				}
			}
		}
	}
	return spans
}

// Obfuscate controls whether sensitive values are replaced with hashes in
// tool output. Enabled by default; set to false via --no-obfuscate.
var Obfuscate = true

// obfuscationKeyLabel separates obfuscation keys from any other use of the
// same key material. Changing it changes every token.
const obfuscationKeyLabel = "netdev-ssh-mcp/obfuscation/v1"

var (
	obfuscationKey       []byte
	obfuscationKeySource string
)

var errObfuscationKeyNotSet = errors.New("obfuscation key not configured")

// SetObfuscationKey derives the key used to hash secrets from raw key
// material, and records where that material came from (one of the KeySource
// constants). It must be called before any tool output is obfuscated.
func SetObfuscationKey(raw []byte, source string) {
	obfuscationKey = hmacSHA256(raw, []byte(obfuscationKeyLabel))
	obfuscationKeySource = source
}

// obfuscate replaces sensitive values in device output with keyed hashes and
// reports whether any secret was hashed. The same secret under the same key
// always produces the same token, so outputs remain comparable without
// revealing the secret, and tokens cannot be checked against guesses without
// the key.
// Supports Arista EOS, Cisco NX-OS, Cisco IOS/IOS-XE, Juniper JunOS, FortiOS, Cumulus Linux 4.x (NCLU) and
// Cumulus Linux 5.x (NVUE) syntax, and JSON output on every platform. On
// cumulus5x (dt) it also runs the NVUE passes for "nv set" lines, rows and
// YAML-like map output, which are too broad for other platforms' output, and
// leaves NVUE's own mask for a hidden value unhashed (isNVUEMask).
func obfuscate(dt deviceType, text string) (out string, hashed bool, err error) {
	if !Obfuscate {
		return text, false, nil
	}
	if obfuscationKey == nil {
		return "", false, errObfuscationKeyNotSet
	}
	var nvue *nvueScanner
	if dt == deviceTypeCumulus5x {
		nvue = newNVUEScanner()
	}
	// Every pass reads the original text and only reports spans, so none can
	// hide a secret from another by rewriting what it sees.
	spans := append(jsonSpans(text), textSpans(text)...)
	offset := 0
	for line := range strings.SplitSeq(text, "\n") {
		platform := lineSpans(line, offset)
		if nvue != nil {
			platform = nvue.lineSpans(line, offset, platform)
		}
		spans = append(spans, platform...)
		offset += len(line) + 1
	}
	if nvue != nil {
		spans = slices.DeleteFunc(spans, func(sp span) bool { return isNVUEMask(text[sp.start:sp.end]) })
	}
	out, hashed = hashSpans(text, spans)
	return out, hashed, nil
}

// obfuscatedResult obfuscates device output and wraps it in a tool result.
// When a secret was hashed under the random per-run key, it appends
// EphemeralKeyNotice as a second content block so the calling agent sees it
// and can encourage the user to configure a key. dt is the device type that
// produced the output.
func obfuscatedResult(dt deviceType, output string) (*mcp.CallToolResult, error) {
	out, notice, err := obfuscateForCaller(dt, output)
	if err != nil {
		return nil, err
	}
	content := []mcp.Content{&mcp.TextContent{Text: out}}
	if notice != "" {
		content = append(content, &mcp.TextContent{Text: notice})
	}
	return &mcp.CallToolResult{Content: content}, nil
}

// obfuscateForCaller obfuscates output from device type dt and returns the
// notice to show the caller with it: EphemeralKeyNotice when a secret was
// hashed under the random per-run key, otherwise "".
func obfuscateForCaller(dt deviceType, output string) (out, notice string, err error) {
	out, hashed, err := obfuscate(dt, output)
	if err != nil {
		return "", "", err
	}
	if hashed && EphemeralObfuscationKey() {
		notice = EphemeralKeyNotice
	}
	return out, notice, nil
}

// span marks text[start:end] as a secret. A JSON number span is replaced with
// a quoted token, so JSON output stays valid.
type span struct {
	start, end int
	number     bool
}

// lineSpans returns a span for every secret any pattern finds in line, offset
// by the line's position in the whole text.
func lineSpans(line string, offset int) []span {
	var spans []span
	for _, p := range sensitivePatterns {
		for _, m := range p.re.FindAllStringSubmatchIndex(line, -1) {
			for g := 2; g+1 < len(m); g += 2 {
				start, end := m[g], m[g+1]
				if start < 0 || start == end || p.skips(line[start:end]) {
					continue
				}
				spans = append(spans, span{start: offset + start, end: offset + end})
			}
		}
	}
	return spans
}

// hashSpans replaces every secret span in text with its token and reports
// whether there were any. Overlapping and touching spans are merged first and
// hashed as one, so no part of a secret survives. A merged span keeps the
// quoting of a JSON number only when it is exactly that number.
func hashSpans(text string, spans []span) (string, bool) {
	if len(spans) == 0 {
		return text, false
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.start > last.end {
			merged = append(merged, s)
			continue
		}
		switch {
		case s.end > last.end:
			// Sorted by start, so s covers the merged span only when it
			// starts where the merged span starts.
			last.number = s.number && s.start == last.start
			last.end = s.end
		case s.start == last.start && s.end == last.end:
			last.number = last.number || s.number
		}
	}

	var b strings.Builder
	prev := 0
	for _, s := range merged {
		b.WriteString(text[prev:s.start])
		token := hashSecret(text[s.start:s.end])
		if s.number {
			token = `"` + token + `"`
		}
		b.WriteString(token)
		prev = s.end
	}
	b.WriteString(text[prev:])
	return b.String(), true
}

func (p sensitivePattern) skips(v string) bool {
	return slices.ContainsFunc(p.skip, func(k string) bool { return strings.EqualFold(k, v) })
}

// hashSecret returns a short identifier for a secret value, keyed with the
// obfuscation key: HMAC-SHA256 truncated to 48 bits (12 hex chars).
func hashSecret(s string) string {
	return fmt.Sprintf("[h:%x]", hmacSHA256(obfuscationKey, []byte(s))[:6])
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
