package netdev

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testObfuscationKey = "netdev-ssh-mcp test key"

func TestMain(m *testing.M) {
	SetObfuscationKey([]byte(testObfuscationKey), KeySourceEnv)
	os.Exit(m.Run())
}

// obfuscateConfig is obfuscate without the hashed flag, for any platform but
// cumulus5x, which alone runs the NVUE passes.
func obfuscateConfig(config string) (string, error) {
	return obfuscateFor("", config)
}

// obfuscateFor is obfuscate for device type dt without the hashed flag.
func obfuscateFor(dt deviceType, config string) (string, error) {
	out, _, err := obfuscate(dt, config)
	return out, err
}

// secretMarker marks a secret in a want string: <<value>> stands for the
// token hashSecret produces for value.
var secretMarker = regexp.MustCompile(`<<(.*?)>>`)

func expand(want string) string {
	return secretMarker.ReplaceAllStringFunc(want, func(m string) string {
		return hashSecret(secretMarker.FindStringSubmatch(m)[1])
	})
}

func unmark(want string) string {
	return secretMarker.ReplaceAllString(want, "$1")
}

// Every secret below contains FAKE, and no non-secret text does, so any FAKE
// left in the output is a leak.
func TestObfuscateConfigHidesSecrets(t *testing.T) {
	tests := []hiddenCase{
		// Arista EOS
		{"eos enable secret sha512", `enable password sha512 <<$6$FAKEsalt$FAKEhash>>`},
		{"eos username role secret sha512", `username admin role network-admin secret sha512 <<$6$FAKEsalt$FAKEhash>>`},
		{"eos username privilege role secret", `username admin privilege 15 role network-admin secret sha512 <<$6$FAKEsalt$FAKEhash>>`},
		{"eos aaa root secret", `aaa root secret sha512 <<$6$FAKEroot$FAKEhash>>`},
		{"eos snmp community", `snmp-server community <<FAKEcommunity>> ro`},
		{"eos snmp host v2c", `snmp-server host 192.0.2.50 version 2c <<FAKEcommunity>>`},
		{"eos snmp host vrf informs", `snmp-server host 192.0.2.50 vrf MGMT informs version 2c <<FAKEcommunity>>`},
		{"eos snmp user auth priv", `snmp-server user admin netops v3 localized 800028 auth sha <<0xFAKEauth>> priv aes <<0xFAKEpriv>>`},
		{"eos bgp neighbor password", `   neighbor 192.0.2.1 password 7 <<FAKEbgp>>`},
		{"eos tacacs host vrf key", `tacacs-server host 192.0.2.40 vrf MGMT key 7 <<FAKEtacacs>>`},
		{"eos tacacs global key", `tacacs-server key 7 <<FAKEtacacs>>`},
		{"eos radius host key", `radius-server host 192.0.2.41 vrf MGMT key 7 <<FAKEradius>>`},
		{"eos ntp key md5 type", `ntp authentication-key 1 md5 7 <<FAKEntpKey>>`},
		{"eos ntp key sha1 plain", `ntp authentication-key 2 sha1 <<FAKEntpKey>>`},
		{"eos ospf md5 type", `   ip ospf message-digest-key 1 md5 7 <<FAKEospfKey>>`},
		{"eos ospf auth key", `   ip ospf authentication-key 7 <<FAKEospfKey>>`},
		{"eos isis router auth key", `   authentication key 0 <<FAKEisis>> level-1`},
		{"eos isis interface auth key", `   isis authentication key 7 <<FAKEisis>>`},
		{"eos key-string type", `   key-string 7 <<FAKEkeyString>>`},

		// Cisco IOS / IOS-XE
		{"ios enable secret 5", `enable secret 5 <<$1$FAKE$FAKEhash>>`},
		{"ios enable secret level", `enable secret level 15 9 <<$9$FAKEsalt$FAKEhash>>`},
		{"ios username privilege secret", `username admin privilege 15 secret 9 <<$9$FAKEsalt$FAKEhash>>`},
		{"ios snmp host v1", `snmp-server host 192.0.2.50 <<FAKEcommunity>>`},
		{"ios snmp host informs", `snmp-server host 192.0.2.50 informs version 2c <<FAKEcommunity>> config bgp`},
		{"ios snmp user priv aes 128", `snmp-server user admin netops v3 auth sha <<FAKEauthpw>> priv aes 128 <<FAKEprivpw>>`},
		{"ios tacacs block key", ` key 7 <<FAKEtacacs>>`},
		{"ios tacacs block plain key", ` key <<FAKEtacacs>>`},
		{"ios radius pac key", ` pac key 7 <<FAKEpac>>`},
		{"ios ntp key trailing type", `ntp authentication-key 1 md5 <<FAKE0A0618>> 7`},
		{"ios key-string plain", ` key-string <<FAKEkeyString>>`},
		{"ios hsrp key-string", ` standby 1 authentication md5 key-string 7 <<FAKEhsrp>>`},
		{"ios isis passwords", ` area-password <<FAKEarea>>`},
		{"ios isis domain password", ` domain-password <<FAKEdomain>>`},
		{"ios isakmp key", `crypto isakmp key 6 <<FAKEisakmp>> address 0.0.0.0`},
		{"ios keyring psk", ` pre-shared-key address 192.0.2.9 key <<FAKEpsk>>`},
		{"ios ikev2 psk", `  pre-shared-key local 6 <<FAKEpsk>>`},
		{"ios ikev2 psk plain", `  pre-shared-key <<FAKEpsk>>`},
		{"ios ppp chap", ` ppp chap password 7 <<FAKEchap>>`},
		{"ios ppp pap", ` ppp pap sent-username user password 7 <<FAKEpap>>`},
		{"ios line password", ` password 7 <<FAKEline>>`},
		{"ios show key chain quoted", `    key 1 -- text "<<FAKEshow>>"`},
		{"ios show key chain unquoted", `    key 1 -- text <<FAKEshow>>`},
		{"show snmp community", `Community name: <<FAKEcommunity>>`},

		// Cisco NX-OS
		{"nxos username password role", `username admin password 5 <<$5$FAKEsalt$FAKEhash>>  role network-admin`},
		{"nxos snmp host traps", `snmp-server host 192.0.2.50 traps version 2c <<FAKEcommunity>>`},
		{"nxos snmp user auth priv", `snmp-server user admin network-admin auth md5 <<0xFAKEauth>> priv <<0xFAKEpriv>> localizedkey`},
		{"nxos snmp user priv aes-128", `snmp-server user admin network-admin auth sha <<0xFAKEauth>> priv aes-128 <<0xFAKEpriv>> localizedkey`},
		{"nxos radius host quoted", `radius-server host 192.0.2.41 key 7 "<<FAKEkey>>" authentication accounting`},
		{"nxos tacacs host quoted", `tacacs-server host 192.0.2.40 key 7 "<<FAKEkey>>"`},
		{"nxos radius global quoted", `radius-server key 7 "<<FAKEkey>>"`},
		{"nxos bgp neighbor block", `    password 3 <<FAKEbgp>>`},

		// Juniper JunOS, hierarchy format
		{"junos encrypted-password", `            encrypted-password "<<$6$FAKEsalt$FAKEhash>>"; ## SECRET-DATA`},
		{"junos bgp authentication-key", `        authentication-key "<<$9$FAKEbgp>>"; ## SECRET-DATA`},
		{"junos ospf md5", `                md5 1 key "<<$9$FAKEospf>>"; ## SECRET-DATA`},
		{"junos ike psk", `    pre-shared-key ascii-text "<<$9$FAKEpsk>>"; ## SECRET-DATA`},
		{"junos ike psk hex", `    pre-shared-key hexadecimal "<<$9$FAKEpsk>>"; ## SECRET-DATA`},
		{"junos snmpv3 auth", `                authentication-password "<<$9$FAKEauth>>"; ## SECRET-DATA`},
		{"junos snmpv3 priv", `                privacy-password "<<$9$FAKEpriv>>"; ## SECRET-DATA`},
		{"junos tacplus secret", `        secret "<<$9$FAKEtacplus>>"; ## SECRET-DATA`},
		{"junos ntp key", `    authentication-key 1 type md5 value "<<$9$FAKEntp>>"; ## SECRET-DATA`},
		{"junos snmp community block", `    community <<FAKEcommunity>> {`},
		{"junos snmp community leaf", `    community <<FAKEcommunity>>;`},
		{"junos unknown secret-data", `        some-new-knob "<<FAKEunknown>>"; ## SECRET-DATA`},

		// Juniper JunOS, display set format
		{"junos set encrypted-password", `set system login user admin authentication encrypted-password "<<$6$FAKEsalt$FAKEhash>>"`},
		{"junos set bgp key", `set protocols bgp group ibgp authentication-key "<<$9$FAKEbgp>>"`},
		{"junos set ike psk", `set security ike policy p1 pre-shared-key ascii-text "<<$9$FAKEpsk>>"`},
		{"junos set tacplus", `set system tacplus-server 192.0.2.40 secret "<<$9$FAKEtacplus>>"`},
		{"junos set radius", `set system radius-server 192.0.2.41 secret "<<$9$FAKEradius>>"`},
		{"junos set ntp key", `set system ntp authentication-key 1 type md5 value "<<$9$FAKEntp>>"`},
		{"junos set snmp community", `set snmp community <<FAKEcommunity>> authorization read-only`},
		{"junos bare $9$", `set some thing <<$9$FAKEbare>>`},

		// FortiOS
		{"fortios passwd enc", `set passwd ENC <<FAKEenc123>>`},
		{"fortios community", `set community "<<FAKEcommunity>>"`},
		{"fortios psksecret enc", `set psksecret ENC <<FAKEsecret456>>`},
		{"fortios key quoted", `set key "<<FAKEkey>>"`},
		// Any ENC value, whatever the field is called.
		{"fortios api-key enc", `    set api-key ENC <<FAKEapi>>`},
		{"fortios secondary-secret enc", `        set secondary-secret ENC <<FAKEsec2>>`},
		{"fortios tertiary-secret enc", `        set tertiary-secret ENC <<FAKEsec3>>`},
		{"fortios secondary-key enc", `        set secondary-key ENC <<FAKEkey2>>`},
		{"fortios sso-secret enc", `        set sso-secret ENC <<FAKEsso>>`},
		{"fortios auth-password-l1 enc", `        set auth-password-l1 ENC <<FAKEl1>>`},
		{"fortios auth-password-l2 enc", `        set auth-password-l2 ENC <<FAKEl2>>`},

		// Escaped quotes inside quoted values must not end the secret early.
		{"escaped quote junos set community", `set snmp community "<<FAKE\"tail>>" authorization read-only`},
		{"escaped quote junos secret-data", `    authentication-key "<<FAKE\"tail>>"; ## SECRET-DATA`},
		{"escaped quote junos secret", `        secret "<<FAKE\"tail\"FAKEmore>>"; ## SECRET-DATA`},
		{"escaped quote nxos radius", `radius-server host 192.0.2.41 key 7 "<<FAKE\"tail>>" authentication`},
		{"escaped quote fortios", `set password "<<FAKE\"tail>>"`},
		{"escaped quote fortios community", `set community "<<FAKE\"tail>>"`},
		{"escaped backslash before close", `set key "<<FAKE\\>>"`},

		// Cumulus Linux 4.x
		{"cumulus 1", `net add bgp neighbor swp51 password <<FAKEbgp>>`},
		{"cumulus 2", `net add bgp vrf RED neighbor 192.0.2.1 password <<FAKEbgp>>`},
		{"cumulus 3", `net add interface swp51 ospf message-digest-key 1 md5 <<FAKEospf>>`},
		{"cumulus 4", `net add interface swp51 ospf authentication-key <<FAKEospf>>`},
		{"cumulus 5", `net add snmp-server readonly-community <<FAKEcomm>> access any`},
		{"cumulus 6", `net add snmp-server readonly-community-v6 <<FAKEcomm>> access any`},
		{"cumulus 7", `net add snmp-server trap-destination 192.0.2.10 community-password <<FAKEcomm>> version 2c`},
		{"cumulus 8", `net add snmp-server trap-destination 192.0.2.10 vrf mgmt community-password <<FAKEcomm>> version 2c`},
		{"cumulus 9", `net add snmp-server username alice auth-sha <<FAKEauth>> encrypt-aes <<FAKEpriv>>`},
		{"cumulus 10", `net add snmp-server username alice auth-md5 <<FAKEauth>>`},
		{"cumulus 11", `net add snmp-server trap-destination 192.0.2.10 username alice auth-md5 <<FAKEauth>> encrypt-des <<FAKEpriv>> engine-id 0x80001f888056 inform`},
		{"cumulus 12", `net add dot1x radius shared-secret <<FAKEradius>>`},
		{"cumulus 13", `net add dot1x radius das-client-ip 192.0.2.21 vrf mgmt das-client-secret <<FAKEdas>>`},
		{"cumulus 14", `    readonly-community <<FAKEcomm>> access default`},
		{"cumulus 15", `    trap-destination 192.0.2.10 community-password <<FAKEcomm>> version 2c`},
		{"cumulus 16", `    username alice auth-sha <<FAKEauth>> encrypt-aes <<FAKEpriv>>`},
		{"cumulus 17", `    das-client-ip 192.0.2.21 das-client-secret <<FAKEdas>>`},
		{"cumulus 18", `    shared-secret <<FAKEradius>>`},
		{"cumulus 19", `rocommunity <<FAKEcomm>> default`},
		{"cumulus 20", `rwcommunity <<FAKEcomm>> 10.0.0.0/8`},
		{"cumulus 21", `rocommunity6 <<FAKEcomm>> default -V systemonly`},
		{"cumulus 22", `rwcommunity6 <<FAKEcomm>>`},
		{"cumulus 23", `createUser alice SHA <<FAKEauthpass>> AES <<FAKEprivpass>>`},
		{"cumulus 24", `createuser -e 0x80001f88 alice MD5 <<FAKEauthpass>> DES <<FAKEprivpass>>`},
		{"cumulus 25", `createUser bob SHA <<FAKEauthpass>>`},
		{"cumulus 26", `trapsink 192.0.2.30 <<FAKEcomm>>`},
		{"cumulus 27", `trap2sink 192.0.2.30 <<FAKEcomm>> 162`},
		{"cumulus 28", `informsink 192.0.2.30 <<FAKEcomm>>`},
		{"cumulus 29", `secret=<<FAKEtacacs>>`},
		{"cumulus fix 1", `createUser alice SHA -l <<0xFAKEauthkey>> AES -l <<0xFAKEprivkey>>`},
		{"cumulus fix 2", `createUser alice SHA -m <<0xFAKEauthkey>> AES -m <<0xFAKEprivkey>>`},
		{"cumulus fix 3", `createUser alice -l <<0xFAKEauthkey>>`},
		{"cumulus fix 4", `secret=<<FAKE tacacs key>>`},
		{"cumulus fix 5", `secret=<<"FAKEa"FAKEb>>`},
		{"cumulus fix 6", `trapcommunity <<FAKEcomm>>`},
		{"cumulus fix 7", `authcommunity log,execute,net <<FAKEcomm>>`},
		{"cumulus fix 8", `authcommunity log <<FAKEcomm>> 10.0.0.0/8 -V view`},
		{"cumulus fix 9", `com2sec notConfigUser default <<FAKEcomm>>`},
		{"cumulus fix 10", `com2sec -Cn ctx notConfigUser 10.0.0.0/8 <<FAKEcomm>>`},
		{"cumulus fix 11", `com2sec6 notConfigUser default <<FAKEcomm>>`},
		{"cumulus fix 12", `trapsess -v 2c -c <<FAKEcomm>> 192.0.2.30`},
		{"cumulus fix 13", `trapsess -v 3 -u alice -l authPriv -a SHA -A <<FAKEauth>> -x AES -X <<FAKEpriv>> 192.0.2.30`},
		{"cumulus fix 14", `rocommunity -Cn ctx <<FAKEcomm>> default`},
		{"cumulus fix 15", `rwcommunity6 -Cn ctx <<FAKEcomm>> default`},
		{"nvsec anywhere", `bgp neighbor key <<$nvsec$FAKE03ef>>`},
	}

	// The platform patterns apply on cumulus5x too, and its NVUE passes must
	// not change what they hash.
	for _, dt := range []deviceType{"", deviceTypeCumulus5x} {
		checkHidden(t, dt, tests)
	}
}

type hiddenCase struct {
	name string
	want string // input with each secret wrapped in <<...>>
}

// checkHidden obfuscates each case's unmarked want for device type dt and
// compares the result with its expanded want.
func checkHidden(t *testing.T, dt deviceType, tests []hiddenCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(string(dt)+"/"+tt.name, func(t *testing.T) {
			input := unmark(tt.want)
			got, err := obfuscateFor(dt, input)
			if err != nil {
				t.Fatalf("obfuscate() error = %v", err)
			}
			if strings.Contains(got, "FAKE") {
				t.Errorf("secret leaked:\n in: %s\nout: %s", input, got)
			}
			if want := expand(tt.want); got != want {
				t.Errorf("obfuscate(%q, %q)\n got: %s\nwant: %s", dt, input, got, want)
			}
		})
	}
}

func TestObfuscateNVUEHidesSecrets(t *testing.T) {
	tests := []hiddenCase{
		{"nvue bgp neighbor password", `nv set vrf default router bgp neighbor swp51 password <<FAKEbgp>>`},
		{"nvue bgp peer-group password", `nv set vrf default router bgp peer-group spine password <<FAKEpg>>`},
		{"nvue ospf md5-key", `nv set interface swp1 router ospf authentication md5-key <<FAKEospf>>`},
		{"nvue radius secret", `nv set system aaa radius server 10.0.0.9 secret <<FAKErad>>`},
		{"nvue tacacs secret", `nv set system aaa tacacs server 1 secret <<FAKEtac>>`},
		{"nvue hashed-password", `nv set system aaa user admin hashed-password <<$6$FAKEsalt$FAKEhash>>`},
		{"nvue readonly-community", `nv set system snmp-server readonly-community <<FAKEro>> access any`},
		{"nvue trap community-password", `nv set system snmp-server trap-destination 10.0.0.1 community-password <<FAKEtrap>> version 2c`},
		{"nvue snmp v3 user", `nv set system snmp-server username monitor auth-sha <<FAKEauth>> encrypt-aes <<FAKEpriv>>`},
		{"nvue undocumented password name", `nv set system ldap bind-password <<FAKEldap>>`},
		{"nvue table bracket row", `[readonly-community]  <<FAKEro>>`},
		{"nvue table plain row", `readonly-community   <<FAKEro2>>`},
		{"nvue table md5-key row", `md5-key  <<$nvsec$FAKE01ab>>`},
		{"nvue table psk row", `pre-shared-key      <<FAKEpsk>>`},
		{"nvue table bracket key row", `[key]  <<FAKEkey>>`},
		{"nvue quoted single", `nv set system aaa radius server 10.0.0.9 secret '<<FAKE one two>>'`},
		{"nvue quoted double", `nv set system aaa radius server 10.0.0.9 secret "<<FAKE one two>>" vrf mgmt`},
		{"nvue unterminated quote", `nv set system aaa radius server 10.0.0.9 secret <<'FAKE one two three>>`},
		{"nvue shlex concat", `nv set system aaa radius server 10.0.0.9 secret <<'FAKEa'"'"'FAKEb'>> vrf mgmt`},
		{"nvue escaped dquote", `nv set system aaa radius server 10.0.0.9 secret <<"FAKE\" x">> vrf mgmt`},
		{"nvue quote then bare", `nv set system aaa radius server 10.0.0.9 secret <<'FAKE a'FAKEb>> vrf mgmt`},
		{"nvue quoted secret word inside", `nv set system aaa radius server 10.0.0.9 secret '<<FAKEx secret y>>' vrf mgmt`},
		{"nvue yaml community subtree", "readonly-community:\n  <<FAKEpublic>>:\n    <<access>>:\n      <<any>>: <<{}>>"},
		{"nvue yaml snmpv3 subtree", "auth-sha:\n  <<FAKEauth>>:\n    <<encrypt-aes>>:\n      <<FAKEpriv>>: <<{}>>\nlistening-address:\n  localhost: {}"},
		{"nvue yaml password", `    password: <<FAKEyaml>>`},
		{"nvue yaml secret", `  secret: <<$nvsec$FAKE02cd>>`},
		// Unquoted values that quotes or backslashes carry across spaces.
		{"nvue escaped space", `nv set system aaa radius server 10.0.0.9 secret <<FAKEa\ FAKEb>> vrf mgmt`},
		{"nvue mid-word quote", `nv set system aaa radius server 10.0.0.9 secret <<FAKEa"FAKEb FAKEc">> vrf mgmt`},
		{"nvue mid-word single quote", `nv set system aaa radius server 10.0.0.9 secret <<FAKEa'FAKEb FAKEc'>>`},
		// A one-word value that is itself a secret word is read as a name too,
		// so the word after it is hashed as well (fail closed).
		{"nvue value is a secret word", `nv set vrf default router bgp neighbor swp51 password <<secret>> <<remote-as>> external`},
		// Object names that contain a secret-like word do not hide the attribute after them.
		{"nvue object name keystone", `nv set vrf default router bgp peer-group keystone password <<FAKE1>>`},
		{"nvue object name radius-key", `nv set system aaa radius server radius-key.example.com secret <<FAKE3>>`},
		{"nvue object name secretary", `nv set system aaa user secretary <<password>> <<FAKE2>>`},
		{"nvue object name ending in -key", `nv set system aaa radius server my-key <<secret>> <<FAKE4>> vrf mgmt`},
		// Quoting does not change the token: the same secret as in a row or JSON.
		{"nvue quoted nvsec", `nv set system aaa radius server 10.0.0.9 secret '<<$nvsec$FAKE04>>'`},
		{"nvsec single-quoted elsewhere", `set community '<<$nvsec$FAKE05>>'`},
		{"nvue crlf", "nv set system aaa radius server 10.0.0.9 secret <<FAKErad>>\r"},
		// NTP authentication keys: "key <id> value <secret>".
		{"nvue ntp key value", `nv set service ntp mgmt key 1 value <<FAKEntp>>`},
		{"nvue ntp key value type", `nv set service ntp default key 1 value <<FAKEntp>> type md5`},
		{"nvue ntp type md5 before value", `nv set service ntp default key 1 type md5 value <<FAKE18>>`},
		{"nvue ntp trusted before value", `nv set service ntp default key 1 trusted yes value <<FAKE19>>`},
		// YAML lists at the key's indent, as PyYAML writes them.
		{"nvue yaml list same indent", "readonly-community:\n- <<FAKEpublic>>\n- <<FAKEprivate>>\nlistening-address:\n- localhost"},
		{"nvue yaml list nested", "snmp-server:\n  readwrite-community:\n  - <<FAKErw>>\n  - <<FAKErw2>>\n  listening-address: localhost"},
		{"nvue yaml list item key", "- readonly-community:\n  - <<FAKEpublic>>\n- listening-address: localhost"},
		// Block scalars, inline list-item keys, sections and table columns.
		{"nvue yaml block scalar", "private-key: <<|>>\n  <<FAKEline1>>\n  <<FAKEline2>>\nhostname: sw1"},
		{"nvue yaml folded scalar", "secret: <<>->>\n  <<FAKEfold>>\nvrf: mgmt"},
		{"nvue yaml inline list item", "- password: <<FAKE1>>\n- name: admin\nusers:\n  - secret: <<FAKE2>>\n  - name: bob"},
		{"nvue section", "readonly-community\n====\n    <<Community>>  <<Access>>\n    ---------  ------\n    <<FAKEpub>>    <<any>>\n\nlistening-address\n====\n    localhost"},
		{"nvue table secret column", "Hostname   Port  Secret\n---------  ----  ------\n10.0.0.9   1812  <<FAKE6>>\n10.0.0.10  1812  <<FAKE7>> <<x>>\n\nAddress  Port\n-------  ----\n10.0.0.1 161"},
		{"nvue yaml ntp key", "key:\n  <<1>>:\n    <<value>>: <<FAKEntp>>\nserver:\n  pool.ntp.org: {}"},
		// Attribute names that start with a secret word.
		{"nvue readonly-community-v6 quoted", `nv set system snmp-server readonly-community-v6 '<<FAKE my comm>>' access any`},
		{"nvue readwrite-community-v6", `nv set system snmp-server readwrite-community-v6 <<FAKErw6>> access any`},
		// Further values of a row printed under its empty label.
		{"nvue row continuation", "readonly-community  <<FAKEpublic>>\n                    <<FAKEprivate>>\nlistening-address   localhost"},
		{"nvue row continuation later column", "readonly-community               <<FAKEpub>>\n                                 <<FAKEpriv>>\n  access                         any"},
		// A table goes on across a blank line while its rows line up.
		{"nvue table after blank line", "Server   Port  Secret\n-------  ----  ------\n1.1.1.1  1812  <<FAKEabc>>\n\n1.1.1.2  1812  <<FAKEdef>>\n\nAddress  Port\n-------  ----\n10.0.0.1 161"},
	}
	checkHidden(t, deviceTypeCumulus5x, tests)
}

// TestObfuscateNVUEQuotedSetValueToken checks that a quoted "nv set" value
// that a platform pattern also matches hashes to the same token as the same
// secret shown unquoted in JSON or a row, with no stray quote left inside it.
func TestObfuscateNVUEQuotedSetValueToken(t *testing.T) {
	checkHidden(t, deviceTypeCumulus5x, []hiddenCase{
		{"bgp neighbor password", `nv set vrf default router bgp neighbor 10.0.0.1 password '<<FAKEabc>>'`},
		{"bgp neighbor password double", `nv set vrf default router bgp neighbor 10.0.0.1 password "<<FAKEabc>>"`},
		{"readonly-community", `nv set system snmp-server readonly-community '<<FAKE my comm>>' access any`},
		{"community-password", `nv set system snmp-server trap-destination 10.0.0.1 community-password '<<FAKEtrap>>' version 2c`},
		{"snmp v3 user", `nv set system snmp-server username monitor auth-sha '<<FAKEauth>>' encrypt-aes '<<FAKEpriv>>'`},
		{"json", `{"password": "<<FAKEabc>>", "readonly-community": "<<FAKE my comm>>"}`},
		{"row", `password  <<FAKEabc>>`},
	})
}

// TestObfuscateNVUEKeepsMask checks that NVUE's own mask for a hidden value,
// "*", stays as it is on cumulus5x wherever it appears, as seen on a 5.11
// switch, and that anything longer is still hashed.
func TestObfuscateNVUEKeepsMask(t *testing.T) {
	checkHidden(t, deviceTypeCumulus5x, []hiddenCase{
		{"nv set quoted", `nv set system aaa user cumulus hashed-password '*'`},
		{"nv set double-quoted", `nv set system aaa user cumulus hashed-password "*"`},
		{"nv set bare", `nv set system aaa user cumulus hashed-password *`},
		{"table row", `password             *            *`},
		{"yaml", "hashed-password: '*'\nrole: system-admin"},
		{"json", `{"hashed-password": "*", "role": "system-admin"}`},
		{"two stars", `nv set system aaa user cumulus hashed-password '<<**>>'`},
		{"star prefix", `nv set system aaa radius server 10.0.0.9 secret <<*FAKE>>`},
		{"mask then secret", "password  *  <<FAKEapplied>>"},
	})
	// Every platform but cumulus5x still hashes it.
	checkHidden(t, deviceTypeEOS, []hiddenCase{
		{"json", `{"password": "<<*>>"}`},
	})
	if _, hashed, err := obfuscate(deviceTypeCumulus5x, "nv set system aaa user cumulus hashed-password '*'"); err != nil || hashed {
		t.Errorf("obfuscate(mask) hashed = %v, err = %v; want false, nil, so no ephemeral-key notice follows", hashed, err)
	}
}

// TestObfuscateNVUEOnlyOnCumulus5x checks that the NVUE passes, whose secret
// names are broad, leave other platforms' output alone.
func TestObfuscateNVUEOnlyOnCumulus5x(t *testing.T) {
	checkHidden(t, deviceTypeJunos, []hiddenCase{
		{"junos communities", `Communities: 65000:100 65000:200`},
		{"table header", `Community  Value`},
		{"yaml-like key", "community:\n  65000:100"},
		{"nv set line", `nv set system aaa radius server 10.0.0.9 secret 'one two'`},
	})
	checkHidden(t, deviceTypeIOS, []hiddenCase{
		{"bgp community", `Community: <<65000:100>> no-export`},
	})
	// "nv set" values after object or attribute names that hold "key",
	// "community" or "md5" stay readable.
	checkHidden(t, deviceTypeCumulus5x, []hiddenCase{
		{"community list", `nv set router policy community-list CL1 rule 10 community 65000:100`},
		{"community advertise", `nv set vrf default router bgp neighbor swp51 address-family ipv4-unicast community-advertise extended on`},
		{"ospf key id", `nv set interface swp1 router ospf authentication message-digest-key 1`},
		{"ntp server key id", `nv set service ntp default server 192.0.2.1 key 1`},
		{"ssh public key", `nv set system aaa user admin ssh authorized-key k1 key AAAAC3Nza`},
		{"ntp key type", `nv set service ntp default key 1 type md5`},
	})
	checkHidden(t, deviceTypeCumulus5x, []hiddenCase{
		{"nvue communities row", `Communities: <<65000:100>> <<65000:200>>`},
	})
}

func TestObfuscateConfigLeavesNonSecretsAlone(t *testing.T) {
	lines := []string{
		`interface Ethernet1`,
		`key chain KC1`,
		`key 1`,
		`service password-encryption`,
		`username admin privilege 15 nopassword`,
		`snmp-server host 192.0.2.50 use-vrf management`,
		`ip ospf authentication message-digest`,
		`ntp server 192.0.2.1 key 1`,
		`    authentication-order [ tacplus password ];`,
		`    community CUST members 65000:100;`,
		`set policy-options community CUST members 65000:100`,
		`net add bgp neighbor swp51 remote-as external`,
		`net add interface swp1 ospf area 0.0.0.0`,
		`net add snmp-server listening-address localhost`,
		`net add snmp-server trap-destination 192.0.2.10 vrf mgmt`,
		`trapsink 192.0.2.30`,
		`Version 1 and 2c Community String  Configured`,
		`net show snmp-server status`,
		`trapsess -v 2c 192.0.2.30`,
		`nv set interface swp1 link state up`,
		`nv set system snmp-server listening-address localhost`,
		`[interface]  swp1`,
		`state: up`,
		`key:foo bar`,
		"trap-destination:\n  10.0.0.1: {}\nlistening-address:\n  localhost: {}",
		"interface:\n  swp1:\n    type: swp",
		`S        10.0.0.0/8 [1/0] via 192.0.2.1`,
		`C        192.0.2.0/24 is directly connected, GigabitEthernet0/0`,
	}
	input := strings.Join(lines, "\n")
	for _, dt := range []deviceType{"", deviceTypeCumulus5x} {
		got, err := obfuscateFor(dt, input)
		if err != nil {
			t.Fatalf("obfuscate(%q) error = %v", dt, err)
		}
		if got != input {
			t.Fatalf("obfuscate(%q) changed non-secret lines:\n got: %s\nwant: %s", dt, got, input)
		}
	}
}

func TestObfuscateConfigMultiLine(t *testing.T) {
	want := strings.Join([]string{
		`hostname sw1`,
		`snmp-server community <<FAKEcommunity>> ro`,
		`interface Ethernet1`,
		`   ip ospf message-digest-key 1 md5 7 <<FAKEospfKey>>`,
		``,
	}, "\n")
	got, err := obfuscateConfig(unmark(want))
	if err != nil {
		t.Fatalf("obfuscateConfig() error = %v", err)
	}
	if got != expand(want) {
		t.Fatalf("obfuscateConfig() =\n%s\nwant\n%s", got, expand(want))
	}
}

// TestObfuscateConfigMultiLineSecrets checks secrets whose value spans
// several lines: a FortiOS private key (as FortiOS 7.4 prints it, with the
// key material on its own lines) and a PEM private key block anywhere.
func TestObfuscateConfigMultiLineSecrets(t *testing.T) {
	for name, in := range map[string]string{
		"fortios private-key": "config firewall ssh local-key\n    edit \"k1\"\n        set private-key \"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEline1\nFAKEline2\n-----END OPENSSH PRIVATE KEY-----\"\n        set public-key \"ssh-ed25519 AAAA\"\n    next\nend\n",
		"pem block":           "crypto material:\n-----BEGIN RSA PRIVATE KEY-----\nFAKEline1\nFAKEline2\n-----END RSA PRIVATE KEY-----\ntrailer\n",
		"encrypted pem block": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nFAKEline1\n-----END ENCRYPTED PRIVATE KEY-----\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := obfuscateConfig(in)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(got, "FAKE") || !strings.Contains(got, "[h:") {
				t.Fatalf("obfuscateConfig() =\n%s\nwant the key material replaced by a token", got)
			}
		})
	}
	// What surrounds the key stays, and a public certificate is not a secret.
	in := "        set private-key \"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----\"\n        set public-key \"ssh-ed25519 AAAA\"\n" +
		"        set certificate \"-----BEGIN CERTIFICATE-----\nMIIBpublic\n-----END CERTIFICATE-----\"\n"
	got, err := obfuscateConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"set private-key \"[h:", `set public-key "ssh-ed25519 AAAA"`, "MIIBpublic", "-----BEGIN CERTIFICATE-----"} {
		if !strings.Contains(got, keep) {
			t.Errorf("obfuscateConfig() lost %q:\n%s", keep, got)
		}
	}
}

func TestObfuscateConfigDisabled(t *testing.T) {
	Obfuscate = false
	defer func() { Obfuscate = true }()

	input := `snmp-server community FAKEcommunity ro`
	got, err := obfuscateConfig(input)
	if err != nil || got != input {
		t.Fatalf("obfuscateConfig() = %q, %v; want input unchanged", got, err)
	}
}

func TestObfuscateConfigWithoutKeyFails(t *testing.T) {
	saved := obfuscationKey
	obfuscationKey = nil
	defer func() { obfuscationKey = saved }()

	got, err := obfuscateConfig(`snmp-server community FAKEcommunity ro`)
	if !errors.Is(err, errObfuscationKeyNotSet) {
		t.Fatalf("obfuscateConfig() error = %v, want %v", err, errObfuscationKeyNotSet)
	}
	if got != "" {
		t.Fatalf("obfuscateConfig() returned output %q without a key", got)
	}
}

func TestHashSecretIsKeyed(t *testing.T) {
	saved := obfuscationKey
	defer func() { obfuscationKey = saved }()

	SetObfuscationKey([]byte("first key 0123456789"), KeySourceEnv)
	a1, a2 := hashSecret("public"), hashSecret("public")
	SetObfuscationKey([]byte("second key 0123456789"), KeySourceEnv)
	b := hashSecret("public")

	if a1 != a2 {
		t.Fatalf("same key gave different tokens: %s, %s", a1, a2)
	}
	if a1 == b {
		t.Fatalf("different keys gave the same token %s", a1)
	}
	// The unkeyed SHA-256 token for "public" from v1.6.6 must never come back.
	if a1 == "[h:efa1f375d761]" || b == "[h:efa1f375d761]" {
		t.Fatal("token matches unkeyed SHA-256")
	}
	if !regexp.MustCompile(`^\[h:[0-9a-f]{12}\]$`).MatchString(a1) {
		t.Fatalf("token %q does not have the [h:<12 hex>] shape", a1)
	}
}

func TestLoadObfuscationKey(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte("shared team key 0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shortFile := filepath.Join(dir, "short")
	if err := os.WriteFile(shortFile, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		key, file  string
		wantRaw    string
		wantSource string
		wantErr    string
	}{
		{name: "env", key: "shared team key 0123456789", wantRaw: "shared team key 0123456789", wantSource: KeySourceEnv},
		{name: "env trimmed", key: "  shared team key 0123456789\n", wantRaw: "shared team key 0123456789", wantSource: KeySourceEnv},
		{name: "file trimmed", file: keyFile, wantRaw: "shared team key 0123456789", wantSource: KeySourceFile},
		{name: "both set", key: "shared team key 0123456789", file: keyFile, wantErr: "set only one"},
		{name: "env too short", key: "short", wantErr: "at least 16 bytes"},
		{name: "file too short", file: shortFile, wantErr: "at least 16 bytes"},
		{name: "file missing", file: filepath.Join(dir, "missing"), wantErr: "read obfuscation key file"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, source, err := LoadObfuscationKey(tt.key, tt.file)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("LoadObfuscationKey() error = %v, want substring %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadObfuscationKey() error = %v", err)
			}
			if string(raw) != tt.wantRaw || source != tt.wantSource {
				t.Fatalf("LoadObfuscationKey() = %q, %q; want %q, %q", raw, source, tt.wantRaw, tt.wantSource)
			}
		})
	}
}

func TestLoadObfuscationKeyEphemeralFallback(t *testing.T) {
	a, source, err := LoadObfuscationKey("", "")
	if err != nil || source != KeySourceEphemeral || len(a) != 32 {
		t.Fatalf("LoadObfuscationKey() = %d bytes, %q, %v; want 32 bytes, %q", len(a), source, err, KeySourceEphemeral)
	}
	b, _, _ := LoadObfuscationKey("", "")
	if string(a) == string(b) {
		t.Fatal("ephemeral keys repeat between calls")
	}
}

// An env key and a key file with the same contents must give the same tokens,
// so teams can deliver the shared key either way.
func TestSameKeySameTokensAcrossSources(t *testing.T) {
	saved := obfuscationKey
	defer func() { obfuscationKey = saved }()

	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("shared team key 0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fromEnv, _, err := LoadObfuscationKey("shared team key 0123456789", "")
	if err != nil {
		t.Fatal(err)
	}
	fromFile, _, err := LoadObfuscationKey("", keyFile)
	if err != nil {
		t.Fatal(err)
	}
	SetObfuscationKey(fromEnv, KeySourceEnv)
	envToken := hashSecret("FAKEcommunity")
	SetObfuscationKey(fromFile, KeySourceFile)
	if fileToken := hashSecret("FAKEcommunity"); fileToken != envToken {
		t.Fatalf("env token %s != file token %s", envToken, fileToken)
	}
}

func TestObfuscatedResultEphemeralKeyNotice(t *testing.T) {
	savedKey, savedSource := obfuscationKey, obfuscationKeySource
	defer func() { obfuscationKey, obfuscationKeySource = savedKey, savedSource }()

	const withSecret = "snmp-server community FAKEcommunity ro" //nolint:gosec // G101: fake test fixture
	const withoutSecret = "interface Ethernet1"

	tests := []struct {
		name       string
		source     string
		output     string
		wantNotice bool
	}{
		{name: "ephemeral key with token", source: KeySourceEphemeral, output: withSecret, wantNotice: true},
		{name: "ephemeral key without token", source: KeySourceEphemeral, output: withoutSecret},
		{name: "env key with token", source: KeySourceEnv, output: withSecret},
		{name: "file key with token", source: KeySourceFile, output: withSecret},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SetObfuscationKey([]byte(testObfuscationKey), tt.source)
			res, err := obfuscatedResult("", tt.output)
			if err != nil {
				t.Fatalf("obfuscatedResult() error = %v", err)
			}
			want := 1
			if tt.wantNotice {
				want = 2
			}
			if len(res.Content) != want {
				t.Fatalf("obfuscatedResult() has %d content blocks, want %d", len(res.Content), want)
			}
			if text := res.Content[0].(*mcp.TextContent).Text; strings.Contains(text, "FAKE") {
				t.Fatalf("secret leaked in result: %s", text)
			}
			if tt.wantNotice {
				if got := res.Content[1].(*mcp.TextContent).Text; got != EphemeralKeyNotice {
					t.Fatalf("notice = %q, want EphemeralKeyNotice", got)
				}
			}
		})
	}
}

func TestServerInstructions(t *testing.T) {
	savedKey, savedSource := obfuscationKey, obfuscationKeySource
	defer func() { obfuscationKey, obfuscationKeySource = savedKey, savedSource; Obfuscate = true }()

	for _, source := range []string{KeySourceEnv, KeySourceFile} {
		SetObfuscationKey([]byte(testObfuscationKey), source)
		if got := ServerInstructions(); got != "" {
			t.Fatalf("ServerInstructions() with %s key = %q, want empty", source, got)
		}
	}

	SetObfuscationKey([]byte(testObfuscationKey), KeySourceEphemeral)
	if got := ServerInstructions(); got != EphemeralKeyInstructions {
		t.Fatalf("ServerInstructions() with ephemeral key = %q, want EphemeralKeyInstructions", got)
	}

	Obfuscate = false
	if got := ServerInstructions(); got != "" {
		t.Fatalf("ServerInstructions() with obfuscation off = %q, want empty", got)
	}
}

func TestIsCumulus5SecretWord(t *testing.T) {
	for _, w := range []string{"password", "READONLY-COMMUNITY", "enable-password", "md5-key", "shared-secret", "readonly-community-v6", "readwrite-community-v6", "psk", "passphrase"} {
		if !isCumulus5SecretWord(w) {
			t.Errorf("isCumulus5SecretWord(%q) = false, want true", w)
		}
	}
	for _, w := range []string{"s", "c", "pass", "readonly-comm", "", "interface"} {
		if isCumulus5SecretWord(w) {
			t.Errorf("isCumulus5SecretWord(%q) = true, want false", w)
		}
	}
}

// TestNVUESecretNameCoversSecretWords checks that the output passes, which
// test names with isSecretJSONKey alone, recognise every NVUE secret word.
func TestNVUESecretNameCoversSecretWords(t *testing.T) {
	words := append([]string{"bind-password", "shared-secret", "client-secret", "enable-password"}, cumulus5RefusedPathWords...)
	for _, w := range words {
		if !isCumulus5SecretWord(w) {
			t.Fatalf("isCumulus5SecretWord(%q) = false; the test word list is wrong", w)
		}
		if !isNVUESecretName(w) {
			t.Errorf("isNVUESecretName(%q) = false, want true", w)
		}
	}
}
