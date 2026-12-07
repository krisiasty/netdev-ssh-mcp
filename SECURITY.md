# Security policy

## Reporting a vulnerability

Report it privately through GitHub, not as an issue: open the repository's
**Security** tab and choose **Report a vulnerability**. That opens a private
advisory only the maintainers can see, so the problem is not public before there
is a fix.

Please do not open a public issue, a pull request, or a discussion for anything
you believe is a security problem.

Include enough to reproduce it: the output of `netdev-ssh-mcp --version`, which
names the version, the commit and the build date; the platform and
`device_type`; the MCP client; the tool call that shows the problem; and what an
attacker would gain. Use made-up values in examples. Never include a real device
configuration, password, key, SNMP community or obfuscation key, and remove
hostnames, addresses and usernames from any logs you attach.

**Response is best effort.** netdev-ssh-mcp is maintained by one person
alongside other work. Reports are read and taken seriously, but no response time
is promised.

## Supported versions

The latest release. Fixes go into a new release rather than being backported.

## What counts as a vulnerability

netdev-ssh-mcp connects to network devices with the caller's credentials on
behalf of an AI agent, and promises two things: it only runs read-only
operations, and it hides secrets in what it returns. The classes below are in
scope:

- **Anything beyond a single read-only operation.** Input to any tool that makes
  a device run an additional command, change its configuration or state, write
  a file, or send data anywhere — for example through line breaks, command
  separators, output pipes or redirection.
- **Secret disclosure in tool output.** A password, key or SNMP community from
  `get_config` or `run_show_command` output left in clear text, or recoverable
  from its token without the obfuscation key.
- **Obfuscation key exposure.** The key appearing in logs, tool output or
  errors, or being written anywhere.
- **Credential disclosure.** `DEVICE_PASSWORD` or other credentials appearing
  in logs, tool output or errors.
- **Host key verification defeated.** An unknown or changed host key accepted
  while verification is enabled, or `trust_host_key` writing to `known_hosts`
  without `confirm=true`.
- **Log injection** through tool arguments.

## What is not a vulnerability

These are documented, deliberate, and opt-in. Reporting them is welcome as an
issue, not as an advisory:

- Secrets in output with `--no-obfuscate`, or unverified host keys with
  `--insecure-skip-host-key-check` / `SKIP_HOST_KEY_CHECK=true`.
- Tokens that do not match across runs when no obfuscation key is configured.
- A secret in syntax that obfuscation does not recognise yet. Obfuscation is
  best-effort; please still report it privately, because it is fixed like a
  vulnerability, but it does not break a documented guarantee.
- The device password, obfuscation key or SSH agent being readable by the
  process that has to use them, or by whoever controls the MCP client
  configuration or the environment.
- What a device account is permitted to read. The server does not enforce
  device-side privileges; use accounts with read-only privileges.
- Anything that requires root on the host the server runs on, or write access to
  its configuration.

## What netdev-ssh-mcp already does

So a report need not re-cover this ground:

- `run_show_command` accepts a single command on a single line that starts with
  the verb in lower case — no control characters, no `;`, no `<`/`>`
  redirection, and words of only letters, digits and `. _ : / , @ % + = ^ $ -`,
  so no quotes, brackets, braces, globs or other shell syntax — and
  pipes only into a short per-platform list of filter forms, matched exactly
  in lower case: each filter takes no argument, a fixed keyword
  (`display json`, `head lines N`), a number of up to 6 digits, or one plain
  word of letters, digits and `. _ : / , @ % + = -` that does not start with
  `-`. A filter argument therefore holds no option, quote, glob, expansion or
  second word. Ping and traceroute arguments are limited to letters, digits and
  `. _ : / @ % -`. Refused input never reaches the device.
- On Cumulus Linux 4.x (`cumulus4x`) bash runs the command, so the checks are
  stricter: `run_show_command` accepts only `net show` commands whose words
  match a character allowlist and do not start with `-`; ping and traceroute
  arguments may not start with `-`; and the only thing the server adds to the
  commands it builds is a trailing `2>&1`, which callers cannot supply.
- On Cumulus Linux 5.x (`cumulus5x`) the same applies to `nv`: `run_show_command` accepts only `nv show` commands whose
  words match the same character allowlist, with no word starting with `-` except an optional final `-o json`. `nv set`,
  `nv config` (other than the server's own `nv config show -o commands`, which only `get_config` runs) and `nv action`
  cannot run. A path that shows a secret (the NVUE words `readonly-community`, `readwrite-community`,
  `community-password`, `auth-md5`, `auth-sha`, `encrypt-aes`, `encrypt-des`, `password`, `hashed-password`, `secret`,
  `md5-key`, any word containing `password` or `secret`, any abbreviation of them, since NVUE accepts unambiguous
  abbreviations, and any word that starts with one of them, such as `readonly-community-v6`) is refused, as is
  `nv show system config` and its abbreviations. Each part of a word joined with `/` or `,` is checked on its own, and
  the NTP authentication keys (`service ntp <vrf> key`, abbreviations included) are refused too, as are
  `nv show -o json` and `nv show system -o json`, whose JSON holds the configuration snippets. Failed `nv` commands
  return NVUE's message after obfuscation.
- Any `device_type` other than `cumulus4x` or `cumulus5x` is refused, before a session is
  opened, when the SSH server identifies itself as a Linux system (Debian or
  Ubuntu). This is the main defence on Linux SSH servers; the filter list
  above limits what a switch that hides its banner can be made to do.
- Secrets are replaced with HMAC-SHA256 tokens under an obfuscation key. The key
  is only read, never logged or written; without one, a random key held in
  memory is used for each run. Obfuscation fails closed if no key is set.
- Host key verification is on by default against the user's `known_hosts`, and
  `trust_host_key` only writes after an explicit `confirm=true`.
- The device password is read from the environment and never logged. Logged
  tool arguments are stripped of control characters.
- CI runs `golangci-lint` (including `gosec`), CodeQL, `govulncheck` and the
  test suite on every push and pull request, and `govulncheck` weekly.

Known limits of the Cumulus Linux support:

- A Cumulus switch that announces Debian in its SSH banner is refused outright
  for every `device_type` other than `cumulus4x` and `cumulus5x`. A switch whose banner hides
  "Debian" (for example with `DebianBanner no`) is not recognised as Linux. If a
  caller then passes a wrong explicit `device_type`, bash runs a command that
  passed only that platform's checks. It cannot start another command, and
  the words before the first `|` hold no glob, brace, quote or expansion, so
  bash passes them unchanged to a `show` or `get` program that a Linux system
  does not normally have. Of the filters,
  `grep W` and `egrep W` only filter their input with one pattern, and `head`
  only prints its first lines. `head lines N` instead reads
  the files named `lines` and `N` in the account's working directory, if they
  exist, and `last` and `last N` print the login records the account can read
  (`N` selects a user or terminal name); neither can be pointed at any other
  file. Output is obfuscated like any other. The other filter names are not
  part of a base Debian install; `display` (ImageMagick), if present, would
  only try to open an image file named `json`, `xml` or `set`.
- Only the `ping` and `traceroute` VRF handling has been checked on a real
  Cumulus Linux 4.3 switch; the rest of the support is built from vendor
  documentation and sample output.
- The Cumulus Linux 5.x support is preliminary: it is built from NVIDIA's documentation and has been tested on one
  Cumulus Linux 5.11 switch only.
- On Cumulus Linux 5.x, `get_config` output can include configuration snippet text (raw file contents) whose secrets
  have no name next to them, so obfuscation cannot recognise them and they can appear in clear text.

## Scope

This policy covers netdev-ssh-mcp itself: the binary, the Homebrew cask, and the
documentation and examples in this repository. It does not cover the network
devices, their operating systems, the MCP clients, or the models that call the
server.

## Past advisories

Published advisories are listed on the repository's
[security advisories](https://github.com/krisiasty/netdev-ssh-mcp/security/advisories)
page.
