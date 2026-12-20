# sshpq

**Find out which of your SSH hosts use post-quantum key exchange, and fix your `~/.ssh/config` so every host that *can* use it *does*, without breaking a single connection.**

OpenSSH now ships hybrid post-quantum key exchange (`mlkem768x25519-sha256`, standardised in [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html), and `sntrup761x25519-sha512`). They protect today's sessions against *harvest-now, decrypt-later* attacks. Modern clients use them by default, **unless your config says otherwise**. Old hardening guides told everyone to pin `KexAlgorithms curve25519-sha256,...`, and that line quietly opts you out of post-quantum crypto, forever, for every host it matches.

`sshpq` probes each host in your config, works out what *your* ssh will actually negotiate with it, finds the config line responsible, and proposes the smallest change that makes post-quantum win. It then verifies that change with `ssh -G` before writing anything.

```text
$ sshpq upgrade
HOST                     SERVER                        STATUS   KEX NOW            KEX AFTER
github (github.com)      f2a366d0                      fixable  curve25519-sha256  mlkem768x25519-sha256
gitlab (gitlab.com)      GitLab-SSHD                   fixable  curve25519-sha256  mlkem768x25519-sha256
codeberg (codeberg.org)  OpenSSH_10.6p2 Debian-1~bpo1  fixable  curve25519-sha256  mlkem768x25519-sha256

3 hosts: 0 post-quantum, 3 fixable in config, 0 need a server upgrade

  * config:1: prepend PQ to KexAlgorithms (hosts: github, gitlab, codeberg)

--- ~/.ssh/config (current)
+++ ~/.ssh/config (sshpq)
@@ -1,4 +1,5 @@
-KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
+# sshpq 2026-12-20: was KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha256

Verified with `ssh -G`: every host still negotiates, none gets weaker.
Dry run. Re-run with --apply to write it (a timestamped backup is kept).
```

## Install

Python 3.9+ with **no dependencies**. `audit` and `upgrade` need the OpenSSH client (`ssh`) on your PATH; `scan` does not.

```sh
pipx install git+https://github.com/preslaviliev93/sshpq
# or
pip install git+https://github.com/preslaviliev93/sshpq
```

Works on Linux, macOS and Windows (built-in OpenSSH).

## Usage

```sh
sshpq scan github.com myserver:2222      # what does a server offer? (raw protocol probe, no login)
sshpq audit                              # every Host in ~/.ssh/config: what will MY ssh negotiate?
sshpq audit web1 db1                     # just these aliases
sshpq upgrade                            # show the diff (dry run)
sshpq upgrade --apply                    # write it; backup saved as config.sshpq-YYYYmmdd-HHMMSS.bak
sshpq upgrade --harden                   # also put strong Ciphers/MACs first
sshpq audit -F ./ssh_config --json       # other config file, machine-readable output
```

| Status    | Meaning |
|-----------|---------|
| `ok`      | Already negotiates post-quantum key exchange. |
| `fixable` | Server and client both support PQ, but a line in your config makes ssh pick something else. `upgrade` fixes it. |
| `server`  | The server offers no PQ key exchange. sshpq tells you its OpenSSH version: ≥ 9.0 has sntrup761, ≥ 9.9 has ML-KEM. |
| `client`  | Your local ssh is too old to support PQ key exchange. Upgrade OpenSSH. |
| `manual`  | The responsible line lives in an `Include`d file; sshpq points at it but won't edit it (yet). |
| `broken`  | No key exchange in common even today. Not something sshpq changes. |

Exit codes: `0` every host is post-quantum (or the change was applied), `1` findings, `2` usage/runtime error, `3` upgrade refused because verification failed. That makes `sshpq audit` usable as a CI or cron check.

## How it works, and why it's safe

1. **Probe.** For each host, sshpq resolves the real target with `ssh -G` (HostName, Port, ProxyJump...). It opens a TCP connection, exchanges version banners and reads the server's `SSH_MSG_KEXINIT`, which servers send in clear text before any authentication. Then it hangs up. Hosts behind `ProxyJump`/`ProxyCommand` are probed through `ssh -vv` in `BatchMode` instead, so it never prompts for anything.
2. **Predict.** SSH picks *the first algorithm in the client's list that the server also supports*. sshpq takes your effective client list from `ssh -G`, intersects it with the server's list, and gets the algorithm that will actually be used.
3. **Find the line.** In `ssh_config` the *first* value obtained wins. sshpq parses your config (global section, `Host` patterns and negations, `Include`, simple `Match`) to find which `KexAlgorithms` line wins for that host.
4. **Prepend, never remove.** That line gets the post-quantum algorithms your client supports *added to the front*. Nothing is taken away, so every server you could reach before is still reachable. If no line sets `KexAlgorithms`, one is added to the host's own `Host` block. Your comments, indentation and line endings are kept, and the old value is recorded in a `# sshpq` comment above the change.
5. **Verify.** The proposed config is written to a temp file and `ssh -G` is run against it for every host. If any host would stop negotiating, get weaker, or not actually change (because some other line wins), nothing is written.
6. **Write atomically**, with a timestamped backup and the original file permissions. The write is refused if the file changed while sshpq was running.

## Limitations (v0.1)

- Edits only the main config file. Lines in `Include`d files are reported as `manual`.
- `Match exec/user/localnetwork/...` can't be evaluated statically. sshpq relies on the `ssh -G` verification step for those.
- Host key algorithms are not reordered, because that could trigger host-key prompts for keys missing from `known_hosts`.
- Server-side `sshd_config` upgrades are on the roadmap. Today `scan` tells you which servers need one.

See [PROGRESS.md](PROGRESS.md) for the checklist and roadmap.

## Development

```sh
pip install -e ".[dev]"
pytest -m "not live"     # unit tests + fake SSH server + real local ssh client
pytest -m live           # also probes github.com
```

CI runs the suite on Linux, macOS and Windows (Python 3.9 and 3.13). An integration job starts two real `sshd` instances, one with post-quantum key exchange and one pinned to classical. It runs `audit → upgrade --apply → audit` and then checks that a real `ssh` connection now negotiates a post-quantum algorithm.

## License

MIT
