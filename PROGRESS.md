# Progress

Honest checklist for the v0.1 build. Checked = implemented **and** covered by a test or a live run.

## v0.1 — client config upgrader

- [x] Repo scaffold (pyproject, MIT license, .gitignore)
- [x] Algorithm catalog: post-quantum / classical / weak tiers for KEX, ciphers, MACs
- [x] Direct probe: raw TCP banner + server `SSH_MSG_KEXINIT` parsing (no ssh binary needed)
- [x] Probe via `ssh -vv` for hosts behind `ProxyJump` / `ProxyCommand`
- [x] `ssh_config` parser: global section, `Host` patterns + negation, `Include` (glob, nesting), simple `Match`
- [x] Planner: predict negotiated algorithm (client order ∩ server list), find the config line that wins for each host
- [x] Rewriter: prepend PQ algorithms to the winning line (never removes anything), or add a line to the host block
- [x] Safety: unified diff by default, timestamped backup, atomic write, re-verify every host with `ssh -G` before writing
- [x] CLI: `sshpq scan`, `sshpq audit`, `sshpq upgrade [--apply]`, `--json`, exit codes for CI
- [x] Unit tests (parser, planner, rewriter, packet parsing) + fake SSH server integration test
- [x] Live checks against real servers
- [x] README with examples
- [x] GitHub Actions CI (Linux / macOS / Windows, Python 3.9 + 3.13, real `sshd` integration job): green; in CI a real `ssh` negotiates `mlkem768x25519-sha256` after `upgrade --apply`

Test status: 45 tests pass locally (Windows 11, Python 3.13, OpenSSH 10.0p2). The 46th, marked `live`, also passes against github.com. Live dry runs against github.com, gitlab.com, codeberg.org, bitbucket.org, sdf.org and test.rebex.net.

## Later (not in v0.1)

- [ ] `sshd_config` audit/upgrade mode for servers you own
- [ ] Host-key algorithm ordering (needs `known_hosts` awareness so it never triggers host-key prompts)
- [ ] Optional removal of weak algorithms (`--strict`) with per-host fallbacks
- [ ] Editing directives that live in `Include`d files
- [ ] PyPI release
