# agent-network-allowlist: restrict AI coding agent network access to an allowlist

Let your coding agent reach its model API and the package registries, and nothing else. A one-command local proxy plus a pre-flight hook, with an audit log.

```
npm i -g agent-network-allowlist
agent-network-allowlist init --preset anthropic,npm,pypi,github   # writes .agent-network
agent-network-allowlist run -- claude                             # proxy + hook on
```

## How it works

- `run -- <command>` starts a local HTTP/HTTPS `CONNECT` proxy on `127.0.0.1:<random port>` and runs the command with `HTTP_PROXY`, `HTTPS_PROXY` (both cases), `ALL_PROXY` and `NODE_USE_ENV_PROXY=1`, and `NO_PROXY` cleared. The child's exit code is returned (70 if the proxy cannot start).
- `.agent-network` lists hosts: `github.com`, `*.githubusercontent.com` (subdomains only), `localhost:5432` (an explicit port), `!gist.github.com` (deny wins), `@npm` (preset). Everything else gets `403` with the host and the fix. The file is re-read whenever it changes.
- After DNS, a host that resolves to loopback, RFC 1918, link-local (`169.254.169.254`), CGNAT, ULA or mapped/NAT64 addresses is refused unless a rule names it with a port or as an IP. The proxy connects to the address it checked, so a DNS answer cannot change between check and use.
- `--learn` allows everything and logs each host to `.agent-network-log.jsonl`; `suggest` turns the log into an allowlist; `--dry-run` logs what enforcement would block.
- `hook --agent claude|codex|gemini` checks hosts in `curl`, `wget`, `git`, `ssh`, `scp`, `rsync`, `nc`, `pip`/`npm install <url>` and in `WebFetch`/`web_fetch` URLs before they run, and denies proxy-escape attempts (`unset https_proxy`, `curl --noproxy`, `env -u`, `/dev/tcp/`). `init --agent claude --yes` installs it.

Commands: `run`, `proxy`, `init`, `hook`, `suggest`, `check`, `explain <host|command>`. Run `agent-network-allowlist --help`.

## Limits (read these)

- This is **not isolation**. Only clients that honour proxy variables are bound. A program that opens raw sockets, or a tool that ignores `HTTPS_PROXY`, is not stopped by the proxy; the hook catches the common shell cases only. For real containment add a container, VM or firewall rule.
- No TLS interception: decisions use the CONNECT host only, and payloads are not inspected.
- HTTP and CONNECT only, no SOCKS.
- The hook returns a JSON deny with exit code 0, not exit 2.
- Preset domain lists were compiled by hand; confirm with `--learn`. They are in [docs/presets.md](docs/presets.md).
- Windows: the code uses no OS-specific calls but has only been run on Linux. Commands that are `.cmd` shims on Windows may need to be named with their extension.

## FAQ

- [Why does `npm install` fail with 403 Forbidden by agent-network-allowlist?](docs/faq/npm-403.md)
- [agent-network-allowlist vs ArcBox](docs/vs-arcbox.md)

MIT licensed.
