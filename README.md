# passh

Run the 1Password CLI from a remote machine, and get the Touch ID prompt on the
machine you are actually sitting at.

## The problem

You SSH into a dev box and run `op read op://...`. Nothing happens.

If the remote machine has the 1Password desktop app installed, it is worse than
nothing: the app throws its authorization dialog onto a GUI session on the
*remote* machine, where no human will ever see it. Your command hangs, or fails
with `cannot connect to 1Password app`, and the prompt you needed is sitting on
a screen in another room.

1Password's answer to this is a service account token. That works, but it puts
a bearer credential on the remote box — no second factor, not bound to an IP,
valid from anywhere until you revoke it. On a machine running coding agents
that read untrusted repositories, that token is one prompt injection away from
being exfiltrated.

## What passh does instead

`passh` never authenticates on the remote machine. It sends the `op` invocation
back to your laptop, runs it there, and returns the result.

```
remote:  passh run --env-file=... -- cmd
             |
             v  HTTP to 127.0.0.1:18340
         [ RemoteForward, carried by the SSH session you already opened ]
             |
             v
laptop:  passhd  ->  op  ->  Touch ID prompt, in front of you
```

The transport is a `RemoteForward` on the SSH session *you* opened, going the
opposite direction from the connection. Consequences:

- Nothing listens on your laptop's network interfaces. No sshd, no open port,
  no `authorized_keys` entry for the server.
- **Vault access exists only while your SSH session is open.** Close the
  session, or let the laptop sleep, and the remote machine loses access. There
  is no window in which a compromised server can reach your vaults while you
  are away.
- No long-lived 1Password credential is ever stored on the remote machine.

The same command works on your laptop too, where it just calls the local `op`,
so scripts and docs do not need to know which machine they are on.

## Install

On the laptop (macOS, where the biometrics are):

```bash
./install.sh
```

That installs `passh` and `passhd` to `~/.local/bin`, generates a token,
and loads a launchd agent that keeps the daemon running.

Then add the forward to your SSH config for the remote host:

```
Host myserver
  RemoteForward 18340 127.0.0.1:18340
```

On the remote machine, install the client and copy the token over:

```bash
./install.sh --client-only
scp ~/.config/passh/token myserver:.config/passh/token   # run this from the laptop
```

Check it:

```bash
ssh myserver
passh doctor
```

## Usage

Prefer `passh run`. It resolves `op://` references and hands them to the child
process through `execve`, so values never touch disk, shell history, or any
process's argv:

```bash
passh run --env-file=<(echo 'MY_TOKEN=op://Vault/item/field') -- some-command
```

To verify the token resolved, replace `some-command` with
`sh -c 'echo "${#MY_TOKEN}"'` to print only its length. Agents should use
`passh run` or `passh inject -o FILE`. Both `passh read` and `op item get`
can put secret values in the transcript.

On a remote host, `cannot connect to 1Password app` is expected with bare
`op`. Use `passh`, and run `passh doctor` to check the link. On
`You are not currently signed in`, ask the person to run `eval $(op signin)`
in their shell. Agents must never supply the password or substitute a
service-account token.

### Env files

The env file is parsed *before* anything is resolved, and resolved secrets are
spliced into the parsed values afterwards. A secret's own bytes are never
parsed, so newlines (a PEM key), quotes, `=`, `#` and `$` in a secret reach the
child exactly as stored, trailing newline included.

```bash
# Comments and blank lines are ignored.
export TOKEN=op://Vault/item/token          # `export ` is optional
GH_TOKEN=op://Private/Github agent/Token    # a value starting op:// is one reference, spaces and all
KEY="op://Vault/deploy key/private key"     # quotes are removed; multiline secrets arrive intact
URL="postgres://app:{{ op://Vault/db/password }}@db:5432/app"   # inside other text, use {{ }}
GREETING="hello\nworld"                     # double quotes: \n \r \t \" \\ escapes
RAW='no \n escapes, $HOME stays literal'    # single quotes: literal
```

- One `KEY=value` per line. Names are `[A-Za-z_][A-Za-z0-9_]*`. The last
  assignment to a key wins.
- Unquoted values are trimmed; `#` after whitespace starts a comment, so
  `A= # note` is empty and `A=#x` is `#x`.
- `'...'` and `"..."` may span lines. Single quotes are literal. Double quotes
  understand `\n`, `\r`, `\t`, `\"` and `\\`; any other backslash is kept as
  written. Only a comment may follow the closing quote.
- A value that starts with `op://` is a whole reference. Anywhere else, write
  the reference as `{{ op://... }}`; a bare `op://` inside other text is an
  error rather than a guess (unless it ends a longer word, as in `shop://`).
  References are resolved inside single quotes too.
- Literal text is never interpolated: no `$VAR`, no command substitution. It
  never leaves this machine either — only the references go to `op inject`,
  all in one call. Inside a reference, `$VAR` and `${VAR}` follow `op inject`'s
  rules, on the machine running `op` (the laptop through the tunnel, this
  machine in fallback).
- CRLF line endings in the env file are read as LF.

Anything malformed stops passh before `op` is called and before the command
runs. passh's own errors name the line and key, never a value. `op` is only
ever sent references, never literal text.

If `op inject` fails, `passh run` shows none of op's output — stdout or stderr,
since an error message could quote something it resolved — and exits with op's
exit code. It prints a fixed message instead: a specific hint when op reported
that it is not signed in or that the unlock prompt timed out, and otherwise a
pointer to `passh doctor` and `passh fields`, which check the link, sign-in
and references without fetching any values.

To find out what an item holds without pulling any of it across, use
`passh fields`:

```bash
passh fields op://Vault/item          # LABEL / TYPE / PURPOSE / SECTION
passh fields op://Vault/item --json   # {"fields":[{"label":"bot-token",...}]}
```

`passhd` runs `op item get --format json` on the laptop, strips every value out
of the result there, and sends back labels, ids, types, purposes and section
names only. The secrets never touch the tunnel, so this is safe to run in a
terminal an agent can read — unlike `passh read`.

Everything else is forwarded to `op` verbatim:

```bash
passh read op://Vault/item/field
passh item list --vault Dev
passh inject -i template.env -o resolved.env
passh doctor
```

Use `--account NAME` for a non-default 1Password account.

## Security model

**What it protects against.** A compromised remote machine cannot reach your
vaults while you are disconnected, and has no credential to steal and use
elsewhere. Compare a service account token, which is valid from anywhere,
forever, for whoever reads the file.

**What it does not protect against.** While your session is open and 1Password
is unlocked, anything running as your user on the remote machine can use the
tunnel. Authorization is *not* per-command: `op` caches it until the 1Password
app relocks, so one Touch ID approval covers subsequent calls. Set a short
auto-lock in 1Password if that window matters to you.

The bearer token in `~/.config/passh/token` gates the tunnel endpoint, but on a
single-user box anything running as you can read it. It is hygiene, not a
boundary.

**Blocked subcommands.** `service-account`, `signin`, `signout`, `account add`,
`account forget`, `update`, `completion`. These would let someone with shell
access on the remote machine mint a durable credential or repoint the CLI at
another account — exactly the property this design exists to avoid.

`passhd` enforces this list itself. The client enforces it too on the tunnel
path, but that check is only a convenience: the client runs on the machine
being protected against, so nothing it claims can be trusted.

**Field listings.** `passh fields` is a separate endpoint rather than a
forwarded `op` call, because the filtering has to happen on the machine that
holds the values. Fetching the whole item over the tunnel and stripping it on
the remote side would put every secret on the wire first, which is the thing
being avoided.

With no tunnel the fallback still filters, but `op` is running on the remote
machine by then, so the values do reach it — passh says so on stderr when that
happens.

**Audit.** `passhd` logs every invocation's arguments to
`~/.local/state/passh/passhd.log`. It never logs stdin or stdout — those carry
the `op://` templates and the resolved secrets.

## When there is no tunnel

Sometimes the forward is not there: you are on a phone SSH client, the laptop
is asleep, you forgot the `RemoteForward`, or — easy to miss — a `tmux` session
on the remote machine has outlived the SSH session that carried the tunnel.

passh does not try to identify the client. It attempts the tunnel, and if the
connection fails it falls back to running `op` on the remote machine itself,
saying so on stderr. That path authenticates with your 1Password *password*
rather than Touch ID, so it asks for one:

```bash
eval $(op signin)     # 30-minute session, then passh stops asking
```

On a headless box passh sets `OP_BIOMETRIC_UNLOCK_ENABLED=false` for the
fallback, otherwise `op` would try to reach a desktop app that cannot prompt
anyone and fail with `cannot connect to 1Password app`.

`PASSH_NO_FALLBACK=1` turns this off and makes a missing tunnel a hard error.
`PASSH_MODE=local|remote` forces one path.

Note that the blocklist below applies to the tunnel, not to the fallback: once
`op` is running locally there is nothing to protect, since anyone who could run
`passh` could run `op` directly.

## Limits

- The tunnel requires an open SSH session from the laptop. Without one you get
  the password fallback above, which needs a terminal to type into — so cron
  and unattended jobs still cannot use passh unless an `OP_SESSION_*` is
  already exported.
- `op run` cannot be forwarded as-is — it would launch your command on the
  laptop. `passh run` resolves the env-file remotely and execs the command
  locally instead. The env file format above is a subset of `op run`'s: no
  variable expansion outside references, and only references named in the
  env file are resolved (not `op://` values already in the environment).
  Output is not masked; `--no-masking` is accepted and ignored.
- One tunnel per port. A second concurrent SSH session logs a port-in-use
  warning and reuses the first tunnel, which is harmless.

## Prior art

[op-forward](https://github.com/ekovshilovsky/op-forward) solves the same
problem with the same daemon-plus-tunnel shape.
