<p align="center">
  <img src="assets/icons/keyward-mark.svg" alt="Keyward logo" width="84" height="84" />
</p>

<h1 align="center">Keyward</h1>

<p align="center">
  <strong>Zero-delay SSH agent monitoring, 10-minute expiring notifications, and a native key &amp; host suite for DevCentr.</strong>
</p>

<p align="center">
  <a href="https://github.com/dev-centr/keyward/releases/latest">Latest Release</a>
  &middot;
  <a href="https://docs.devcentr.org">Docs</a>
  &middot;
  <a href="https://devcentr.org/keyward">devcentr.org/keyward</a>
  &middot;
  <a href="https://github.com/dev-centr/keyward/issues">Issues</a>
</p>

## Why Keyward?

Synchronous `ssh-add -l` calls inside PowerShell/pwsh profiles slow down every new terminal tab and silently misreport status on Windows OpenSSH (where the `ssh-agent` service uses `\\.\pipe\openssh-ssh-agent` instead of `$env:SSH_AUTH_SOCK`).

Keyward splits the job into two lean native binaries written in **D**:

- **`keywardd`** — A zero-console background daemon that monitors `ssh-agent` (Windows SCM + Named Pipe / POSIX `SSH_AUTH_SOCK`), tracks loaded keys, deduplicates alerts with cooldown windows, and dispatches **native expiring OS notifications** (default **10 minutes / 600s** TTL in Windows Action Center).
- **`keyward`** — A native **DevCentr** desktop suite (`dui` + `devcentr-ui` + `dew` + `app-essentials`) and scriptable FreeCLI CLI (`--json`, `prohelp` `help.kdl`) for managing loaded keys, discovering `~/.ssh` and `IdentityFile` keys, generating Ed25519 keys, and editing/testing `~/.ssh/config` hosts.

Both communicate over **typed Protobuf binary IPC** (`dlang-supplemental/protorpc`) via local Windows Named Pipes (`pipe://devcentr-keyward` with `PIPE_REJECT_REMOTE_CLIENTS_FLAG`) or POSIX Unix domain sockets (`unix://devcentr-keyward`).

> **Security:** Keyward **never** reads, logs, stores, or transmits private key contents. Key metadata is read strictly from `.pub` companion files (`ssh-keygen -lf`) and `ssh-add -l`.

## Zero-delay PowerShell profile integration

Replace your blocking `ssh-agent` startup block with:

```powershell
# Keyward detached SSH agent monitor (zero-delay startup, 10-min expiring toasts)
if ($env:CI -ne 'true') {
    $__kw = Join-Path $env:LOCALAPPDATA 'Programs\DevCentr\Keyward\keywardd.exe'
    if (Test-Path -LiteralPath $__kw) {
        $__psi = [System.Diagnostics.ProcessStartInfo]::new($__kw, '--on-shell-open')
        $__psi.UseShellExecute = $true
        $__psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
        try { [void][System.Diagnostics.Process]::Start($__psi) } catch { }
    }
}
```

Or run `keyward profile-snippet`.

## CLI quick reference

```shell
keyward                         # Launch desktop suite
keyward status --json           # Live ssh-agent + daemon IPC status
keyward check --notify --ttl 600  # Check agent and send 10-min expiring toast
keyward keys list --json        # Loaded + discovered SSH keys
keyward keys add <path>         # Load a key into ssh-agent
keyward keys remove <path>      # Unload a key from ssh-agent
keyward keys generate <name> --comment "you@host"
keyward hosts list --json       # List ~/.ssh/config hosts
keyward hosts test <alias>      # Resolve ssh -G and measure TCP handshake latency
keyward daemon start|stop|restart|status|install-startup|uninstall-startup
```

## Install

- **WinGet:** `winget install DevCentr.Keyward`
- **Homebrew:** `brew install dev-centr/tap/keyward`
- **GitHub Releases:** Download `Keyward-*-windows-x64-setup.exe` or portable archives from [Releases](https://github.com/dev-centr/keyward/releases/latest).

## License

MIT © 2026 DevCentr
