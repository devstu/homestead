# Homestead

Looks after the PCs in a home from a small server: status, OS and app updates, remote commands and terminal, wake and sleep, and a weekly health check. The server runs in Docker on Linux. Agents exist for Windows, Linux, and macOS. The Mac agent only reports.

**To install it on Unraid, follow [unraid/README.md](./unraid/README.md).** Read its warnings first: anyone with the admin token has full control of every Windows PC, and the server must not be reachable from the internet.

![The dashboard, listing six machines with their status, health, hardware and last contact](./docs/screenshots/dashboard.png)

The household in these screenshots is made up.

## Features

- **See every PC in one place:** who is signed in, free disk space, hardware, installed apps, waiting restarts, and when it was last on.
- **Weekly health check:** drive health, crashes, antivirus, firewall, missing updates and backups, each graded green, yellow or red. If you set up email, it sends you a summary.
- **Updates:** check for and install Windows updates, and update or install apps with winget, on one PC or all of them.
- **Fix things from your chair:** run PowerShell, open a terminal, copy files, rename a PC, or make it show a message so you know which one it is.
- **Power:** wake, sleep, restart or shut down a PC.
- **Games left open:** close the games you list when a Windows PC has been locked for a while, so they stop downloading and keeping it awake. Off until you turn it on.
- **PCs that are off:** a job can wait and run when the PC is next on.
- **Alerts:** if you set it up, a Discord message when a PC runs low on disk space, has its antivirus turned off, needs updates, or goes on or off.
- **You decide who joins:** a new PC gets nothing until you approve it, and a code shows that it is the PC you set up.
- **Keeps itself current:** the dashboard tells you about new versions. After you update the server, the PCs update themselves, one at a time.
- **Command line:** the `homestead` tool does most of this from a terminal or a script.

Linux machines can report their status and install OS updates. Commands and the terminal are off there until you turn them on. Macs only report their status. The rest is for Windows.

### Health check

![The health check of one PC, with four yellow results and the rest green](./docs/screenshots/health.png)

### Commands and updates for every PC

![The page for running commands, OS updates and app updates on all PCs](./docs/screenshots/actions.png)

### Approving a new PC

![A new PC waiting for approval, with its code and the Approve and Reject buttons](./docs/screenshots/approve.png)

## About this file

The rest of this file is for running Homestead another way, and for working on the code.

## Workspace Layout

- `crates/homestead-common` — Versioned JSON WebSocket protocol, Ed25519 challenge-response auth, Windows hostname validator, config structs, and pure-Rust P-256 TLS cert generation & SHA-256 pinning (`rustls` + `rustls-rustcrypto`).
- `crates/homestead-common/src/os.rs` — Machine OS types and the one list of which commands each OS supports.
- `crates/homestead-agent` — Agent for each machine. On Linux: systemd service (`homestead-agent`), apt/dnf updates (`src/linux/`), and bash exec and terminal, which are off by default. On Windows: Windows Service (`HomesteadAgent`), resilient outbound WSS with LAN → Tailscale failover, hardware/OS profiler, `run_powershell`, interactive Windows ConPTY shell, SHA-256 verified `self_update` with rollback, and best-effort Windows OpenSSH Server bootstrap.
- `crates/homestead-server` — Control server (`homestead-server`) + fleet CLI (`homestead`), SQLite persistence (`rusqlite` bundled on Linux, dynamic `winsqlite3.dll` on Windows), and the installer pages.
- `installer/` — `install.ps1` (Discord/HTTPS one-liner) and `install.cmd` (double-click UAC wrapper for Discord zip); `install.sh` for Macs and Linux.
- `deploy/` — `Dockerfile`, `docker-compose.yml`, and the tests GitHub runs on the image.
- `unraid/` — Unraid template and setup guide.

## Operating systems and groups

Every machine has an OS type: `windows`, `linux`, or `macos`. The agent reports it. An agent that reports none is an older Windows agent and is treated as Windows. An OS the server does not recognize gets no commands at all.

The server checks the support list in `os.rs` before it sends anything. A command for one unsupported machine is refused. With `--all`, unsupported machines are skipped and shown as skipped, not failed. Linux supports `profile`, `updates`, and, if turned on there, `exec` and `shell`. macOS supports only `profile`. Add to the list when an agent gains a feature.

`exec --all` and `updates --all` go to Windows machines only, because a script fits one shell and PC updates should not touch a server by accident. Add `--os linux` to reach Linux machines instead. Only Windows agents update themselves, so `update --all` skips the rest.

A machine can be in one group. Names are stored in lowercase.

```bash
homestead group KIDS-PC family           # set; use --clear to remove
homestead exec --all --group family "hostname"
homestead profile --all --os linux
homestead updates --all --os linux       # check only; add install
```

`--group` and `--os` only work with `--all`. The CLI refuses them if the server is too old to honor them.

## Approving new machines

A machine that runs the installer waits until you approve it. Until then the server refuses its connection, and no command, health check or SSH setting includes it. Running the installer again on an approved machine needs no new approval.

```bash
homestead pending                   # machines waiting, with their codes
homestead approve K7QF-2MXB
homestead reject K7QF-2MXB          # or --all
```

The installer shows the same code on the machine, and so does `homestead-agent status`. The code comes from the machine's key, so another device cannot show it by using the same name. Approve only when the codes match. Up to 50 machines can wait at once.

## Linux agent

Needs x86_64 and systemd. Install or reinstall:

```bash
curl -fsSL http://YOUR-SERVER:8744/install.sh | sudo bash
curl -fsSL http://YOUR-SERVER:8744/install.sh | sudo bash -s -- --label "Server closet"
```

- By default the server can only read the machine's profile and run OS updates. The agent refuses everything else itself, so a stolen admin token or a hacked server cannot run commands there.
- To allow `exec` and `shell`, run `sudo homestead-agent remote-commands on` on that machine. Anyone with the admin token then has root there. Use `off` to undo it. Reinstalling keeps the setting. Check it with `sudo homestead-agent status`.
- To update the agent, run the installer again on that machine. It cannot be updated remotely, because that would let the server run any program as root. The installer itself comes from the server, so run it only while you trust the server.
- Files: `/usr/local/bin/homestead-agent`, `/var/lib/homestead` (identity and config), `/run/homestead` (scripts, update log).
- Logs: `journalctl -u homestead-agent`. Remove: `sudo homestead-agent uninstall --purge`. To install again after that, first remove the machine in the dashboard, because the server refuses a known machine with a new key. Then approve it again.
- The machine ID combines `/etc/machine-id`, the hardware UUID, and the network card's MAC, so cloned VMs differ. A VM cloned *after* the agent was installed copies the saved identity: run the uninstall command above on the clone, then install again.
- The LAN IP is the default route's. Docker bridges are ignored.

`homestead updates HOST install` uses apt or dnf. It never removes packages, keeps edited config files, and runs as its own systemd unit, so an agent restart cannot interrupt it. It does not restart services itself, but a package can: updating Docker restarts containers. It reboots only with `--reboot now`, and only if a reboot is needed.

Build it on any machine. The result is one static file:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release -p homestead-agent --target x86_64-unknown-linux-musl
```

The server's image already contains this file. To serve your own build instead, see [Your own agent files](#your-own-agent-files).

## Mac agent

It reports the Mac's status: model, macOS version, disk space, users, addresses, whether Remote Login is on, and how many updates the Mac last found. It runs nothing the server sends, and there is no setting to change that.

Install or reinstall, from an administrator account, on Apple silicon or Intel:

```bash
curl -fsSL http://YOUR-SERVER:8744/install.sh | sudo bash
curl -fsSL http://YOUR-SERVER:8744/install.sh | sudo bash -s -- --label "Kitchen Mac"
```

Then approve the Mac in the dashboard.

- To update it, run the installer again on that Mac. The Mac keeps its identity.
- Files: `/Library/Application Support/Homestead` (the agent, identity and config), `/Library/LaunchDaemons/homestead-agent.plist`, and a link at `/usr/local/bin/homestead-agent`. The agent is not in `/usr/local/bin` itself, because Homebrew gives that folder to an ordinary user on some Macs.
- Log: `/var/log/homestead-agent.log`. The agent empties it when it passes 5 MB. Remove: `sudo homestead-agent uninstall --purge`.
- A sleeping Mac shows as offline.
- The agent has no Apple developer signature. The installer checks its hash instead.

It can only be built on a Mac, so GitHub builds it and puts it in the image. An image you build yourself has no Mac agent, unless you first put one at `deploy/homestead-agent-macos`.

## Building & Testing on Windows (`x86_64-pc-windows-gnu`)

The entire workspace compiles in 100% pure Rust (no MSVC/MinGW C compiler needed):

```powershell
# Run all unit + integration tests (after the one-time setup below)
cargo test --workspace

# Build release binaries
cargo build --release --workspace
```

### One-time setup

`rustup` does not install a ready-to-use `dlltool`. `llvm-ar.exe` from `llvm-tools` acts as one when it is named `llvm-dlltool.exe`. Copy it together with its two DLLs:

```powershell
rustup component add llvm-tools
$src = "$(rustc --print sysroot)\lib\rustlib\x86_64-pc-windows-gnu\bin"
$dst = "$env:USERPROFILE\.cargo\bin"
Copy-Item "$src\llvm-ar.exe" "$dst\llvm-dlltool.exe"
Copy-Item "$src\libgcc_s_seh-1.dll", "$src\libwinpthread-1.dll" $dst
```

Then add this to `%USERPROFILE%\.cargo\config.toml`, with your own user name in the paths:

```toml
[target.x86_64-pc-windows-gnu]
linker = 'C:\Users\YOU\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\gcc-ld\ld.lld.exe'
rustflags = ["-C", "linker-flavor=ld", "-C", 'dlltool=C:\Users\YOU\.cargo\bin\llvm-dlltool.exe']
```

Repeat the copy step after a Rust update, so the three files match the toolchain.

If a clean build fails with `failed to add native library ... _imports.lib`, `llvm-dlltool.exe` did not start. Run `llvm-dlltool.exe --help; '{0:X8}' -f $LASTEXITCODE`. `C0000135` means a DLL is missing. `C00004BC` means Windows refused to follow a folder link (junction) on the PATH while looking for one. Keeping the DLLs beside the program fixes both. A build that reuses an old `target` folder can hide this.

## Running the server with Docker Compose

Copy `deploy/.env.example` to `deploy/.env` and set `HOMESTEAD_PUBLIC_URLS`. The server will not start without it.

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

Data is kept in `/mnt/user/appdata/homestead`; change that in `docker-compose.yml` if you do not use Unraid. `deploy/.env`, the admin token, the database, and `homestead-setup.zip` hold secrets. Keep them out of Git.

To update, stop the server and copy `homestead.db*` first. Recent data is in `homestead.db-wal`, not `homestead.db`. The server adds any missing database columns when it starts, and an older server can still open that database.

## The Docker image

GitHub builds the image for every pull request that changes code (`.github/workflows/image.yml`). It runs all tests on Linux, Windows and macOS, starts the image with only an address set, and installs the image's agents on real Windows, Linux and Mac machines.

To publish, set the version in `Cargo.toml`, merge, then push a matching tag:

```bash
git tag v0.4.0 && git push origin v0.4.0
```

That publishes `ghcr.io/devstu/homestead` as `0.4.0` and `latest`, then a GitHub release. The release makes every Homestead dashboard show that a new version is available. Its notes are the titles of the merged pull requests, so write those for the owners of the PCs.

## Testing changes

Most work needs only Rust on any OS. Windows code compiles only on Windows, so GitHub runs `cargo test --workspace` there, on Linux and on a Mac for each pull request. Linux uses bundled SQLite and Windows uses `winsqlite3.dll`, so both need to pass.

## Your own agent files

The image contains Windows, Linux and Mac agents built from the same source. A `homestead-agent.exe`, `homestead-agent-linux` or `homestead-agent-macos` in the `downloads` folder of the data folder is used instead, and stays in use after server updates until you delete it.

While a Windows agent of yours is in use, PCs are not updated automatically, because the server does not know its version. Run `homestead update HOST` or `homestead update --all`. For Linux and Macs, run the installer again on that machine.

## Updates

The server never updates itself, because replacing its own container would need full control of Docker. Two settings, both `on` unless set to `off`:

- `HOMESTEAD_CHECK_FOR_UPDATES`: once a day, the server asks GitHub for the latest release. The dashboard shows a newer one. GitHub learns the address of your network, and nothing about your PCs.
- `HOMESTEAD_AUTO_UPDATE_PCS`: the server updates every Windows agent older than itself, as soon as that PC is online and not busy with a job, a terminal or a health check.

PCs are updated one at a time. The next one starts only after the last one has connected with the new version. If one does not within five minutes, updates stop until it does, or until you click **Update the Other PCs Anyway** in the dashboard. A PC whose agent reports that it could not update keeps its old version, is tried again after a day, and does not stop the others.

Linux and Mac agents are never updated this way. Run the installer again on those machines.

## Jobs for machines that are off

`exec`, `updates`, `winget` and `update` fail when a machine is offline. With `--when-online` they wait instead, on one machine or with `--all`:

```bash
homestead updates KIDS-PC install --when-online
homestead exec --all --group family --when-online --expires-hours 72 'Get-Date'
homestead queue                     # waiting jobs
homestead cancel JOB_ID
```

- Jobs wait 24 hours unless `--expires-hours` says otherwise, up to 720. They survive a server restart.
- A machine's waiting jobs run one at a time, oldest first, as soon as it connects.
- Reboot, shutdown and sleep cannot wait, and neither can updates with `--reboot now`.
- A job is never sent twice. If the machine drops off before it answers, the job is marked failed. A machine that has just gone to sleep can still look online for up to 90 seconds, so a job sent then also fails.
- A waiting agent update fails if the agent file on the server is replaced first. Queue it again.

## Health check

The server checks each Windows PC once a week with the read-only script `health-check/check.ps1`, plus Windows Update and winget lookups. Results are in the dashboard, or:

```bash
homestead health                    # latest result for every PC
homestead health KIDS-PC            # details
homestead health KIDS-PC --run      # check now and wait; also works with --all
homestead health KIDS-PC --accept Crashes     # stop reporting this warning; undo with --unaccept
```

An accepted warning stays in the details but no longer counts in the grade, the overview or the email. It is reported again when its text changes. For past events such as crashes and disk errors, that means a new event; old ones passing out of the 30 days do not count. A warning whose text changes often, like free space, soon comes back.

- `HOMESTEAD_HEALTH_SCHEDULE` sets the weekly time in UTC, like `sat 17:00`, or `off`. After the first start, the server waits for the next scheduled time.
- A PC that is off is checked when it is next online that week.
- One summary email is sent when every PC has been checked, or after 24 hours. PCs that could not be checked are listed. `homestead health --email` sends the latest results right away.
- Email needs `HOMESTEAD_SMTP_URL`, `HOMESTEAD_EMAIL_FROM` and `HOMESTEAD_EMAIL_TO` in `deploy/.env`. Without them, no summary is sent.
- A check that does not finish is red. It is retried up to three times that week, at least an hour apart.
- The script is built into the server, so changes to `check.ps1` need a server update.

## Games left open

A game left open on a locked PC can keep it awake and download for hours. A rule closes the games you list once a Windows PC has been locked for some time, 30 minutes unless you choose otherwise. There is no rule until you set one, in the **Games** tab of a PC or with:

```bash
homestead games                                            # every PC: its rule, and games open now
homestead games KIDS-PC --set watch --game Fortnite        # only record what would be closed
homestead games KIDS-PC --set close                        # the same rule, but close them
homestead games --group family --set close --after 60 --game Fortnite --game Roblox
homestead games KIDS-PC --set off                          # leave this PC out of its group's rule
homestead games KIDS-PC                                    # details and what happened
homestead games KIDS-PC --clear                            # remove the PC's own rule
```

- **Start with `watch`.** It closes nothing. It records what would be closed, and games that were left open but are not on your list.
- Closing ends the game at once, as Task Manager does. **Progress that was not saved is lost**, so think twice about games that do not save on their own.
- The PC follows the rule itself, also while the server is off. Unlocking starts the time again, and time asleep does not count. Someone whose session stays open after switching to another user counts as locked.
- Games are found by the folders that Steam, Epic Games, Riot Games, the Xbox app and Roblox install into. `--game '*'` means every game found that way. Launchers are left alone.
- To close any other program, list it by its file name without `.exe`. Minecraft Java Edition runs as `javaw`, like other Java programs. Parts of Windows are never closed.
- A PC without a rule is not watched, and nothing about its games is sent or stored. With a rule, the server keeps what happened for 90 days.
- If you set up Discord, it gets a message when a game was closed or would not close, but not for `watch`.
- The PC's agent must be version 0.6.0 or newer.

## License

[MIT](./LICENSE). The image lists the licenses of the libraries it uses in `/usr/local/share/homestead/LICENSES.txt`.
