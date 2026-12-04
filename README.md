# honeywire

A one-way honeypot and intrusion tripwire for a Raspberry Pi on a home
network. It has fake ports on the LAN that nothing should ever touch, a fake
SSH and Telnet login for internet bots, and a watch on the real Pi. Any hit
goes to Discord within seconds. It records text only: no login ever
succeeds, and nothing an attacker sends is run, echoed or handed to another
program.

Node.js 22+ ES modules with no dependencies. The Pi runs Raspberry Pi OS or
Debian with systemd and ufw. Setup runs from a Windows PC with OpenSSH.

- **LAN tripwire.** Fake FTP (21), Telnet (23), SMB (445), Remote Desktop
  (3389), VNC (5900), web admin (8080), RTSP camera stream (554), MQTT
  (1883), MySQL (3306) and Redis (6379) ports that only the home network can
  reach.
  - Nothing on the LAN has a reason to connect to them, so any connection
    sends an alert.
  - Each one records the login tried (basic or digest web auth, MQTT user
    and password, Redis AUTH, MySQL user name) and refuses with a fixed
    reply.
  - **Private extra ports.** That list is public, so someone who has read
    it could steer clear of exactly those ports. `root.cmd` therefore opens
    three more on each Pi: two picked at random from common service ports
    and one random high port. They are kept in `/etc/honeypot/extra-ports.json`
    (root only) and handed to the sensor by systemd; neither the code nor the
    logs name them. `root.cmd -NewPorts` picks new ones.
- **Internet login trap.** The router forwards outside port 22 to the Pi's
  2222 (fake SSH) and outside port 23 to 2323 (fake Telnet).
  - It records the usernames and passwords that bots try, and the SSH client
    name, then refuses.
  - Just after midnight it posts a digest of the day, with each address's
    country.
- **Health warnings.** The sensor sends a heartbeat every 5 minutes. Discord
  gets a warning if:
  - the sensor goes silent for 15 minutes (with a note when it is back);
  - it had to drop lines;
  - lines on the pipe fail the checks (something else may be writing to
    it);
  - the internet trap had hits before but none for 24 hours (the router
    forward or the public address changed).
- **New-device alerts.** Every 5 minutes the collector sends a 1-byte UDP
  packet to port 9 of each address on the Pi's subnet. This makes every
  device answer an ARP request, and the collector then reads
  `/proc/net/arp` (no root needed).
  - For the first 24 hours it only learns the devices already there. After
    that, a MAC address never seen before gets one alert.
  - If the router's MAC address changes, Discord gets a warning: that is how
    someone impersonating the router (ARP spoofing) would look.
- **Canary logins.** `canary.cmd -Path <file>` plants a file that looks like
  a saved router login. Its password exists nowhere else, and it points at
  the fake web admin and FTP.
  - If anyone ever tries that login, Discord gets **CANARY TRIPPED** at
    once, with no cooldown and regardless of the ignore list.
  - There is no default location. Pick your own.
- **AbuseIPDB reports.** With a free API key set (`abuseipdb.cmd`), the
  collector bulk-reports the previous day's internet attackers once a day,
  under categories 18 Brute-Force plus 22 SSH or 23 IoT Targeted.
  - Only public addresses that hit the internet trap are reported, never LAN
    addresses.
  - The report comment holds only counts: no passwords, ports or local
    addresses.
- **Pi watch** (`watch/`). This watches the real Pi, not the honeypot.
  `root.cmd` runs it as **root** (`honeypot-watch` system unit, code in
  root-owned `/opt/honeypot`), so someone who gets your user's shell cannot
  stop it, read its settings, or fake its check-ins. Its settings, state and
  webhook copy are in root-only files. It is still boxed in: a read-only
  system, only the capabilities to read files and see which process owns a
  port, and it writes in your home folder only through a child process that
  runs as you. Until `root.cmd` has run, it runs as your user. Each
  check's first run records a baseline silently. It alerts on:
  - SSH logins from an address not in `trustedSsh`, and bursts of failed
    logins;
  - sudo use and wrong sudo passwords;
  - any new TCP port listening;
  - changes to files that grant access: SSH keys, sshd config, sudoers,
    cron and every user's crontab, systemd units, passwd/group/shadow, shell
    start-up files and `/etc/ld.so.preload`;
  - packages installed or upgraded, reboots needed, and kernel or firmware
    updates waiting;
  - under 5 GB of free disk;
  - the collector not updating;
  - a change of your public IP (checked hourly at `api.ipify.org`).
- **Automatic security updates.** `root.cmd` installs `unattended-upgrades`
  for Debian security and stable updates and a few third-party package
  repositories.
  - Kernel, firmware and bootloader packages are excluded, so a
    hand-installed kernel is never replaced behind your back. The Pi watch
    reports when those updates are waiting.
  - It never reboots on its own.
- **Watchdog.** If the collector or the Pi watch crash-loops and systemd
  gives up on it, `honeypot-notify@` posts that to Discord.
- **Honey files on the Pi.** The Pi watch creates fake secrets in the home
  folder that nothing you run ever opens: a fake SSH key, fake cloud keys
  and fake bot tokens. `inotifywait` watches them.
  - Any open, read, change or removal sends **HONEY FILE TRIPPED** to
    Discord, with who is logged in and the names of programs started in the
    last 2 minutes. This catches someone already inside the Pi who is
    looking for real secrets.
  - Only files the watch created itself are watched, so a real file of
    yours at one of those paths is left alone.
  - A removed file is put back after 30 seconds. Repeat alerts for one file
    are held back for 10 minutes.
  - Listing a folder (`ls`) does not trip them. Reading them does (`cat`,
    `grep -r ~`, a file manager preview).
  - The list is hidden. `inotifywait` reads it from a root-only file, so
    the process list shows no trap names, and the journal and `status.cmd`
    give only a count.
  - The default names are in this code, so **set your own** in
    `honeyFiles` (see Private settings).
- **The watch is watched.** The Pi watch checks in every minute. If it stops
  checking in for 10 minutes, the collector warns on Discord. The root Pi
  watch writes its check-in to `/run/honeypot-watch`, where only root can
  write, so it cannot be faked. The Pi watch in turn warns when the
  collector stops.
- **Log fingerprint.** Each daily digest ends with the SHA-256 of the
  previous day's whole log. Discord keeps that copy where the Pi cannot
  change it.
  - `node tools/verify-log.mjs` checks every recorded day against its
    fingerprint.
  - `node tools/verify-log.mjs 2026-12-04` prints one day's fingerprint, to
    compare with the digest by eye.
- **Weekly report.** Every Monday, just after the daily digest, it posts:
  - connections from Monday to Sunday, compared with the week before;
  - the busiest day;
  - the top usernames, passwords and countries;
  - SSH client names never seen before;
  - LAN hits.

  It is built from `data/history.json`, which keeps one small record per day
  for about two years. Long-term counts therefore survive after the 30-day
  logs are deleted.
- **Snooze.** `snooze.cmd` pauses LAN tripwire alerts for 60 minutes while
  you scan your own network. `-Minutes 15` sets another length (at most 24
  hours) and `-Off` ends it early.
  - Hits are still logged and counted.
  - Discord is told when a snooze starts and ends, so a snooze you did not
    set is visible.
  - Canary, health, honey file and Pi watch alerts are never snoozed.
- **Alert self-test.** `test-alert.cmd` checks every alert path:
  1. It posts a test message to Discord.
  2. It sends one fake login to the Pi's own FTP tripwire on 127.0.0.1 and
     checks the login went through the sensor, the pipe and the collector.
  3. It reports when the sensor and the Pi watch last checked in.
- **SSH lockdown** (`ssh-harden.cmd`, needs the sudo password). It changes
  the Pi's real SSH on port 22 to:
  - key logins only, no passwords;
  - only your user, and never root;
  - only from the home network;
  - 3 tries per connection.

  Before it changes anything, it checks that the PC can log in with its key.
  Afterwards, a fresh key login from the PC must get through within 90
  seconds, or the Pi undoes the change by itself. Open sessions are never
  closed. `ssh-harden.cmd -Undo` puts SSH back to the Pi's own settings.

## How a message travels

```
internet / LAN
     |  TCP, inbound only
     v
[ sensor ]  user hpsensor, sandboxed, no /home, cannot open connections
     |  signed text lines, write-only FIFO /run/honeypot/events
     v
[ collector ]  normal user, checks every line, logs, posts to Discord
     |
     v
data/events/YYYY-MM-DD.jsonl  +  Discord (LAN alerts, daily digest)
```

These layers stand between an attacker's keystrokes and anything that
matters:

1. **Fixed replies only.** The sensor sends canned text and never echoes,
   parses commands or runs anything. `test/safety.test.mjs` fails if the
   sensor code ever:
   - imports `child_process`, `vm` or `worker_threads`;
   - uses `eval`, `new Function` or dynamic `import()`;
   - opens a connection.
2. **Hard input limits.** Anything past a limit is counted, not stored.
   - At most 128 open connections, and 4 per address.
   - 4 KB read per connection.
   - 8 s (LAN) or 20 s (internet) per session.
   - 3 login attempts recorded per connection.
   - 20 events per address per minute.
3. **Text is made harmless at the edge.** Every byte outside printable ASCII
   becomes `\xNN` before it leaves the session. No control characters,
   terminal escapes, newlines or Unicode lookalikes reach the log or
   Discord. Usernames, passwords and client names are cut to 128
   characters, and raw bytes to 256.
4. **Sandboxed sensor.** It runs under systemd as the system user `hpsensor`
   with:
   - `ProtectHome=yes` (nothing in `/home` is visible to it) and
     `ProtectSystem=strict`;
   - no devices, no view of other processes, no new privileges;
   - only the `CAP_NET_BIND_SERVICE` capability, and binding only its own
     ports;
   - `connect()` blocked by seccomp, so it cannot reach the internet, the
     LAN or the Pi itself;
   - 160 MB of memory, 20% of one CPU core, nice 19.

   Its code is a root-owned copy in `/opt/honeypot`, so it cannot change
   itself.
5. **One-way pipe.** The sensor's only output is a FIFO whose permissions let
   `hpsensor` write but not read. The kernel enforces the direction, so
   nothing can flow back to the sensor. Writes never block: if the collector
   is down, the line is dropped and counted.
6. **Signed lines.** Each line carries an HMAC-SHA256 under a key in
   `/etc/honeypot/hmac.key`, which systemd hands to the sensor as a
   credential. Lines from anything else on the Pi fail the check.
7. **Strict checking on arrival.** The collector rejects lines that are:
   - too long or not printable ASCII;
   - wrongly signed or not JSON;
   - replayed (it checks sequence numbers);
   - not exactly the expected shape: known keys, services and roles only,
     valid IP addresses and port numbers, string length caps.

   Rejections are counted by reason in `data/status.json`.
8. **Safe Discord posts.**
   - Attacker text only ever appears inside inline code, with backticks
     replaced.
   - Every post sets `allowed_mentions` to nothing (no `@everyone`, no
     pings) and suppresses link previews.
   - LAN alerts are capped at one per address per 10 minutes, and 30 per
     hour.
9. **Firewall.** ufw lets only the home network range reach the tripwire
   ports, and lets the internet reach only 2222 and 2323, over IPv4 only.
   `install-root.sh` works the range out from the Pi's own address
   (`pi/lan-cidr.sh`; only private ranges are accepted). It reads both port
   lists from `lib/config.mjs` and replaces every earlier rule it added, so
   the firewall always matches what the sensor opens.

## Limits

- **Node.js or kernel bugs.** A bug in Node.js or in the Linux TCP stack
  that lets crafted traffic take over the sensor process is not prevented.
  The sandbox limits what such an attacker could do (no home folders, no
  outbound connections, no writes outside the FIFO), but only a separate
  device would isolate it completely.
- **Someone with your user's shell on the Pi** can stop or change the
  collector (LAN alerts, digests), which runs as your user. The root Pi
  watch then warns that the collector stopped, and its SSH login, sudo,
  honey file and file-change alerts keep working. That person cannot stop
  the root watch or read its settings. They can see listening ports
  (`ss -tln`), so the private extra ports protect against intruders
  elsewhere on the network, not ones already on the Pi.
- **Someone with root** can turn off everything. Only a check from outside
  the Pi (a dead-man switch) would notice that.
- **Root never runs code from your folder unchecked.** `root.cmd` and
  `ssh-harden.cmd` have the Pi copy the code into a root-only folder,
  compare it byte for byte with the PC's copy (SHA-256), and refuse to run
  if it differs. Someone who changed the code on the Pi cannot get it run as
  root.
- **The code is public.** Anyone can read what is watched. For that reason
  the trap locations (honey file names, canary files, extra ports) and your
  addresses are settings that stay on your own machines, never in this
  repository.

## Resource use

Measured on a Pi 5:

- The sensor uses about 52 MB of RAM, the collector about 54 MB and the Pi
  watch about 50 MB. CPU use is near zero when idle.
- Once a month the collector downloads the country table: about 4 MB
  gzipped, taking about 2 s, with a memory peak of about 200 MB for those
  seconds. That peak is why the collector has a 320 MB cap.
- Logs are capped at 20 MB a day and kept for 30 days. They are written in
  batches every 15 s, to spare the SD card. Each finished day is gzipped.

## Countries

The digest's countries come from DB-IP's free IP to Country Lite database,
licensed CC BY 4.0. As the licence requires, the digest credits it with "IP
Geolocation by DB-IP" and a link to https://db-ip.com. The file is fetched
once a month from `download.db-ip.com` and stored in `data/geo/`. Lookups
happen on the Pi, and no address is sent anywhere.

## Setup

From Windows, in `background\`:

1. Copy `pi.example.json` to `pi.json` and put your Pi's SSH login in it,
   for example `{"host": "you@192.168.x.y", "dir": "honeypot"}`. `pi.json`
   is git-ignored. The PC needs key login to the Pi.
2. Run `deploy-pi.cmd`. It copies the code to `~/honeypot` on the Pi, runs
   the tests there and starts the collector and the watch (systemd user
   units).
3. Run `discord.cmd` to set the Discord webhook. The input is hidden and is
   sent over SSH stdin.
4. Write your private settings (next section).
5. Run `root.cmd`. The Pi asks for its sudo password in that window. It
   first checks the code on the Pi matches this PC, then creates:
   - the `hpsensor` user and the key;
   - the FIFO and the `/opt/honeypot` copy;
   - the private extra ports;
   - the `honeypot-sensor` and `honeypot-watch` system units (the Pi
     watch moves from your user to root, and takes its settings, state and
     a copy of the webhook with it);
   - the ufw rules.

   Run it again after any change under `sensor/`, `lib/` or `watch/`
   (`deploy-pi.cmd` says when), and after changing the webhook.
6. On the router, forward TCP **22 to `<pi-address>:2222`** and TCP **23 to
   `<pi-address>:2323`**, and reserve the Pi's address in DHCP. Forward
   nothing else. Without this step the LAN tripwire still works, but the
   internet trap sees nothing.

Optional extras:

- `abuseipdb.cmd` sets an AbuseIPDB key.
- `canary.cmd -Path <file>` plants a canary file.
- `ssh-harden.cmd` locks the real SSH to keys.
- `test-alert.cmd` checks every alert path.
- `status.cmd` shows whether every part runs, the sensor's memory, today's
  counts and any rejected lines.
- `root.cmd -NewPorts` picks new private extra ports.
- `root.cmd -Uninstall` removes the sensor, the root Pi watch and its
  settings, the user, key, FIFO and firewall rules.

### Private settings

Use your own values: they are the part an attacker must not know.

Before the first `root.cmd`, create `~/honeypot/data/config.json` on the Pi
with mode 600:

```json
{ "ignoreLan": ["<address of a scanner you run>"],
  "watch": { "trustedSsh": ["<your PC's LAN address>"],
             "honeyFiles": ["<path>/<name>", "<path>/<name>", "<path>/<name>"] } }
```

`root.cmd` moves the `watch` part into `/etc/honeypot/watch.json` (root
only) and removes `honeyFiles` and `trustedSsh` from `data/config.json`.
After that, change them with `sudo nano /etc/honeypot/watch.json`. That
file holds the same keys without the `watch` wrapper.

- `watch.trustedSsh` lists the addresses that may log in over SSH without
  an alert. Other logins alert once per address per day. It is empty by
  default, so without it every login alerts.
- `watch.honeyFiles` lists honey files, relative to the home folder. Use
  names that look worth stealing. A name containing `id_`, `key` or ending
  in `.pem` gets a fake SSH key, one containing `credentials` gets fake
  cloud keys, and anything else gets fake bot tokens. `false` turns honey
  files off. The watch creates any that are missing.
- `ignoreLan` lists LAN addresses that should never alert, for example a
  network scanner you run on purpose. Canary logins still alert.
- Each of `lanAlerts`, `digest`, `weekly`, `health`, `devices`,
  `countries`, `abuseipdb`, and `watch.enabled`, `watch.sudo`,
  `watch.publicIp` turns one feature off when set to `false`.
- Changes are picked up within 30 seconds.

Phones and laptops that use a private, rotating MAC address can show up as
a "new device" when the address rotates. The alert says when an address
looks like a private one.

### Router checklist

Do these by hand, in the router's admin page. The Pi cannot see or change
these settings, and each one closes a door that the honeypot would only
notice after the fact.

- **UPnP off.** With UPnP on, any device or piece of malware on the LAN can
  open a port on the router to the internet without asking.
- **Remote (WAN) administration off**, so the router's own login page is not
  reachable from the internet.
- **A long, unique router admin password**, not the one on the sticker.
- **WPS off.** Its PIN can be brute-forced.
- **Firmware up to date.** Turn on automatic updates if the router has them.
- **Port forwards: only** the two above. Delete any other forward you do not
  recognise.
- **A DHCP reservation for the Pi**, so the forwards keep pointing at it.

## Commands

```bash
node --test                  # all tests
node tools/status.mjs        # on the Pi: collector status and today's counts
node tools/verify-log.mjs    # on the Pi: have any past logs changed since their digest?
node tools/snooze.mjs 60|off # on the Pi: what snooze.cmd runs
node tools/check-alerts.mjs  # on the Pi: what test-alert.cmd runs
```

## Files

```
sensor/     internet-facing listeners (runs from /opt/honeypot as hpsensor)
lib/        shared: ports and limits, text cleaning, telnet line reader, signed frames, Discord
collector/  reads the FIFO, checks lines, logs, alerts, daily digest, health, devices, countries,
            canaries, AbuseIPDB, history + weekly report + log fingerprint, snooze, watch check
watch/      Pi watch: logins, sudo, ports, access files, honey files, updates, disk, public IP
tools/      status, notify (watchdog post), add-canary, snooze, verify-log, check-alerts
pi/         systemd user units, install.sh (user part), install-root.sh (sudo part),
            ssh-harden.sh (sudo), lan-cidr.sh (home network range), root/ (root Pi watch units)
background/ Windows scripts: deploy-pi, root, discord, status, abuseipdb, canary, snooze,
            test-alert, ssh-harden; verified-sudo (checks the Pi's code before any sudo run)
docs/       attack-map.html, an interactive map of the attacks and defences
test/       node --test suites
data/       on the Pi only, never committed: events, status, secrets (webhook, keys, canaries),
            private config
/etc/honeypot, /var/lib/honeypot-watch   on the Pi, root only: signing key, extra ports,
            Pi watch settings, state and webhook copy
```

## Notes

- If every internet hit shows the router's own address, the router is
  rewriting the source address on forwarded traffic. Turn that off in the
  router if it can be turned off. Otherwise the digest's address counts mean
  nothing.
- The tripwire ports are IPv4 only. The Pi's public IPv6 address gets no new
  firewall rule.
- Nothing here stops, restarts or reads any other service on the Pi.

## Licence

MIT
