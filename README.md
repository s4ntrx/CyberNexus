# CyberNexus

Cyber café control system in C# / .NET 10. One admin laptop (the server) controls every client computer through a small agent that runs on each of them.

```
Admin laptop (Parrot OS)                     Client PC (Windows or Linux)
┌──────────────────────────────┐            ┌───────────────────────────┐
│ CyberNexus.Server            │  SignalR   │ CyberNexus.Agent          │
│  ASP.NET Core + SQLite       │◄──────────►│  locks, blocks, installs, │
│  dashboard at :5080          │            │  reports what is running  │
└──────────────────────────────┘            └───────────────────────────┘
```

| Project | Purpose |
|---|---|
| `src/CyberNexus.Server` | Dashboard, REST API, SignalR hubs, SQLite database, network discovery |
| `src/CyberNexus.Agent` | Background service installed on each client computer |
| `src/CyberNexus.Shared` | Command and message types used by both |

## Admin functions and where they live

| Function | How it works |
|---|---|
| Monitor clients | Agents send a heartbeat every 5 s: IP, OS, uptime, open window titles. Floor page shows status live. |
| Lock and unlock | Agent locks the OS session (`LockWorkStation`, `loginctl lock-sessions`) and re-locks every 3 s until the server unlocks it. |
| Start and end sessions | Start unlocks the machine. End records the payment and locks it again. |
| Track usage time | Every session stores start and end time. The Floor page shows a live timer. |
| Calculate payments | Billed per started minute at `Billing:RatePerHour`, with a minimum of `Billing:MinimumMinutes`. Rounded to whole shillings. |
| Restart or shut down | `shutdown` on the client. |
| Control internet | Windows: firewall rule blocking everything except the admin laptop. Linux: `iptables` chain with the same exception. |
| Install and update software | `winget` on Windows, `apt-get` or `dnf` on Linux. Package IDs are validated and passed as arguments, never through a shell. |
| Block websites and programs | Websites via the hosts file (managed block between marker lines). Programs are closed every 3 s by process name. |
| Find computers on the network | Ping sweep of your /24 subnet, then reads the Linux ARP table to get MAC addresses. |

## Database

SQLite file created on first run at `src/CyberNexus.Server/data/cybernexus.db`.

| Table | Stores |
|---|---|
| Computers | Name, MAC address, last IP and OS, lock and internet state |
| Customers | Name, phone |
| Sessions | Computer, customer, start, end, rate, billed minutes, amount |
| Payments | Session, amount, method (Cash, M-Pesa, Card), reference |
| Admins | Username and PBKDF2 password hash |
| BlockRules | Blocked websites and programs |

Open it with DB Browser for SQLite: `sudo apt install sqlitebrowser`, then File > Open Database > `data/cybernexus.db`. Close the app's write activity first, or open it read-only.

## Run the server (Parrot OS)

```bash
cd src/CyberNexus.Server
dotnet run
```

First run prints two things you need once:

1. The **admin password** for user `admin`. Change it under Admins.
2. The **agent token**. It is also saved in `data/agent-token.txt`.

Open `http://localhost:5080`. If `ufw` is active: `sudo ufw allow 5080/tcp`. Give the laptop a fixed IP (or DHCP reservation) so agents always find it.

## Add computers

1. On the client, find the MAC address: `ipconfig /all` (Windows) or `ip link` (Linux). Or use **Network > Scan network** on the dashboard and click **Add as computer**.
2. Floor > **Add computer** with a name and that MAC address. Only registered MAC addresses can connect.

## Install the agent on clients

Edit `src/CyberNexus.Agent/appsettings.json`: set `Token` to the token from the server. Leave `ServerUrl` empty to find the server automatically (see LAN discovery), or set it to `http://<admin-laptop-ip>:5080`. Then publish from the admin laptop:

```bash
dotnet publish src/CyberNexus.Agent -c Release -r win-x64   --self-contained -p:PublishSingleFile=true -o dist/agent-win
dotnet publish src/CyberNexus.Agent -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o dist/agent-linux
```

Copy the folder to the client.

**Windows.** The agent must run in the customer's own desktop session (to lock the screen) and elevated (to edit the hosts file and firewall). Create a Task Scheduler task: trigger *At log on*, run with highest privileges, action `CyberNexus.Agent.exe`. Use a passwordless Windows account for customers, so the lock screen is one click once you unlock them.

**Linux.** Run as root through systemd:

```ini
# /etc/systemd/system/cybernexus-agent.service
[Unit]
Description=CyberNexus agent
After=network-online.target
[Service]
ExecStart=/opt/cybernexus/CyberNexus.Agent
WorkingDirectory=/opt/cybernexus
Restart=always
[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now cybernexus-agent`

## LAN discovery

When the laptop's IP changes, agents find it again on their own.

- Server: listens on UDP 5081 and answers discovery requests with its HTTP port and host name.
- Agent: if `Agent:ServerUrl` is empty, or the connection fails `Discovery:FailuresBeforeDiscovery` times in a row (default 3), it broadcasts a request, waits 2 s, and connects to the sender's IP. If nothing answers it retries with backoff (5 s, 10 s, 20 s, up to 60 s).
- If `ServerUrl` is set and reachable, discovery is never used.
- The reply carries an HMAC of a fresh random nonce, keyed with the agent token. The token itself is never sent, and an agent ignores any reply that does not prove the sender knows it, so a rogue device never receives the token.

Settings (same keys in both `appsettings.json` files): `Discovery:Enabled`, `Discovery:UdpPort`, and on the agent `Discovery:FailuresBeforeDiscovery`.

Firewall on the admin laptop: `sudo ufw allow 5081/udp` (plus `sudo ufw allow 5080/tcp`). Broadcasts do not cross routers, VLANs or Wi-Fi with client isolation.

## Known limits (read before the demo)

- **The lock is the OS lock screen, not a kiosk overlay.** A technical customer with a Windows password-less account can still sign in during the 3 s between re-locks. For a hard lock, build a full-screen overlay (see extensions).
- **Website blocking is hosts-file based.** Browsers with DNS-over-HTTPS enabled can bypass it. Block this with a browser policy or a DNS filter.
- **Internet blocking is not supported on macOS** and installs are not supported there either.
- **Traffic is plain HTTP on the LAN.** The token and session cookie are visible to anyone sniffing the network. Put the server behind HTTPS before using it in a real café.
- **Network discovery** reads `/proc/net/arp`, so it only works when the server runs on Linux, and it only scans a /24.
- **Window titles are personal data.** Tell customers their screens are monitored, as the Kenya Data Protection Act expects.
- **Manual Unlock is unbilled.** It exists for staff use. Use Start session for customers.

## Recommended extensions

1. Full-screen kiosk lock window with customer login (Avalonia UI), so unlock is real and not tied to the OS account.
2. Prepaid vouchers and time packages, plus M-Pesa Daraja STK push so payment is confirmed automatically.
3. HTTPS with a local certificate, agent certificate pinning, and per-machine tokens.
4. Receipt printing and daily report export to CSV or PDF.
5. EF Core migrations instead of `EnsureCreated`, and automatic database backups.
6. Content filtering with a local DNS resolver instead of the hosts file.
7. Audit log of every admin action (who unlocked what, when).
8. Automatic idle timeout: warn and end a session when the customer leaves.

## Git

```bash
git init -b main
git add .
git commit -m "CyberNexus: cyber cafe admin system"
git remote add origin https://github.com/s4ntrx/CyberNexus.git
git push -u origin main
```
acabc289f55d92b02a9697603dd8c78c5cc5d5d0419437d2
