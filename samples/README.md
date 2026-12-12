# Synthetic sample logs

**Every file in this folder is synthetic test data.** No line comes from a real system.
IP addresses use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
and private lab ranges. Host and user names are invented.

| File | Source type | Contents |
|---|---|---|
| `linux_auth.log` | `linux_auth` | SSH success/failure, invalid users, sudo, user and group changes |
| `linux_syslog.log` | `linux_syslog` | systemd and kernel messages |
| `windows_security.ndjson` | `windows_security` | Event IDs 4624, 4625, 4672, 4688, 4720, 4732, 1102 |
| `app.ndjson` | `json_app` | JSON application logs (login success/failure, HTTP errors) |
| `firewall.log` | `firewall` | UFW / iptables block and allow lines |
| `postgresql.log` | `postgresql` | Authentication failures and connections |
| `zeek.log` | `zeek` | Zeek JSON logs: conn, dns (including NXDOMAIN), http, ssl and a port-scan notice |
| `suricata_eve.log` | `suricata` | Suricata EVE JSON: three alerts from invented `GYANGMI LAB` test signatures (severity 1, 2, 3), dns, http, tls, flow |

Domains use reserved names (`example.com`, `example.net`, `example.org`, `.invalid`). The
Suricata signatures are invented for the lab (SIDs 9000001–9000003); they are not real rules.

Send them with the shipper (marks every event `labels.synthetic=true`):

```bash
python -m app.cli ship --synthetic ../samples/linux_auth.log   # prompts for the source key (hidden)
# or: SENTINEL_SOURCE_KEY=... python -m app.cli ship --synthetic ../samples/linux_auth.log
```
