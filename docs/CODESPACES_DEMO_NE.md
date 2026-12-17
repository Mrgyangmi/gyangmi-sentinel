# GitHub Codespaces ma Gyangmi Sentinel chalaune (class demo)

Yo guide le Mac ma Docker nachalai, **browser bhitrai** GitHub ko computer (Codespace) ma pura
Sentinel chalaune tarika dekhaucha. Setup aafai huncha; tapai le click matra garnu parcha.

> Lab demo matra ho. Yo codespace ma real company ko data narakhnus.

## 1. Codespace banaune (pahilo patak)

1. Browser ma repo kholnus: https://github.com/Mrgyangmi/gyangmi-sentinel
2. Hariyo **Code** button thichnus, ani **Codespaces** tab ma janus.
3. **...** (tin thopla) → **New with options...** thichnus.
4. **Machine type** ma **2-core (8 GB RAM)** wa thulo chhannus. Sano (4 GB) ma Elasticsearch chaldaina.
5. **Create codespace** thichnus.

Pahilo patak **10-15 minute** jati lagcha (sabai container build hunchha). Talako **Terminal** ma
log dekhincha. Sakiyepachhi yesto dekhincha:

```
 Gyangmi Sentinel is running.
   Organization: demo
   Email:        admin@demo.gyangmi.example.com
   Password:     Demo!Sentinel-2026
```

Terminal ma log dekhiena bhane `Ctrl + Shift + P` → **Codespaces: View Creation Log** herna saknuhuncha.

## 2. Sentinel kholne

1. VS Code (browser) ko tala **PORTS** tab ma janus.
2. **8080 (Sentinel web UI)** ko line ma **globe (🌐) icon** thichnus. Naya tab ma login page khulcha.
3. Login:
   - Organization: `demo`
   - Email: `admin@demo.gyangmi.example.com`
   - Password: `Demo!Sentinel-2026`

Port **Private** nai rakhnus (default). Tyo URL tapai ko GitHub login bina aru le kholna sakdaina.
Class ko projector ma tapai aafai ko browser bata dekhaunus.

## 3. Demo ko lagi sample data (optional)

Dashboard ma event dekhauna, [MAC_TEST_GUIDE_NE.md](MAC_TEST_GUIDE_NE.md) ko sample log
(`ship --synthetic`) step haru Codespace ko Terminal mai chalauna milcha. Farak yati matra:
`--org` ma `demo` ra mathi ko email/password prayog garnus.

## 4. Class sakepachhi: STOP garnus (jaruri)

Free account ma mahina ko **120 core-hour** matra free huncha. 2-core machine = **60 ghanta**.
Chaliraheko codespace le ghanta khaairahancha, tesaile:

- https://github.com/codespaces kholnus → aafno codespace ko **...** → **Stop codespace**.
- 30 minute kehi nagare GitHub aafai stop garcha, tara aafai stop garnu ramro.

## 5. Arko class ma pheri chalaune

https://github.com/codespaces ma gayera tyo codespace thichnus (**Resume**). Stack aafai pheri
start huncha (1-2 minute), data pani rahancha. Ani step 2 jastai PORTS → 8080 → globe.

Codespace **Delete** garyo bhane data harauncha; arko patak pheri step 1 bata suru huncha.

## Samasya aayo bhane

| Samasya | Upaya |
|---|---|
| Port 8080 PORTS tab ma chaina | Terminal ma: `bash .devcontainer/post-start.sh` |
| Login fail | Terminal ma: `docker compose ps` — sabai `healthy` cha ki check |
| ATT&CK page khali | Terminal ma: `docker compose exec backend python -m app.cli attack-import` |
| Elasticsearch restart bhairahancha | Machine 8 GB bhanda sano cha; naya codespace 2-core (8 GB) le banaunus |
| Sabai pheri suru garne | `docker compose down -v && rm .env && bash .devcontainer/post-create.sh` |
