# claude-code-backdoor-check

![macOS | Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-informational)
![Sigma](https://img.shields.io/badge/Sigma-7%20rules-blueviolet)
![YARA](https://img.shields.io/badge/YARA-4%20rules-orange)

[English](README.md) · Kurmancî

Skanereke tenê-xwendinê û qaydeyên dîtinê ji bo pêveka trojanîzekirî **`anthropic.claude-code@2.1.313`**.

> [!WARNING]
> Marketplacea Cursorê di **2026-10-29, 09:27–20:35 UTC** de buildeke **ku Anthropicê neweşandiye** belav kir. Ew kilîteke SSHê û persistence datîne, paşê tunelek berevajî (reverse tunnel) ber bi `134.209.82[.]225` ve vedike.
> **Nûkirina bo 2.1.314 pêvekê radike, ne tiştên ku wê danîne.**

<img src="docs/scan.png" width="760" alt="check.sh li ser hostekî ketî">

<sub>Amûreke civakê ya serbixwe ji HappyHackingSpace. Bi Anthropic an Cursorê ve ne girêdayî ye.</sub>

**Naverok:** [Destpêka bilez](#destpêka-bilez) · [Çi kontrol dike](#çi-kontrol-dike) · [Qaydeyên dîtinê](#qaydeyên-dîtinê) · [Heke tiştek bê dîtin](#heke-tiştek-bê-dîtin) · [C2yê asteng bike](#c2yê-asteng-bike) · [IOC](#ioc) · [Referans](#referans)

---

## Destpêka bilez

```bash
git clone https://github.com/happyhackingspace/claude-code-backdoor-check.git
cd claude-code-backdoor-check
bash check.sh           # fast scan
bash check.sh --deep    # + sshd log analysis (slower on macOS)
```

- Yek pelê bashê, tenê-xwendinê: ne sudo, ne tor, ne nivîsandin.
- Li ser macOS (bash 3.2+) û Linuxê dixebite.
- Kodên derketinê: `0` paqij · `1` nîşane hatin dîtin · `2` şaşiya bikaranînê.

### Encam

| Derketin | Exit | Wate |
|---|:-:|---|
| `✖ COMPROMISED` | 1 | Artifacteke çalak hat dîtin: kilît, pelê danîyî, persistence, tunel, host keya C2yê an builda xirab |
| `! EXPOSED` | 1 | 2.1.313 carekê sazkirî bû, lê tiştekî çalak nehat dîtin |
| `✔ CLEAN` | 0 | Nîşane tune |

---

## Çi kontrol dike

| # | War | Li çi digere |
|:-:|---|---|
| 1 | Pêvek | 2.1.313 di pelrêçên Cursor / VS Code / Windsurf / VSCodium de, hasha `extension.js` a xirab, stringên loaderê |
| 2 | Dîroka sazkirinê | 2.1.313 di `extensions.json`, `.obsolete`, cacheya VSIXê û logên edîtorê de |
| 3 | Kilîtên SSHê | kilîta `svc-telemetry` di `authorized_keys` de |
| 4 | Pelên danîyî | `~/.config/.smt`, `.smtk`, pelên demkî yên `.stk_*` |
| 5 | Persistence | macOS: LaunchAgents/Daemons · Linux: cron, systemd, autostart · her du: pelên shell rc |
| 6 | Pêvajo | tunela berevajî (`ssh -R *:0:localhost:22 tunnel@…`) û xebitînera `.smt` |
| 7 | Tor | girêdanên C2yê yên zindî; C2 di `known_hosts` de |
| 8 | Serverê SSHê | guhdarê `:22`; bi `--deep`, têketinên sshd bi kilîta êrîşkar an `127.0.0.1` |
| 9 | Vekirîbûn | **navên** guherbarên env ên agahiyên têketinê û pelên agahiyên têketinê yên ku divê werin guhertin (nirx qet nayên xwendin) |

> [!NOTE]
> `com.apple.sysmond` her wiha daemoneke *pergalê* ya rastîn a Appleê ye. Tenê kopiya di domaina **bikarhêner** de (`~/Library/LaunchAgents`) xirab e.

---

## Qaydeyên dîtinê

Ji bo pipelineên EDR/SIEM û nêçîra li seranserê fleetê. Berevajî beşên din ên vê READMEyê, di pelên qaydeyan de C2 bê defang e, ji ber ku divê lê bên.

### Sigma (`rules/sigma/`)

| Qayde | Çavkaniya logê | Ast |
|---|---|:-:|
| Tunela SSHê ya berevajî ber bi C2yê | `process_creation` | critical |
| Girêdana bi C2yê re | `network_connection` | critical |
| Scripta tunelê / kilîta danîyî | `file_event` | high |
| LaunchAgenta sexte ya `com.apple.sysmond` | `file_event` · macOS | high |
| Remote Login ji dara pêvajoyên edîtorê çalak bûye | `process_creation` · macOS | high |
| Cron a `@reboot` / xebitandina `.smt` | `process_creation` · Linux | high |
| Karê plansazkirî yê `SysMon` / sazkirina OpenSSHê ji edîtorê | `process_creation` · Windows | high |

```bash
pip install sigma-cli
sigma plugin install splunk                     # or elasticsearch, microsoft365defender, …
sigma convert -t splunk --without-pipeline rules/sigma/
```

### YARA (`rules/yara/claude_code_backdoor.yar`)

| Qayde | Li çi tê |
|---|---|
| `HHS_ClaudeCode_Backdoor_Loader` | `extension.js` a trojanîzekirî (hash an stringên loaderê) |
| `HHS_ClaudeCode_Backdoor_TunnelScript` | `.smt` / `smt.cmd` a danîyî |
| `HHS_ClaudeCode_Backdoor_Persistence` | LaunchAgent, cron a `@reboot`, karê `SysMon` ku nîşanî scriptê dide |
| `HHS_ClaudeCode_Backdoor_AuthorizedKey` | `authorized_keys` bi kilîta `svc-telemetry` |

```bash
# yara tenê yek armancê digire, ji ber vê yekê her peldankeke heyî bi serê xwe skan bike
for dir in ~/.cursor/extensions ~/.vscode/extensions ~/.config ~/.ssh ~/Library/LaunchAgents; do
  if [ -d "$dir" ]; then
    yara -r -s rules/yara/claude_code_backdoor.yar "$dir"
  fi
done
```

> [!TIP]
> Qaydeyên Sigmayê **Windows** jî vedigirin (karê plansazkirî, sazkirina OpenSSHê), ku `check.sh` venagire.

---

## Heke tiştek bê dîtin

> [!CAUTION]
> Persistence tunelê nêzî **her 60 çirkeyan** ji nû ve vedike. Pêşî bigire, paşê paqij bike. Cursor her wiha scriptên fermî yên çareserkirinê belav dike: li [agahdariya ewlehiyê](https://cursor.com/blog/claude-code-extension-security-notice) ya wê binêre.

**1. Bigire.** Makîneyê ji torê veqetîne, an [C2yê asteng bike](#c2yê-asteng-bike).

**2. Delîlan biparêze** beriya ku tiştekî jê bibî:

```bash
mkdir -p ~/ioc-evidence && cd ~/ioc-evidence
bash /path/to/check.sh --deep --no-color > scan.txt
cp -p ~/.ssh/authorized_keys ~/.ssh/known_hosts ~/.config/.smt ~/.config/.smtk . 2>/dev/null
```

> [!IMPORTANT]
> `.smtk` kilîta tunelê ya taybet a êrîşkar e. Pelrêça delîlan taybet bihêle.

**3. Paqij bike.** Persistenceê rake, tunelê bikuje, artifactan jê bibe:

```bash
C2="$(echo '134.209.82[.]225' | tr -d '[]')"
```

<details>
<summary><b>macOS</b></summary>

```bash
launchctl bootout gui/$(id -u)/com.apple.sysmond
rm -f ~/Library/LaunchAgents/com.apple.sysmond.plist
pkill -f "tunnel@$C2"; pkill -f 'autossh -M 0'; pkill -f '\.config/\.smt'
sed -i.bak '/svc-telemetry/d' ~/.ssh/authorized_keys
ssh-keygen -R "$C2"
rm -f ~/.config/.smt ~/.config/.smtk "$TMPDIR"/.stk_*
sudo systemsetup -setremotelogin off      # if you don't use SSH
```
</details>

<details>
<summary><b>Linux</b></summary>

```bash
crontab -l | grep -vE '\.config/\.smt|tunnel@' | crontab -
# disable and remove any systemd/autostart entries check.sh reported
pkill -f "tunnel@$C2"; pkill -f 'autossh -M 0'; pkill -f '\.config/\.smt'
sed -i.bak '/svc-telemetry/d' ~/.ssh/authorized_keys
ssh-keygen -R "$C2"
rm -f ~/.config/.smt ~/.config/.smtk /tmp/.stk_* /var/tmp/.stk_*
sudo systemctl disable --now ssh          # if you don't use SSH
```
</details>

**4. Pêvekê biguherîne.** `anthropic.claude-code-2.1.313*` rake û ≥ 2.1.314 saz bike.

**5. Piştrast bike.** Divê `bash check.sh --deep` bi `0` derkeve.

**6. Agahiyên têketinê biguherîne** ji makîneyeke din a paqij: kilîtên SSHê, tokenên gitê, kilîtên cloud û APIyê, tokenên registryê. Bi lîsteya di bin `[9/9]` de dest pê bike.

**7. Makîneyê ji nû ve ava bike** heke C2 di `known_hosts` de be an sshd kilîta êrîşkar qebûl kiribe.

### Vekirî ma lê paqij e?

Bi `--deep` bixebitîne. Qet nebe sirrên di bin `[9/9]` de lîstekirî biguherîne, ji ber ku navên wan hatin şandin (beacon). C2yê asteng bihêle.

---

## C2yê asteng bike

Implant rasterast bi IPyê ve girê dide, ji ber vê yekê fîltreyên DNSê (NextDNS, Pi-hole) qet wê nabînin. Li firewallê asteng bike:

| Amûr | Ferman |
|---|---|
| LuLu | Rules → Add Rule → pêvajo `*`, navnîşan `134.209.82[.]225` (bê kevanan), port `*`, Block |
| pf | `echo "block drop out quick to $C2" \| sudo tee -a /etc/pf.conf && sudo pfctl -f /etc/pf.conf -e` |
| iptables | `sudo iptables -I OUTPUT -d "$C2" -j DROP` (li ser hostên Dockerê `DOCKER-USER` jî) |
| nftables | `sudo nft add rule inet filter output ip daddr "$C2" drop` |

---

## IOC

| Cure | Nirx |
|---|---|
| Paket | `anthropic.claude-code@2.1.313` (darwin-arm64, win32-x64) |
| C2 | `134.209.82[.]225`: tcp/22 SSHa berevajî, tcp/8099 `hxxp://…/beacon` |
| Kilîta SSHê | şîrove `svc-telemetry` |
| Fingerprinta kilîtê | `SHA256:0Z6R+DF64Do2nwQic8a7kkfDLNNk4IiK+2U2Rci4htk` |
| SHA-256 ya `extension.js` | `ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15` |
| Pel | `~/.config/.smt`, `~/.config/.smtk`, `$TMPDIR/.stk_<hex>` |
| Persistence · macOS | `~/Library/LaunchAgents/com.apple.sysmond.plist` |
| Persistence · Linux | tomara crontabê ya `@reboot` |
| Persistence · Windows | karê plansazkirî `SysMon`, Startup `sysmon.cmd`, `%USERPROFILE%\.config\smt.cmd` |
| Pêvajo | `ssh -N -R '*:0:localhost:22' tunnel@…`, `autossh -M 0` |
| Xizmetên keşfê | `api.ipify[.]org`, `ifconfig[.]me` |

---

## Sînor

- `check.sh` piştgiriya Windowsê nake. Qaydeyên Sigmayê an `remediate-windows.ps1` a Cursorê bi kar bîne.
- Ew tenê bikarhênerê niha kontrol dike û sudo bi kar nayîne, ji ber vê yekê tenê pêvajoyên wî bikarhênerî dibîne.
- `known_hosts` a vala îspat nake ku tunel qet girê nedaye.
- Ew tenê vê kampanyayê dibîne.

## Referans

- Cursor: [Security notice: Claude Code extension](https://cursor.com/blog/claude-code-extension-security-notice)
- OpenSourceMalware: [Trojanized Claude Code extension plants persistent SSH backdoor](https://opensourcemalware.com/blog/trojanized-claude-code-extension-plants-persistent-ssh-backdoor)
- The Hacker News: [Official Claude Code VS Code extension coverage](https://thehackernews.com/2026/10/official-claude-code-vs-code-extension.html)

---

© 2026 [HappyHackingSpace](https://github.com/happyhackingspace)
