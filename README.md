# Task 2: Phishing Email & Header Analysis

## Objectives
* Inspect a suspicious email sample (`samples/bitcoin_knots_phishing.eml`) to determine whether it is legitimate or a phishing attempt.
* Trace the full delivery path and relay hops through the raw email headers.
* Verify SPF, DKIM, and DMARC authentication results at delivery versus post-campaign DNS records.

---

## Summary
This sample is a brand-impersonation phishing email pretending to come from **Bitcoin Knots** (`bitknots.org`). Rather than spoofing the official domain directly, the attacker registered a lookalike domain (`bitknotsnewsletter.blog`) to push a trojanized desktop client hosted at `hxxps://bit.knotsdesktop.org`.

---

## Indicators of Compromise (IOCs)

| Indicator | Observed Value (Defanged) | Findings |
| :--- | :--- | :--- |
| **From** | `Bitcoin Knots <signal@bitknotsnewsletter.blog>` | Lookalike domain impersonating `bitknots.org` |
| **Return-Path** | `signal@bitknotsnewsletter.blog` | Matches the sender's lookalike domain |
| **Subject** | `Update From Bitcoin Core to Knots` | Fake software migration lure targeting Bitcoin Core users |
| **Originating IP** | `139.28.37.250` | Client IP authenticated to `smtp.hostinger.com` |
| **Relay IPs** | `148.222.54.37` -> `23.83.212.49` | Routed from Hostinger outbound mail through MailChannels |
| **Payload URL** | `hxxps://bit.knotsdesktop.org` | Malicious download site for a fake desktop wallet/node client |
| **Spam Headers** | `X-MC-Relay: Junk` / `SCL: 5` | Flagged as junk by both MailChannels and Microsoft EOP |

---

## Header & Authentication Analysis

* **The Routing Path used:**
  1. Originated from `139.28.37.250` via authenticated SMTP (`ESMTPSA`) to `smtp.hostinger.com`.
  2. Relayed through Hostinger (`148.222.54.37`) into MailChannels (`relay.mailchannels.net`).
  3. Delivered from `donkey.elm.relay.mailchannels.net` (`23.83.212.49`) to Microsoft Exchange Online Protection (`BL6PEPF0001AB56.mail.protection.outlook.com`), which routed it to the Junk folder.

* **SPF, DKIM & DMARC Checks:**
  * **At Delivery:** `SPF`, `DKIM` (selector `hostingermail1`), and `DMARC` (`p=none`) all passed because the attacker owned `bitknotsnewsletter.blog` and authenticated their own mail server through Hostinger.
  * **Post-Campaign DNS Check (MXToolbox):** A later lookup showed the DMARC record had been removed and the `hostingermail1` DKIM key no longer validated—typical once phishing infrastructure is abandoned or taken down.

---

## Social Engineering Red Flags
* **Trojanized Software Lure:** Luring the Bitcoin Core users to migrate to a "Knots Desktop Client" with *"no data loss"* and *"Cloud-Enhanced RPC Management"*—a pretext designed to harvest RPC credentials or wallet data.
* **High-Value Target Focus:** Explicitly calls out **Ledger**, **Tangem**, and multisig setups to target users holding significant crypto assets.
* **Template Artifacts:** Opens with a generic `"Hi,"` despite claiming the recipient is a *"verified lead,"* and leaves an unlinked `[unsubscribe here]` placeholder in the footer.

---

## Evidence Screenshots

### Delivery & Authentication Summary
![Delivery Summary](screenshots/01_delivery_summary.png)

### Email Relay Hops
![Relay Hops](screenshots/02_relay_hops.png)

### Post-Campaign DKIM & DMARC Check
![DKIM and DNS Check](screenshots/03_dkim_dns_check.png)

---

## Mitigation Recommendations
1. **Block IOCs:** Block `bitknotsnewsletter.blog`, `bit.knotsdesktop.org`, and `139.28.]37.250` at the email gateway and DNS/firewall layers.
2. **Enforce Strict DMARC:** Publish `p=reject` policies on legitimate domains and monitor newly registered lookalike domains.
3. **Verify Software Manually:** Never download node or wallet updates from email links; verify release hashes and PGP signatures directly from official repositories.
4. **Official website:** Always refer to the official website for downloading the softwares and latest information.
