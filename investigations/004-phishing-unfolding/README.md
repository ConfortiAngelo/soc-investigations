# [004] Phishing and process alert triage (partial queue)
Platform: TryHackMe SOC Simulator (scenario: Phishing Unfolding) · Date: 2026-12-02 · Difficulty: Medium
Verdict: 4 true positives · 3 false positives · Escalated: Yes (4 of 7)
Status: **in progress** · 7 of 36 alerts documented (1000-1005 and 1007). Alert 1006 is not included. The rest will be added as I work through them.
Data: simulated training environment. No real organization or user data involved.

## TL;DR
Seven low-severity alerts: 4 suspicious emails and 3 Windows parent-child process alerts.
The key one is **1005**: an email to the CEO with a ZIP that hides a malicious shortcut, `invioce.pdf.lnk`, disguised as a PDF invoice. The other three emails are scam or spam, and internal accounts also **sent** messages to the same external domains.
I classified the 4 emails as true positives for escalation to L2, and the 3 process alerts as false positives.

## 1. Alert
All alerts have an initial severity of Low. Times are the Splunk event times.

| ID | Rule | What it was | Verdict | Escalated | Confidence | Key evidence |
|---|---|---|---|---|---|---|
| 1000 | Suspicious email from external domain | Inheritance scam to the support mailbox | True positive | Yes | Medium | The email asks for banking details; the support mailbox sent an email to the same domain 4 min 19 s later |
| 1001 | Suspicious Parent Child Relationship | `services.exe` → `TrustedInstaller.exe` on win-3459 | False positive | No | Medium | Expected path and parent; one process creation event and nothing else for that PID |
| 1002 | Suspicious Parent Child Relationship | `svchost.exe` → `taskhostw.exe KEYROAMING` on win-3451 | False positive | No | Medium | Same process, parent and arguments 3 times; no child processes or network connections in the host timeline |
| 1003 | Suspicious email from external domain | Spam from `fashionindustrytrends[.]xyz` to y.zubair | True positive | Yes | Low | Several senders on one domain; outbound email from s.prince to that domain |
| 1004 | Suspicious email from external domain | Same domain, to k.flores | True positive | Yes (with 1003) | Low | 3 inbound and 2 outbound emails with the same domain |
| 1005 | Suspicious Attachment found in email | Fake overdue invoice with a ZIP, to the CEO | True positive | Yes | **High** | `invioce.pdf.lnk`, found inside the ZIP, is Malicious in TryDetectThis |
| 1007 | Suspicious Parent Child Relationship | Second `taskhostw.exe KEYROAMING` on win-3451 | False positive | No | Medium | Same pattern as 1002; nothing in the host timeline ties it to malicious activity |

**Common patterns:** the email alerts use unusual top-level domains (`.me`, `.xyz`) and an offer or a threat that pushes the user to act. The process alerts share one generic rule that fired on Windows processes with their usual parents.

> **How the verdicts were set.** They come from a review of my notes and screenshots after the session. They are not the simulator's score. The review assigned a verdict to 1007, which my notes had left open, and settled the escalation of 1000, where my notes contradicted themselves.

Sections 2 to 9 focus on **1005**, with the email group (**1000, 1003, 1004**) and the process group (**1001, 1002, 1007**) in less detail.

## 2. Hypothesis
| Alerts | Benign | Malicious | What separates them |
|---|---|---|---|
| 1005 | A real overdue invoice | Phishing with a malicious attachment | What is inside the ZIP |
| 1000, 1003, 1004 | Unwanted marketing | A scam campaign, or misuse of internal accounts | What the email asks for, who else received it, and any traffic back to the domain |
| 1001, 1002, 1007 | Normal Windows activity | Masquerading: a binary that uses a legitimate Windows name | Path, parent, child processes and network connections |

## 3. Environment and data sources
- **Company:** TryHatMe, a fictional online hat store. The company information lists users and hosts, but no IP addresses.
- **SIEM:** Splunk. The sources I used were `email` and `sysmon`. I did not confirm whether firewall or proxy logs exist.
- **Threat intelligence:** TryDetectThis, the simulator's simulated VirusTotal (URL/IP and file analysis).
- **Analyst VM:** used to open the attachment away from the user's host.

**Affected entities** (only the ones involved in the case):

| User | Department | Host | Alerts |
|---|---|---|---|
| Michael Ascot | CEO | win-3450 | 1005, recipient |
| Yani Zubair | IT | win-3449 | 1003, recipient |
| Kyra Flores | Sales | win-3453 | 1004, recipient |
| Armaan Terry | Sales | win-3458 | Recipient of the 1003/1004 campaign |
| Safa Prince | Sales | win-3456 | Outbound email to the campaign domain |
| Ashwin Johnston | Sales | win-3455 | Outbound email to the campaign domain |
| Support mailbox | Not in the directory | – | 1000, recipient and sender |
| Michelle Smith | Legal | win-3459 | 1001 |
| Miguel O'Donnell | Sales | win-3451 | 1002, 1007 |

## 4. Investigation

### Deep dive: 1005, malicious shortcut disguised as a PDF invoice
**Alert:** inbound email at 20:55:18 from `john[@]hatmakereurope[.]xyz` to Michael Ascot, subject "FINAL NOTICE: Overdue Payment - Account Suspension Imminent", attachment `ImportantInvoice-Febrary.zip`. It threatens legal action within 24 hours and tells the user to open the attachment.

**1. Sender domain.** TryDetectThis on `hatmakereurope[.]xyz`: CLEAN. A clean domain does not clear the attachment, so I continued.

**2. Who else received it?**
```spl
index=* "hatmakereurope.xyz"
```
1 event found in the 6-hour window: this email. No other recipients showed up.

**3. The ZIP.** TryDetectThis file analysis: **Clean**.

![TryDetectThis: ZIP clean](img/004-1005-tdt-zip-clean.png)
![TryDetectThis: ZIP hashes](img/004-1005-tdt-zip-hashes.png)

**4. The file inside the ZIP.** It is not a PDF. It is `invioce.pdf.lnk`, a 243-byte Windows shortcut with a double extension. TryDetectThis: **Malicious**.

![TryDetectThis: LNK malicious](img/004-1005-tdt-lnk-malicious.png)

**Not checked:** the activity on win-3450 after the email arrived, and the command inside the shortcut. My evidence does not show whether the user opened the file.

### Email group: 1000, 1003, 1004
**1000.** Inbound email at 14:28:44 from `eileen[@]trendymillineryco[.]me` to the support mailbox. It promises an inheritance and asks for banking details. TryDetectThis on the domain: CLEAN.
```spl
index=*"trendymillineryco.me"
```
2 events: the alert email, and an **outbound** email at 14:33:03 from the support mailbox to `lucie[@]trendymillineryco[.]me`. It goes to a different address with an unrelated subject, so it does not look like a reply.

![Splunk: outbound email from the support mailbox](img/004-1000-splunk-outbound-event.png)
*Cropped to leave out the email body.*

**1003 and 1004.** Two inbound emails from `fashionindustrytrends[.]xyz`: one from `leonard` to Yani Zubair (20:50:16) and one from `osman` to Kyra Flores (20:53:13). Neither has an attachment or a link. TryDetectThis on the domain: CLEAN.
```spl
index=* "fashionindustrytrends.xyz" | stats count by direction, sender, recipient
```
5 events: 3 inbound emails to three employees, and 2 **outbound** emails from Safa Prince and Ashwin Johnston.

![Splunk: senders and recipients for the domain](img/004-1004-splunk-senders-recipients.png)

Both outbound emails have scam-style subjects. The one from Safa Prince (20:49:45) was sent 31 seconds **before** the first inbound email found, so it is not a reply to the campaign.

### Process group: 1001, 1002, 1007
**1001, win-3459.** `services.exe` (PID 3506) created `C:\Windows\servicing\TrustedInstaller.exe` (PID 3577).
```spl
index=* datasource=sysmon host.name=win-3459 process.name="TrustedInstaller.exe"
| table _time process.pid process.parent.pid process.command_line
index=* datasource=sysmon host.name=win-3459 process.pid=3577
| stats count by event.code
```
One instance, with only event code 1 (process creation). A search for the creation of the parent (PID 3506) returned 0 events.

![Splunk: TrustedInstaller process](img/004-1001-splunk-process-table.png)
![Splunk: only event code 1](img/004-1001-splunk-event-codes.png)

**1002, win-3451.** `svchost.exe` created `taskhostw.exe KEYROAMING`. The process appears 3 times with the same parent name and arguments.
```spl
index=* datasource=sysmon host.name="win-3451" process.name="taskhostw.exe"
| table _time process.pid process.parent.name process.command_line
```
![Splunk: three identical taskhostw events](img/004-1002-splunk-taskhostw-table.png)

My search with `process.parent.pid=3653` returned 0 events, but the alert event itself has that parent PID, so I discarded that result. It was also the wrong question: the children of `taskhostw.exe` would have `process.parent.pid=3585`, which I did not search. The host timeline below covers that gap.

**1007, win-3451.** The same process again (PID 3945), so I reviewed everything logged on the host:
```spl
index=* host.name="win-3451" | table _time, event.code, process.parent.name, process.name, process.command_line | sort _time
```
![Splunk: timeline of win-3451](img/004-1007-splunk-host-timeline.png)

10 events. None has `taskhostw.exe` as a parent and none is a network connection (event code 3). I opened one of the three DNS queries: `OUTLOOK.EXE` resolving `mailsrv-01[.]tryhatme[.]com`, the company's own domain, to a private IP.

![Splunk: DNS query from Outlook](img/004-1007-splunk-dns-event.png)

**Not checked:** the other two DNS queries and the registry events from `spoolsv.exe` (event codes 12 and 13).

## 5. Findings and verdict
**1005: true positive, high confidence.** The attachment hides a malicious shortcut behind a double extension, and the email pressures the CEO to open it. **Impact: unknown.** Delivery is confirmed; execution is neither confirmed nor ruled out.

**1000: true positive, medium confidence.** An unsolicited email that asks for banking details is a scam, even with a clean domain. The outbound email to the same domain needs an explanation.

**1003 and 1004: true positives, low confidence.** On their own, the inbound emails are spam with no link, attachment or credential request. What makes them worth escalating is the outbound email from two internal accounts. It could mean misuse or compromise, but I have no authentication or mailbox logs to support either.

**1001: false positive, medium confidence.** The path and the parent are the expected ones for this Windows service, and the PID has no other activity. The event has no hash, signature or user, so I cannot prove the binary is genuine.

**1002 and 1007: false positives, medium confidence.** `svchost.exe` launching `taskhostw.exe` is normal for scheduled tasks, and the host timeline shows no child processes or connections. The command line has no full path and the event has no hash, so masquerading is unlikely, not impossible.

**Timeline** (2026-12-02). I ran the scenario twice, and the simulator replays the same events with shifted times (+6:16:25). Do not compare times across runs.

| Run | Time | Event | Alert |
|---|---|---|---|
| 1 | 14:28:44 | Inheritance scam to the support mailbox | 1000 |
| 1 | 14:31:08 | `TrustedInstaller.exe` on win-3459 | 1001 |
| 1 | 14:33:03 | Support mailbox sends an email to the scam domain | – |
| 1 | 14:33:32 | `taskhostw.exe` on win-3451 | 1002 |
| 2 | 20:49:45 | Safa Prince sends an email to the campaign domain | – |
| 2 | 20:50:16 | Campaign email to Yani Zubair | 1003 |
| 2 | 20:53:13 | Campaign email to Kyra Flores | 1004 |
| 2 | 20:53:43 | Ashwin Johnston sends an email to the campaign domain | – |
| 2 | 20:55:18 | Fake invoice with the ZIP to the CEO | 1005 |
| 2 | 20:57:20 | `taskhostw.exe` on win-3451 | 1007 |
| 2 | 21:13:56 | Campaign email to Armaan Terry | – |

> The alert timestamps are exactly 13 seconds later than the matching Splunk events in all seven alerts. It is a constant offset, not a second event.

## 6. Escalation decision
- **1005: escalate first.** A malicious file reached the CEO's mailbox, and L2 has to confirm whether it ran on win-3450. I recommend raising the severity from Low to High.
- **1003 and 1004: escalate together.** Same domain, several users, and two internal accounts that sent unusual email. Confirming or ruling out a compromise needs authentication and mailbox logs.
- **1000: escalate.** The outbound email from the support mailbox is the same pattern I escalated in 1003 and 1004, so the same criterion applies.
- **1001, 1002 and 1007: close** as false positives, with the limits stated in section 5. Reopen 1002 and 1007 if other activity appears on win-3451.

## 7. IOCs (defanged, also in [iocs.csv](iocs.csv))
| Type | Value | Context |
|---|---|---|
| email | `john[@]hatmakereurope[.]xyz` | 1005 sender |
| domain | `hatmakereurope[.]xyz` | 1005 sender domain, CLEAN in TryDetectThis |
| filename | `ImportantInvoice-Febrary.zip` | 1005 attachment, Clean in TryDetectThis |
| md5 | `332ffb18aa5c12126e4befd02388a6be` | 1005 ZIP |
| sha256 | `145bb70abd0cc625f4a7add8cfb08982c39c4573470c8b87db41d755bd2f9ea0` | 1005 ZIP |
| filename | `invioce.pdf.lnk` | 1005 shortcut inside the ZIP, Malicious in TryDetectThis |
| md5 | `ed1dc2d678743fcbedf0d743e27d0362` | 1005 LNK |
| sha256 | `50e5bf8361df2442546f21e08b1561273f4ccc610258f622ac1a4b8ebf0a0386` | 1005 LNK |
| domain | `fashionindustrytrends[.]xyz` | 1003/1004 campaign domain, CLEAN in TryDetectThis |
| email | `leonard[@]fashionindustrytrends[.]xyz` | 1003 sender |
| email | `osman[@]fashionindustrytrends[.]xyz` | 1004 sender |
| email | `stone[@]fashionindustrytrends[.]xyz` | Sender, same campaign |
| email | `gerard[@]fashionindustrytrends[.]xyz` | Recipient of the outbound email from Safa Prince |
| email | `mejia[@]fashionindustrytrends[.]xyz` | Recipient of the outbound email from Ashwin Johnston |
| domain | `trendymillineryco[.]me` | 1000 sender domain, CLEAN in TryDetectThis |
| email | `eileen[@]trendymillineryco[.]me` | 1000 sender |
| email | `lucie[@]trendymillineryco[.]me` | Recipient of the outbound email from the support mailbox |

## 8. MITRE ATT&CK
| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) Phishing: Spearphishing Attachment | 1005: email to the CEO with a ZIP that contains a malicious LNK (section 4) |
| Stealth | [T1036.007](https://attack.mitre.org/techniques/T1036/007/) Masquerading: Double File Extension | 1005: `invioce.pdf.lnk` poses as a PDF (section 4) |

**Not mapped on purpose:**
- T1204.002 (User Execution: Malicious File): nothing shows that the user opened the file.
- Account compromise techniques: the outbound emails are a lead, not proof.
- T1036 for the process alerts: it was the malicious hypothesis, and the evidence does not support it.

## 9. Response and recommendations
**1005 (Michael Ascot, win-3450):**
- Contact the user and ask whether the attachment was opened.
- Review the Sysmon events on win-3450 from 20:55:18 onwards. Isolate the host if the file ran, or as a precaution until that is confirmed.
- Remove the email from the mailbox, and block the sender domain and the LNK hash.
- Detection: alert on `.lnk` files inside archives and on double extensions such as `.pdf.lnk`.

**1000, 1003, 1004:**
- Contact Safa Prince, Ashwin Johnston and the owner of the support mailbox to confirm whether they sent the emails.
- Review authentication logs and mailbox rules for the three accounts. Reset passwords if a compromise is confirmed.
- Block both domains at the email gateway and remove the related emails.
- Detection: the rule only looks at unusual top-level domains, and its description says it still needs tuning. Add content signals and alert on outbound email to domains already flagged inbound.

**1001, 1002, 1007:**
- Detection: tune the rule for known Windows parent-child pairs, but match on full path and signature, not only on the process name.
- Logging: add hash, signature and user to the process events.

## 10. What I learned
- Analyze the content, not only the container: the ZIP was Clean and the file inside it was Malicious.
- A CLEAN result is not a verdict. All three sender domains were CLEAN.
- Read the direction field. The outbound emails were the most interesting part of three alerts that looked like plain spam.
- Apply the same criterion to the same pattern. My first notes on 1000 overlooked the outbound email that I escalated in 1003 and 1004.
- When a query returns 0 events, check that it can match an event I already know exists.
- Delivered is not executed. In 1005 the next step was the recipient's host, and I stopped before checking it.
