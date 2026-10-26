# ddos

{% hint style="info" %}
Source: **IRM #4 DDoS incident response** (Guidelines to handle Distributed Denial of Service incidents), Incident Response Methodology by CERT Société Générale (IRM author: Vincent Ferran-Lacome, v1.3). [cert.societegenerale.com](http://cert.societegenerale.com/)
{% endhint %}

{% hint style="info" %}
The preparation phase is the most important element of a successful DDoS incident response.
{% endhint %}

## 1. Preparation

_Objective: establish contacts, define procedures, and gather information to save time during an attack._

**Internet Service Provider support**

* Contact your ISP to understand the DDoS mitigation services it offers (free and paid) and the process to follow.
* If possible, subscribe to a redundant internet connection.
* Establish contacts with your ISP and law enforcement, with an out-of-band communication channel (e.g. phone).

**Inventory**

* Create a whitelist of the IP addresses and protocols you must allow if prioritising traffic during an attack. Include critical customers and key partners.
* Document your IT infrastructure details (business owners, IP addresses, circuit IDs, routing settings). Prepare a network topology diagram and asset inventory.

**Network infrastructure**

* Design a good network infrastructure without a single point of failure or bottleneck.
* Baseline your current infrastructure's performance, so you can identify an attack faster and more accurately.
* Harden the configuration of network, OS and application components that may be targeted.
* Configure egress filters to block traffic your systems may send in response to DDoS (e.g. backscatter), to avoid adding unnecessary packets.
* If Internet-dependent, consider purchasing specialised DDoS mitigation products or services.
* If possible, route traffic through a traffic-scrubbing service via DNS or routing changes (e.g. sinkhole routing).
* Distribute your DNS servers and other critical services (SMTP, etc.) across different AS.
* Confirm DNS time-to-live (TTL) settings for systems that might be attacked. Lower the TTLs if necessary to facilitate DNS redirection (600 is a good value).
* Set up an alternate communication channel between you and your users/customers.

**Internal contacts**

* Establish contacts for your IDS, firewall, systems and network teams.
* Collaborate with the business lines to understand the business implications (e.g. money loss) of likely DDoS scenarios.
* Involve your BCP/DR planning team.
* Consider setting up a backup you can switch on if needed, depending on service criticality.

## 2. Identification

_Objective: detect the incident, determine its scope, and involve the appropriate parties._

### Analyze the attack

* Understand the logical flow of the DDoS attack and identify the affected infrastructure components.
* Understand if you are the target or a collateral victim.
* Review the load and log files of servers, routers, firewalls, applications and other affected infrastructure.
* Identify what differentiates DDoS traffic from benign traffic: source IP addresses and AS, destination ports, URLs, protocol flags.
* Use network analysis tools (tcpdump, tshark, Snort, Argus, Ntop, Aguri, MRTG) to review the traffic.
* If possible, create a NIDS signature to differentiate benign from malicious traffic.

### Check the background

* Find out whether the company received an extortion demand as a precursor to the attack.
* Search for anyone who might have an interest in threatening your company: competitors, ideologically-motivated groups (hacktivists), former employees.

### Involve internal and external actors

* Contact your internal teams to learn about their visibility into the attack.
* Contact your ISP to ask for help. Be specific about the traffic to control (network blocks involved, source IP addresses, protocols). If the bottleneck is at the ISP's side, only the ISP can take efficient action.
* Notify your company's executive and legal teams.
* In case of an extortion attempt, try to buy time with the fraudster (for example, explain that you need more time to get management approval).

## 3. Containment

_Objective: mitigate the attack's effects on the targeted environment._

* If the bottleneck is a particular feature of an application, temporarily disable that feature.
* Attempt to throttle or block DDoS traffic as close to the network's "cloud" as possible via a router, firewall, load balancer or specialised device.
* Terminate unwanted connections or processes on servers and routers and tune their TCP/IP settings.
* If possible, switch to alternate sites or networks using DNS or another mechanism. Blackhole DDoS traffic targeting the original IP addresses.

## 4. Remediation

_Objective: take actions to stop the Denial of Service condition._

Technical remediation actions can mostly be enforced by your ISP. Contact your ISP and make sure it enforces remediation measures, which may include:

* Filtering (if possible at Tier 1 or 2)
* Traffic-scrubbing / sinkhole / clean-pipe
* Blackhole routing

If the DDoS sponsors have been identified, consider involving law enforcement, upon the direction of your company's executive and legal teams.

## 5. Recovery

_Objective: come back to the previous functional state._

* **Assess the end of the DDoS condition:** ensure impacted services are reachable again and that performance is back to baseline.
* **Rollback the mitigation measures:** switch traffic back to your original network and restart stopped services.

Ensure recovery actions are decided in accordance with the network teams, as bringing up services could have unexpected side effects.

## 6. Aftermath

_Objective: document the incident's details, discuss lessons learned, and adjust plans and defences._

* Consider what preparation steps you could have taken to respond faster or more effectively.
* If necessary, adjust assumptions that affected the decisions made during preparation.
* Assess the effectiveness of your DDoS response process, including people and communications.
* Consider what relationships inside and outside your organization could help with future incidents.
* Collaborate with legal teams if a legal action is in process.
