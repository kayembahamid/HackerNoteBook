# social engineering

{% hint style="info" %}
Source: **IRM #10 Social Engineering Incident** (How to handle a social engineering incident by phone or email), Incident Response Methodology by CERT Société Générale (IRM author: CERT SG Team, v1.0). [cert.societegenerale.com](http://cert.societegenerale.com/)
{% endhint %}

The goal of the social engineer is to steal human resources, corporate secrets or customer/user data.

## 1. Preparation

_Objective: establish contacts, define procedures, and gather information to save time during an incident._

**Raise user awareness and security policies.** Never give any personal or corporate information to an unidentified person. This includes user IDs, passwords, account information, name, email address, phone numbers, address, social security number, job titles, and information on clients, organization or IT systems. Report any suspicious event to your manager, who forwards it to the CISO for centralised reporting.

* Have a defined process to redirect any "weird" request to a "red" phone if needed. The red phone number must be clearly tagged as "Social Engineering", easy to identify in the company directory, but reverse-number lookups should not be displayed. The red phone line should always be recorded for evidence.
* Prepare to handle conversations with social engineers, to identify which information could help track the attacker and understand his goals.

## 2. Identification

_Objective: detect the incident, determine its scope, and involve the appropriate parties._

**User part:** the triggers are a phone call or email from someone you don't know requesting detailed information.

The attacker might use several techniques to entice the victim to speak (fear, curiosity, empathy). **Do not disclose information in any case.** Listen carefully to the requests and, at the end, ask for a phone number to call back or an email address to reply. Take notes and stay calm, even if the attacker shouts or threatens: he is trying to exploit human weaknesses.

If you can go further, the following information is precious:

* The name of the correspondent
* The requested information / people
* Accent, language skills
* Industry language and organizational knowledge
* Background noises
* Time and duration of the call

Routing the contact:

* If the contact works outside the company and requests information valuable to a competitor, deny the requests and go to containment.
* If the contact claims to be an employee but the phone number is hidden or not internal, offer to call back the number declared in the directory. If they agree, call back to check; if they refuse, go to containment.
* If the contact uses an internal email address but asks for weird information, ask for explanations and use the company directory to get their manager's name to place in copy.
* If the contact uses an out-of-company email address and requests information valuable to a competitor, go to containment.
* Eventually notify top management that a social engineering incident has been encountered. Check your legal department to see which actions are allowed.

## 3. Containment

_Objective: mitigate the attack's effects on the targeted environment._

At this step you should be fairly sure you are dealing with a social engineering attack.

### Actions for all employees

**Phone call**

* If the attacker urges you to give a phone number: use the "red phone line" from your CERT/CSIRT if it exists; give the red number with an invented name; immediately call your CERT/CSIRT, explaining what happened and the chosen invented name.
* If the attacker stresses you too much and won't give you time to find the red phone number, ask him to call back later, pretending a meeting.
* If the attacker wants to reach someone: place the attacker on hold and call the CERT/CSIRT team to explain; then transfer the conversation to the CERT/CSIRT team (do not give out the number).

**Email**

* Forward to your security team all email including headers (as attached documents) for investigation. It might help track the attacker.

### Actions for CERT or incident response team

**Phone call.** Resume the conversation and use one of these techniques:

* Impersonate the identity of the people the attacker wants to speak to.
* Slow down and prolong the conversation to entice the attacker into a mistake.
* Explain that social engineering is forbidden by law, punished by sanctions, and that the legal team will handle the issue if it continues.
* If the trap phone number has been used, prepare to "burn it", create another, and display it in the directory.

**Email.** Collect as much information as possible on the email address:

* Analyze the email headers and try to locate the source.
* Search the email address with internet tools.
* Geolocate the user behind the email address.

Aggregate all social engineering attacks to visualise the scheme.

## 4. Remediation

_Objective: take actions to remove the threat and avoid future incidents._

* Discuss the problem in circles of trust to know whether the company is facing this issue alone.
* Alert law enforcement and/or file a complaint.
* Threaten the attacker with legal action if he can be identified.

## 5. Recovery

_Objective: restore the system to normal operations._

Notify top management of the actions and decisions taken on the social engineering case.

## 6. Aftermath

_Objective: document the incident's details, discuss lessons learned, and adjust plans and defences._

Inform your hierarchy and subsidiaries about the incident; this could help avoid similar attacks later.

### Report

An incident report should be written and made available to all actors, describing initial detection, actions and timelines, what went right, what went wrong, and incident cost (direct and indirect losses).

### Capitalize

Define actions to improve the social engineering handling processes, especially awareness, to capitalise on this experience.
