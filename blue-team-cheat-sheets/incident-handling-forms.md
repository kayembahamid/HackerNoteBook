# incident handling forms

{% hint style="info" %}
Source: _Computer Security Incident Handling Forms_, © SANS Institute 2003, prepared by Greg Jones. These are blank templates to fill in while handling an incident. Copy the relevant form into your incident record and complete the fields.
{% endhint %}

Each form has a header to fill in:

> **Page \_\_ of \_\_ · Date updated: \_\_\_\_\_\_\_\_\_\_\_\_**

## Incident communication log

Record every communication (call, email, letter) relating to the incident. Repeat the block for each contact.

| Field                             | Entry |
| --------------------------------- | ----- |
| Date                              |       |
| Time (am / pm)                    |       |
| Method (mail, phone, email, etc.) |       |
| Initiator name                    |       |
| Initiator title                   |       |
| Initiator organization            |       |
| Initiator contact info            |       |
| Receiver name                     |       |
| Receiver title                    |       |
| Receiver organization             |       |
| Receiver contact info             |       |
| Details                           |       |

## Incident contact list

Keep contact blocks for each of the following roles. Each block captures: **Name, Title, Phone, Alt. Phone, Mobile, Pager, Fax, Alt. Fax, E-mail, Address**.

**Internal / corporate:**

* Corporate Incident Handling, CIRT or FIRST Team
* Corporate Security Officer
* Corporate Legal Affairs Officer
* CIO or Information Systems Security Manager
* Corporate Public Affairs Officer
* Other (specify)

**Local / external:**

* Internet Service Provider Technical Contact
* Local FBI or equivalent agency
* Local Law Enforcement Computer Crime
* Local CIRT or FIRST Team
* Other (specify)

## Incident identification

### General information

| Field                               | Entry                                                                         |
| ----------------------------------- | ----------------------------------------------------------------------------- |
| **Incident detector's information** | Name, Title, Phone, Alt. Phone, Mobile, Pager, Fax, Alt. Fax, E-mail, Address |
| Date and time detected              |                                                                               |
| Location incident detected from     |                                                                               |
| Additional information              |                                                                               |
| Detector's signature / date signed  |                                                                               |

### Incident summary

**Type of incident detected** (tick all that apply):

* [ ] Denial of Service
* [ ] Malicious Code
* [ ] Unauthorized Use
* [ ] Unauthorized Access
* [ ] Espionage
* [ ] Probe
* [ ] Hoax
* [ ] Other: \_\_\_\_\_\_\_\_\_\_

**Incident location**

| Field                         | Entry                                                                    |
| ----------------------------- | ------------------------------------------------------------------------ |
| Site                          |                                                                          |
| Site point of contact         | (Name, Phone, Alt. Phone, Mobile, Pager, Fax, Alt. Fax, E-mail, Address) |
| How was the incident detected |                                                                          |
| Additional information        |                                                                          |

## Incident containment

**Isolate affected systems**

* Command Decision Team approved removal from network? **YES / NO**
* If YES, date and time systems were removed: \_\_\_\_\_\_\_\_
* If NO, state the reason: \_\_\_\_\_\_\_\_

**Backup affected systems**

* System backup successful for all systems? **YES / NO**
* Name of persons who did the backup: \_\_\_\_\_\_\_\_
* Date and time backups started / completed: \_\_\_\_\_\_\_\_
* Backup tapes sealed? **YES / NO** · Seal date: \_\_\_\_\_\_\_\_
* Backup tapes turned over to: \_\_\_\_\_\_\_\_ (signature / date)
* Backup storage location: \_\_\_\_\_\_\_\_

## Incident eradication

| Field                                                                    | Entry    |
| ------------------------------------------------------------------------ | -------- |
| Name of persons performing forensics on systems                          |          |
| Was the vulnerability identified?                                        | YES / NO |
| Describe                                                                 |          |
| What validation procedure was used to ensure the problem was eradicated? |          |

## Incident survey

One form per affected system is recommended.

| Field                                                                                          | Entry    |
| ---------------------------------------------------------------------------------------------- | -------- |
| Location(s) of affected systems                                                                |          |
| Date and time incident handlers arrived at site                                                |          |
| Hardware manufacturer                                                                          |          |
| Serial number                                                                                  |          |
| Corporate property number (if applicable)                                                      |          |
| System name                                                                                    |          |
| Is the affected system connected to a network?                                                 | YES / NO |
| System network address                                                                         |          |
| MAC address                                                                                    |          |
| Is the affected system connected to a modem?                                                   | YES / NO |
| Phone number                                                                                   |          |
| Describe the physical security of the location (locks, security alarms, building access, etc.) |          |

## Notes section

The original book ends with blank pages for note-taking. Keep a running log of observations, commands run, timestamps and findings alongside these forms.
