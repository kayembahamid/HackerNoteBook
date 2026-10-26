# security assessment report

{% hint style="info" %}
Source: _Tips for Creating an Information Security Assessment Report_, authored by Lenny Zeltser, reviewed by Dave Shackleford and John Strand, Creative Commons v3 "Attribution" License, v1.0.
{% endhint %}

Recommendations for creating a strong report as part of an information security assessment project.

## Qualities of a good assessment report

A good report:

* Starts with a strong executive summary that a non-technical reader can understand.
* Describes the assessment methodology and scope.
* Provides meaningful analysis, rather than merely presenting the output of assessment tools.
* Includes supporting figures to back the analysis.
* Offers remediation guidance beyond merely pointing out security problems.
* Is structured in logical sections to accommodate the different groups who will read and act upon it.
* Looks professional and is without typos.

## General approach to creating the report

1. Document the methodology used to perform the assessment, analyze data and prioritize findings.
2. Analyze the data collected during the assessment to identify relevant issues.
3. Document the sections detailing the assessment methodology and scope.
4. Document the sections describing your findings and recommendations.
5. Attach relevant figures and raw data to support the main body.
6. Create the executive summary to highlight the key findings and recommendations.
7. Proof-read and edit the document.
8. Consider submitting a draft to weed out false positives and confirm expectations.
9. Submit the final report to the intended recipient using an agreed-upon secure transfer mechanism.
10. Discuss the report's contents with the recipient on the phone or in person.

## Assessment methodology documentation

* The methodology's description needs to demonstrate a systematic and well-reasoned assessment approach.
* Clarify the type of assessment performed: penetration test, vulnerability assessment, etc.
* If applicable, explain what tools were used and how they were configured.
* If applicable, describe what approach guided the questions asked during interviews.
* Describe the criteria used to assign severity or criticality levels to findings.

## Scope of the assessment

* Specify what systems, networks and/or applications were reviewed.
* State what documentation was reviewed, if any.
* List the people you interviewed, if any.
* Clarify the primary goals of the project.
* Refer to the relevant frameworks used to guide the effort (PCI DSS, ISO 27001, etc.).
* Discuss what contractual or regulatory requirements were accounted for.
* Document any items specifically excluded from the scope, and explain why.

## Analysis of the data

* Your analysis should provide value beyond regurgitating existing data.
* Consider what information provided to you is incomplete, or might be a lie or half-truth.
* Group initial findings by affected resources, risk, issue category, etc. to look for patterns.
* If examining scanner output, explore the data using spreadsheets and pivot tables.
* Identify trends that highlight underlying problems.
* Fill gaps in your understanding with follow-up scans, document requests and/or interviews.
* Involve colleagues to obtain other perspectives on the data and conclusions.
* Prioritize your risks and observations; formulate remediation steps.

## Documenting conclusions

* Include both negative and positive findings.
* Account for the organization's industry, business model and compliance requirements where appropriate.
* Stay consistent with the methodology and scope.
* Prioritize findings related to security risks.
* Use concrete statements; avoid the passive voice.
* Explain the significance of findings in the context of current threats and events.
* Provide a practical remediation path, accounting for the organization's strengths and weaknesses.

## Additional tips

* Put effort into making the report as brief as possible without omitting important content.
* Create templates based on prior reports, so you don't have to write every document from scratch.
* Safeguard (encrypt) the report when storing and sending it, since its contents are probably sensitive.
