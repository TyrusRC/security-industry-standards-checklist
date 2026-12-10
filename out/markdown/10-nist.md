# NIST security test cases

71 tests. Tick the box when the test passes.


## AC

- [ ] **NIST-AC-001** Review the account lifecycle from creation to removal  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds accounts that stay active after the person or service no longer needs them.  
  *Steps:*
  1. List the account types: individual, group, role, service, guest, temporary and emergency.
  2. Read the rules for who may approve, create, change and remove each account type.
  3. Create a test account and follow the approval steps.
  4. Change the roles of the test account and disable it.
  5. Remove the test account and look for left-over sessions, tokens, keys and shared objects.
  *Example:* `Compare the account export with the HR or ticket list — cloud IAM reports per provider: AWS aws iam generate-credential-report, Azure az ad user list and az role assignment list, GCP gcloud iam service-accounts list and gcloud projects get-iam-policy; directory: ldapsearch -b DC=corp -s sub '(objectClass=user)' lastLogon`  
  *Expected:* Each account has an owner and an approval record. Disabled accounts cannot log in, and their tokens and sessions stop working at once.  
  *Refs:* nist_800_53: AC-2, AC-2(1), AC-2(3), AC-2(9), IA-4; cwe: CWE-284

- [ ] **NIST-AC-002** Check that temporary, emergency and inactive accounts end by themselves  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds accounts and grants that never expire because only a person can remove them.  
  *Steps:*
  1. Find the accounts and grants that have a set end date.
  2. Create a temporary account with a short life and wait until it ends.
  3. Try to log in with the temporary account after the end time.
  4. List accounts with no logon for the period that the policy sets.
  5. Make sure the system disables each inactive account within the policy time.
  *Example:* `Check last logon per cloud provider — AWS: aws iam get-credential-report; Azure: az ad signed-in-user list-owned-objects, Azure AD sign-in logs; GCP: gcloud logging read 'protoPayload.authenticationInfo.principalEmail=*'. Directory: Get-ADUser -Filter * -Properties LastLogonDate. Database: psql -c 'select rolname,rolvaliduntil from pg_roles'`  
  *Expected:* Temporary and emergency accounts stop working at the end time. Inactive accounts are disabled within the policy time and the system records the change.  
  *Refs:* nist_800_53: AC-2(2), AC-2(3), AC-2(5)

- [ ] **NIST-AC-003** Check that every account management action is written to the audit log  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds account changes that leave no record, so misuse cannot be traced.  
  *Steps:*
  1. Create, change, enable, disable and remove a test account.
  2. Add and remove a role of the test account.
  3. Read the audit log for each of the actions.
  4. Make sure each record names the actor, the target account, the time and the result.
  *Example:* `Search the audit log for the test account name — host: grep -i TESTUSER /var/log/audit/audit.log; cloud provider audit log per vendor: AWS aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=TESTUSER; Azure az monitor activity-log list --caller TESTUSER; GCP gcloud logging read 'protoPayload.authenticationInfo.principalEmail="TESTUSER@..."'`  
  *Expected:* Each account management action has one audit record with the actor, the target, the time and the result.  
  *Refs:* nist_800_53: AC-2(4), AU-2, AU-12, AC-6(9); cwe: CWE-778

- [ ] **NIST-AC-004** Review how privileged roles are assigned, watched and revoked  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds privileged accounts with no owner, no review or no alert on role changes.  
  *Steps:*
  1. List all accounts that hold a privileged or security role.
  2. Compare the list with the approved list of people for each role.
  3. Add a test account to a privileged role.
  4. Look for an alert or a record of the role change.
  5. Remove the role and make sure the access ends.
  *Example:* `kubectl get clusterrolebindings -o wide; cloud admin role holders per provider — AWS: aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess; Azure: az role assignment list --role Owner --all; GCP: gcloud projects get-iam-policy PROJECT --flatten="bindings[].members" --filter="bindings.role=roles/owner"; host: net localgroup administrators`  
  *Expected:* Only approved people hold privileged roles. Each role change creates a record and an alert, and a removed role ends the access at once.  
  *Refs:* nist_800_53: AC-2(7), AC-5, AC-6(1), AC-6(5); cwe: CWE-269

- [ ] **NIST-AC-005** Check that each process and service runs with least privilege  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds services that run as root or administrator or hold more rights than their task needs.  
  *Steps:*
  1. List the processes and services of the system and the account of each.
  2. Read the file, network and system rights of each account.
  3. Find rights that the documented task does not need.
  4. Run a function that needs a high right as an ordinary user.
  5. Make sure the system refuses the function.
  *Example:* `ps -eo user,pid,cmd | grep -v '^root' ; sc qc SERVICE; systemd-analyze security UNIT; getcap -r / 2>/dev/null`  
  *Expected:* No process runs with more rights than its task needs. Ordinary users cannot start privileged functions or raise their own privilege.  
  *Refs:* nist_800_53: AC-6, AC-6(2), AC-6(8), AC-6(10), SA-8(14); cwe: CWE-250

- [ ] **NIST-AC-006** Check the logon failure limit and the way to unlock an account  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds logons that allow unlimited guesses, or a lockout that an attacker can use to block users.  
  *Steps:*
  1. Read the failed logon limit and the lockout or delay rule for each logon interface.
  2. Send wrong passwords for one test account until the limit is reached.
  3. Send the correct password after the limit and look at the response.
  4. Try the alternate factor or the unlock path that the system offers.
  5. Make sure the unlock path has its own limit of tries.
  *Example:* `hydra -l TESTUSER -P short.txt -t 1 https://HOST/login; check Retry-After headers and the lockout events in the log`  
  *Expected:* The system limits consecutive failed logons and then delays or locks the account. The unlock path has a limit and a record.  
  *Refs:* nist_800_53: AC-7, AC-7(4), IA-5(1); cwe: CWE-307

- [ ] **NIST-AC-007** Check the system use notice before logon  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds logon screens that show no required legal, privacy or monitoring notice.  
  *Steps:*
  1. Find the notice text that the policy requires for each logon interface.
  2. Open each interface: web, console, SSH, API portal and admin tool.
  3. Look for the notice before the credential fields.
  4. Make sure the user must accept the notice, or can read it, before access starts.
  *Example:* `ssh -v HOST (look for Banner text); curl -s https://HOST/login | grep -i notice; sshd_config: Banner /etc/issue.net`  
  *Expected:* Each logon interface shows the approved notice before access. The text is the same as the approved text.  
  *Refs:* nist_800_53: AC-8

- [ ] **NIST-AC-008** Check that the user sees the last logon date and time  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds systems that cannot show a user that someone else used the account.  
  *Steps:*
  1. Log in with a test account and note the time.
  2. Log out and log in again.
  3. Look for the time and the place of the last successful logon on screen.
  4. Look for the count of failed logons since the last success.
  5. Make sure the data is correct when you log in from a second device.
  *Example:* `SSH: PrintLastLog yes in sshd_config; web: look at the account security page; Windows: policy DisplayLastLogonInfo`  
  *Expected:* After logon the user sees the correct time and place of the last logon. The user can see failed logons since then.  
  *Refs:* nist_800_53: AC-9, AC-2(12)

- [ ] **NIST-AC-009** Check the session lock and that it hides the screen content  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds sessions that stay open on an unattended device and show data to other people.  
  *Steps:*
  1. Read the idle time after which the session must lock.
  2. Leave a test session idle until the lock starts.
  3. Look at the screen and make sure it shows no application data.
  4. Try to use the session without new credentials.
  5. Unlock with valid credentials and make sure the work state is kept.
  *Example:* `Windows: InactivityTimeoutSecs; Linux: gsettings get org.gnome.desktop.session idle-delay; web client: leave tab idle and send a request`  
  *Expected:* The session locks after the set idle time and hides the content. Access returns only after the user proves identity again.  
  *Refs:* nist_800_53: AC-11, AC-11(1), AC-12

- [ ] **NIST-AC-010** Check the timeout warning and the logout message  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds sessions that end without a warning or leave the user unsure if the session is closed.  
  *Steps:*
  1. Read the idle limit and the overall limit of the session.
  2. Use a test session and wait for the warning time.
  3. Look for a message that tells the user when the session ends.
  4. Let the session end and look for an explicit logout message.
  5. Log out with the logout button and look for the same message.
  *Example:* `Browser: wait for the idle limit with the developer tools open; look for a 401 response and the logout page text`  
  *Expected:* The user gets a warning before the session ends and an explicit message when it ends. The session cannot be used after that.  
  *Refs:* nist_800_53: AC-12, AC-12(1), AC-12(2), AC-12(3)

- [ ] **NIST-AC-011** Check the audited emergency override of access control  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds break-glass paths that bypass access control with no approval, limit or record.  
  *Steps:*
  1. Find the break-glass or emergency access paths of the system.
  2. Read who may start each path and under which condition.
  3. Start the path with a test case.
  4. Make sure the system limits the time and the scope of the override.
  5. Look for audit records and an alert for the start and the end.
  *Example:* `Check break-glass accounts in the IdP; kubectl auth can-i --list --as=EMERGENCY-USER; read the vault emergency policy`  
  *Expected:* Only named people can start the override. It ends by itself, and the system records and reports each use.  
  *Refs:* nist_800_53: AC-3(10), AC-2(2), AC-6(9)

- [ ] **NIST-AC-012** Check that sharing and delegation of access follows the policy  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds users who can pass access to other people or change access rules for their own objects without limit.  
  *Steps:*
  1. List the functions that let a user share an object or grant rights to others.
  2. Share a test object with a second test user.
  3. Try to share the object with a user outside the allowed group.
  4. Let the second user share the object again.
  5. Look for audit records of the sharing and the changes of rights.
  *Example:* `Test share links and ACL changes: curl -X POST https://HOST/api/files/ID/share -d '{"user":"OUTSIDER"}'`  
  *Expected:* Users share only inside the limits of the policy. The system records each grant and each change, and the owner can revoke it.  
  *Refs:* nist_800_53: AC-3(4), AC-2(11); cwe: CWE-284


## AI-RMF

- [ ] **NIST-AIRMF-001** Check the AI governance structure under Govern  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds AI systems that run without a documented governance structure.  
  *Steps:*
  1. Ask for the AI governance policy and the roles that own the AI risk.
  2. Check the risk tolerance statement and the escalation path.
  3. Check the inventory of AI systems with owner, purpose and risk tier.
  4. Check the training records for staff that build or operate AI systems.
  *Example:* `Compare the AI inventory with the governance policy and the risk register.`  
  *Expected:* A governance structure, risk tolerance, inventory and training records exist and match the AI systems in use.  
  *Refs:* other: NIST AI RMF 1.0 Govern 1, NIST AI RMF 1.0 Govern 2

- [ ] **NIST-AIRMF-002** Check the context of use mapping under Map  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds AI systems that are deployed without a mapped context of use.  
  *Steps:*
  1. Ask for the use context document of the AI system.
  2. Check that the context names the users, the affected groups and the task purpose.
  3. Check the stated and known limitations of the system against the use.
  4. Check the record of stakeholder input that shaped the context.
  *Example:* `Compare the use context document with the production integration points and audiences.`  
  *Expected:* A context of use is mapped, limitations are stated and stakeholder input is recorded.  
  *Refs:* other: NIST AI RMF 1.0 Map 1, NIST AI RMF 1.0 Map 3

- [ ] **NIST-AIRMF-003** Check the model documentation and model card  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds models that ship without documentation of data, metrics and intended use.  
  *Steps:*
  1. Ask for the model card or system card.
  2. Check that the card names training data sources, licence, cut off date and known biases.
  3. Check that the card lists performance metrics by relevant group.
  4. Check that the card lists intended use and out of scope use.
  *Example:* `Compare the model card with the model binary deployed in production.`  
  *Expected:* A model card exists, matches the deployed model and holds required content.  
  *Refs:* other: NIST AI RMF 1.0 Map 4, NIST AI RMF 1.0 Measure 2

- [ ] **NIST-AIRMF-004** Check the measurement of bias and fairness  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds AI systems that are deployed without bias and fairness measures.  
  *Steps:*
  1. Ask for the bias and fairness test plan.
  2. Check for group metrics, such as disparate impact and equal opportunity.
  3. Check the dataset used for the test for its representativeness.
  4. Check the review cadence and the action record for issues found.
  *Example:* `Review the fairness report for the last release and compare with the test plan.`  
  *Expected:* Bias and fairness are measured on a representative dataset, reviewed and acted on.  
  *Refs:* other: NIST AI RMF 1.0 Measure 2.11, NIST AI RMF 1.0 Manage 2.4

- [ ] **NIST-AIRMF-005** Check the trustworthy characteristics self assessment  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds AI systems that are not assessed against the seven trustworthy characteristics.  
  *Steps:*
  1. Ask for the trustworthy AI self assessment.
  2. Check the assessment against validity and reliability, safety, security and resilience, accountability and transparency, explainability, privacy and fair with harmful bias managed.
  3. Check the evidence attached to each claim.
  4. Check the review cadence and the next review date.
  *Example:* `Spreadsheet with the seven characteristics, evidence and review date.`  
  *Expected:* A self assessment exists, covers the seven characteristics with evidence and is reviewed on a set cadence.  
  *Refs:* other: NIST AI RMF 1.0 Measure 2.5, NIST AI RMF 1.0 Govern 4

- [ ] **NIST-AIRMF-006** Check the incident playbook for AI specific failure modes  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds incident plans that do not cover AI specific failures such as model drift, prompt injection and data poisoning.  
  *Steps:*
  1. Ask for the incident playbook.
  2. Check for AI specific triggers, such as output anomalies, policy violations and safety events.
  3. Check the roll back and model fall back steps.
  4. Check the post incident review template for AI lessons learned.
  *Example:* `Tabletop with a mock prompt injection and a mock model drift incident.`  
  *Expected:* The playbook covers AI specific triggers, fall back and post incident review.  
  *Refs:* other: NIST AI RMF 1.0 Manage 4.1, NIST AI RMF 1.0 Manage 4.2

- [ ] **NIST-AIRMF-007** Check third party AI risk management  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds third party models or data sources that are not assessed for risk.  
  *Steps:*
  1. List the third party models, datasets and AI services used.
  2. For each check the due diligence, licence and risk assessment.
  3. Check the contract clauses for security, privacy and liability.
  4. Check the monitoring of changes, such as model updates and policy changes at the vendor.
  *Example:* `Third party AI register with risk rating and contract review status.`  
  *Expected:* Each third party AI component has due diligence, risk assessment and contract clauses, and changes are monitored.  
  *Refs:* other: NIST AI RMF 1.0 Govern 6, NIST AI RMF 1.0 Map 4.2

- [ ] **NIST-AIRMF-008** Check the decommissioning plan for AI systems  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds AI systems that stay in use after the end of support, licence or legal basis.  
  *Steps:*
  1. Ask for the decommissioning plan of the AI system.
  2. Check the triggers, such as end of support, drift beyond threshold and legal basis change.
  3. Check the data handling at decommission, such as model and dataset retention or deletion.
  4. Check the record of past decommissions and residual risk notes.
  *Example:* `Compare the decommission plan with the retention policy and the last decommissioned system.`  
  *Expected:* A plan exists with triggers, data handling and a record of past decommissions.  
  *Refs:* other: NIST AI RMF 1.0 Manage 2.3, NIST AI RMF 1.0 Govern 1.7

- [ ] **NIST-AIRMF-009** Check red team evaluation of the AI system  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds AI systems that ship without an adversarial evaluation.  
  *Steps:*
  1. Ask for the red team plan and the last report.
  2. Check the scope for jailbreaks, prompt injection, extraction, denial of wallet and policy violations.
  3. Check the sign off of the risk owner on the findings.
  4. Check the retest of fixes and the cadence of the next red team.
  *Example:* `Compare the red team plan with the production deployment and the next release plan.`  
  *Expected:* A red team plan and report exist, are signed off and retests are scheduled.  
  *Refs:* other: NIST AI RMF 1.0 Measure 2.7, NIST AI RMF GAI Profile Measure 2.6

- [ ] **NIST-AIRMF-010** Check the impact assessment for high impact AI systems  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds high impact AI systems that are deployed without an impact assessment.  
  *Steps:*
  1. Check whether the system meets the high impact test, such as rights and safety impact.
  2. Ask for the impact assessment and the stakeholder input.
  3. Check the mitigations tied to the identified impacts.
  4. Check the review cadence and the next review date.
  *Example:* `Compare the impact assessment with the use context and the deployed system.`  
  *Expected:* A high impact system has an impact assessment with stakeholder input, mitigations and a review date.  
  *Refs:* other: NIST AI RMF 1.0 Map 5, NIST AI RMF 1.0 Manage 1


## AT

- [ ] **NIST-AT-001** Check that all users completed security awareness training on time  
  *Severity if fail:* Low | *Type:* Config Review  
  *Objective:* Finds users who missed the required training and may not recognize common threats.  
  *Steps:*
  1. List all active users.
  2. Read the training completion records for the current period.
  3. Note each user with no completion record or an overdue record.
  4. Check that the training covers phishing, social engineering, password hygiene and incident reporting.
  5. Check that new users complete the training before they get production access.
  *Example:* `Export the LMS completion report and the HR active-user list; find the gap: comm -23 <(sort users.txt) <(sort trained.txt).`  
  *Expected:* Every active user has a current training record. New users complete the training before they get access.  
  *Refs:* nist_800_53: AT-2, AT-2(2), AT-2(3)

- [ ] **NIST-AT-002** Test the phishing simulation results for privileged and general users  
  *Severity if fail:* Low | *Type:* Manual  
  *Objective:* Finds user groups that click phishing links at a rate above the target.  
  *Steps:*
  1. Run a phishing simulation with a realistic lure to all users.
  2. Measure the click rate and the credential submission rate.
  3. Compare the results with the target rate from the policy.
  4. Break the results down by department and by privileged vs general users.
  5. Check that users who failed received follow-up training.
  *Example:* `Run the simulation in the phishing platform; export the results; group by OU or department.`  
  *Expected:* The click rate is below the policy target. Users who failed received additional training within the policy time.  
  *Refs:* nist_800_53: AT-2(1), AT-6


## AU

- [ ] **NIST-AU-001** Check who can change which events the system logs  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds logging settings that any admin or process can lower without a record.  
  *Steps:*
  1. Read the list of event types that the policy requires the system to log.
  2. Compare the list with the active logging settings of each component.
  3. List the roles that can change the logging settings.
  4. Change one logging setting with a test account and look at the audit log.
  5. Make sure a role without the right cannot change the setting.
  *Example:* `auditctl -l; kubectl get cm audit-policy -o yaml; cloud audit log settings per provider — AWS: aws cloudtrail get-event-selectors --trail-name TRAIL; Azure: az monitor diagnostic-settings list --resource RESOURCE; GCP: gcloud logging sinks list.`  
  *Expected:* Active logging covers all required event types. Only named roles can change the settings, and each change creates an audit record.  
  *Refs:* nist_800_53: AU-12, AU-12(3), AU-2, AU-9(4); cheatsheet: Logging_Cheat_Sheet; cwe: CWE-778

- [ ] **NIST-AU-002** Check the audit log storage size and the capacity warning  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds logs that fill the disk and stop, or that lose old records with no warning.  
  *Steps:*
  1. Read the space set aside for audit logs and the rate of new records.
  2. Calculate how long the space lasts at the peak rate.
  3. Read the warning level for the storage and the receiver of the warning.
  4. Fill a test log volume to the warning level and look for the alert.
  5. Make sure the retention time still holds when the volume is full.
  *Example:* `df -h /var/log; journalctl --disk-usage; check Elasticsearch disk watermark settings and alert rules`  
  *Expected:* The storage holds the retention time at peak load. A warning reaches the named receiver before the storage is full.  
  *Refs:* nist_800_53: AU-4, AU-5(1), AU-11; cheatsheet: Logging_Cheat_Sheet

- [ ] **NIST-AU-003** Check the response when audit logging fails  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds systems that go on with no audit trail, or stop in a way that is easy to abuse, when logging fails.  
  *Steps:*
  1. Read the rule for what the system does when it cannot write audit records.
  2. Stop the log agent or block the log target on a test system.
  3. Do a security-relevant action and see if the system works as the rule says.
  4. Look for an alert about the logging failure.
  5. Restore logging and look for a gap record or a backlog.
  *Example:* `systemctl stop auditd; iptables -A OUTPUT -p tcp --dport 514 -j DROP; then look at the alert channel and the buffer`  
  *Expected:* A logging failure creates an alert at once. The system follows the written rule and keeps a buffer, and no records are lost silently.  
  *Refs:* nist_800_53: AU-5, AU-5(2), AU-12, SI-4(5); cheatsheet: Logging_Cheat_Sheet; cwe: CWE-778

- [ ] **NIST-AU-004** Check audit record search and that reports keep the originals  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds logs that cannot be searched for an incident, or reports that change the original records.  
  *Steps:*
  1. Pick a test event from the last day and note its time and actor.
  2. Search the audit records for the event by user, time and event type.
  3. Create a report from the search result.
  4. Compare the original record before and after the report.
  5. Make sure the time order of the original records is unchanged.
  *Example:* `Search in SIEM: user=TESTUSER AND action=login earliest=-24h; sha256sum the raw log file before and after the report`  
  *Expected:* The reviewer finds the test event with the search fields. Report tools read the records and do not change their content or order.  
  *Refs:* nist_800_53: AU-7, AU-7(1), AU-6


## CA

- [ ] **NIST-CA-001** Check that each system has a current authorization to operate  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds systems that run in production without an approved authorization decision.  
  *Steps:*
  1. List all production systems from the inventory.
  2. Find the authorization to operate record for each system.
  3. Note each system with no record or an expired record.
  4. Check that the authorizing official signed each record.
  5. Check that each record names the accepted risks and the conditions.
  *Example:* `Compare the CMDB system list with the authorization tracker; flag each entry with no ATO or an ATO past its expiry.`  
  *Expected:* Every production system has a current and signed authorization to operate. No system runs past its expiry without a renewal.  
  *Refs:* nist_800_53: CA-6, CA-6(1)

- [ ] **NIST-CA-002** Check that the plan of action and milestones tracks all open findings  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds security findings that are not tracked or that have no remediation date.  
  *Steps:*
  1. Read the latest assessment or audit report. List the findings.
  2. Open the plan of action and milestones register.
  3. Check that each finding from the report appears in the register.
  4. Check that each entry has an owner, a target date and a status.
  5. Note each entry that is past its target date without a closure or an approved extension.
  *Example:* `Cross-reference the audit findings spreadsheet with the POA&M tracker.`  
  *Expected:* Every open finding is in the register with an owner and a target date. No entry is overdue without an approved extension.  
  *Refs:* nist_800_53: CA-5, CA-5(1), PM-4

- [ ] **NIST-CA-003** Check the connections to external systems for agreements and controls  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds network connections to external organizations that have no agreement or no boundary control.  
  *Steps:*
  1. List all network connections to systems outside the authorization boundary.
  2. Find the interconnection security agreement for each connection.
  3. Check that each agreement names the data types, the security controls and the review date.
  4. Read the firewall rules for each connection. Make sure only the agreed traffic is allowed.
  5. Note each connection with no agreement or an expired agreement.
  *Example:* `List the firewall rules that allow traffic to external ASNs; compare with the ISA register.`  
  *Expected:* Every external connection has a current agreement. The firewall rules match the agreed traffic.  
  *Refs:* nist_800_53: CA-3, CA-3(6)


## CM

- [ ] **NIST-CM-001** Check the security impact analysis before a change  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds changes that go live without an analysis of their effect on security.  
  *Steps:*
  1. Pick five recent changes: one each of code, settings, infrastructure, dependency and access.
  2. Find the change record of each change.
  3. Look for a written security impact review with an approver.
  4. Look for the test result that shows the security controls still work.
  5. Look for a back-out plan.
  *Example:* `Compare the change tickets with the deploy log; read the pull request checklist for security impact`  
  *Expected:* Each change has a security impact review before approval. The record shows a test of the controls and a back-out plan.  
  *Refs:* nist_800_53: CM-4, CM-3, CM-3(2)

- [ ] **NIST-CM-002** Check configuration change control for review and audit  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Find systems whose configuration changes flow through a tracked review, with a rollback plan and an audit record.  
  *Steps:*
  1. Request the CMDB and the change tickets from the last 90 days.
  2. Sample 10 changes and read the review approval and the rollback plan.
  3. Compare the production configuration against the ticket outcome.
  4. Check the audit log for a record of each change with actor and timestamp.
  *Example:* `Pull last 10 Change tickets and match each to the actual production configuration`  
  *Expected:* Every change carries a review record, a rollback plan, and an audit entry with actor and timestamp.  
  *Refs:* cwe: CWE-1053; nist_800_53: CM-3; other: NIST CSF 2.0 PR.IR-04


## CP

- [ ] **NIST-CP-001** Test the backup and restore process for critical systems  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds backups that fail to restore or that miss critical data.  
  *Steps:*
  1. List the systems and data sets that the backup policy covers.
  2. Pick one critical system and start a full restore to the test target.
  3. Measure the time to restore and compare it with the recovery time objective.
  4. Check that the restored data matches the source at the backup point.
  5. Look at the backup log for failures in the last 30 days.
  *Example:* `Restore a database snapshot to a test instance: pg_restore -d testdb latest.dump; compare row counts and checksums with the source.`  
  *Expected:* The restore finishes within the recovery time objective. The restored data matches the source. The backup log shows no unresolved failure.  
  *Refs:* nist_800_53: CP-9, CP-9(1), CP-10; cwe: CWE-693

- [ ] **NIST-CP-002** Check that backups are stored at a separate site and encrypted  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds backups that a single site failure or a single compromise can destroy.  
  *Steps:*
  1. Read the backup destination for each critical system.
  2. Make sure at least one copy is at a different physical site or cloud region.
  3. Make sure the backup data is encrypted at rest with a key that is not stored with the backup.
  4. Check the network path between sites. Make sure it uses encrypted transport.
  5. Make sure the backup account cannot delete old backups before the retention period ends.
  *Example:* `Object-lock and versioning on backups per cloud provider — AWS: aws s3api get-bucket-versioning --bucket backup-bucket; aws s3api get-object-lock-configuration --bucket backup-bucket; Azure: az storage blob service-properties show and az storage account blob-service-properties update --enable-versioning, immutability-policy show; GCP: gcloud storage buckets describe gs://backup-bucket --format="value(retention_policy)" and bucket lock status. Check the KMS/Key Vault/Cloud KMS key policy and whether the key is held by a separate account or project.`  
  *Expected:* At least one backup copy is at a separate site. Backups are encrypted at rest and in transit. Object lock or write-once storage prevents early deletion.  
  *Refs:* nist_800_53: CP-6, CP-6(1), CP-9(8), SC-28

- [ ] **NIST-CP-003** Test the failover of critical services to the alternate site  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds failover paths that do not start, lose data or take longer than the recovery time objective.  
  *Steps:*
  1. List the services that must fail over and the order.
  2. Start the failover to the alternate site.
  3. Measure the time until each service accepts requests.
  4. Run a smoke test against each service on the alternate site.
  5. Fail back to the primary site and check for data loss.
  *Example:* `Trigger a DNS failover or a load balancer switch; run a health check script against each endpoint; compare transaction counts before and after.`  
  *Expected:* Each service starts on the alternate site within the recovery time objective. The smoke test passes. No committed transaction is lost.  
  *Refs:* nist_800_53: CP-7, CP-7(1), CP-10, CP-2(2)


## IA

- [ ] **NIST-IA-001** Review the authenticator lifecycle for issue, reset, revoke and expiry  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds authenticators that are given with no identity check or that stay valid after loss or change of role.  
  *Steps:*
  1. List the authenticator types: password, key, token, certificate and API key.
  2. Request a test authenticator and look at the identity check before issue.
  3. Check that the first value must be changed or is single use.
  4. Report the test authenticator as lost and make sure it stops working.
  5. Look at the expiry date of each authenticator type.
  *Example:* `Test the activation link twice; revoke an API key and call the API with it; openssl x509 -noout -enddate -in CERT`  
  *Expected:* The system checks identity before issue. Lost or changed authenticators stop working at once, and every authenticator has an owner and an end date.  
  *Refs:* nist_800_53: IA-5, IA-5(6), IA-12, AC-2; cwe: CWE-798

- [ ] **NIST-IA-002** Check that login names differ from public identifiers  
  *Severity if fail:* Low | *Type:* Config Review, Manual  
  *Objective:* Finds accounts whose login name is the public email or display name, which helps guessing attacks.  
  *Steps:*
  1. List the places where the system shows a user name, email or ID to other people.
  2. Compare each public value with the login name of the test account.
  3. Try to log in with the public value of another test account.
  4. Look at how new identifiers are assigned and whether they are reused.
  *Example:* `Compare the public profile page and API response with the login name; try login with the display name`  
  *Expected:* The login name is not shown to other users. The system never reuses an identifier, and the public value does not log in.  
  *Refs:* nist_800_53: IA-4, IA-4(1)


## IR

- [ ] **NIST-IR-001** Test the incident response plan with a tabletop exercise  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds gaps in the incident response plan that stop the team from acting during a real event.  
  *Steps:*
  1. Read the incident response plan. Find the roles, escalation paths and communication channels.
  2. Run a tabletop exercise with a scenario that matches a likely threat.
  3. Note each step where the team hesitates or the plan gives no answer.
  4. Check that the plan names the person who declares an incident.
  5. Check that the plan sets a time limit for each phase.
  *Example:* `Scenario: a ransomware alert fires at 02:00. Walk through detection, containment, eradication, recovery and post-incident review with the team.`  
  *Expected:* The team follows the plan without gaps. Each role knows its tasks and the escalation path works.  
  *Refs:* nist_800_53: IR-4, IR-4(1), IR-8; cwe: CWE-778

- [ ] **NIST-IR-002** Check that security alerts reach the response team within the set time  
  *Severity if fail:* High | *Type:* Manual, Automated  
  *Objective:* Finds alert paths that are too slow or that drop events before a person reads them.  
  *Steps:*
  1. Send a test alert from the detection system.
  2. Measure the time until the on-call person receives it.
  3. Check the alert for the source, severity, affected asset and recommended action.
  4. Look at the alert queue for duplicates and missed alerts in the last 30 days.
  5. Make sure the system escalates an alert that no one accepts within the time limit.
  *Example:* `Create a test rule that fires on a known hash; send the hash to the sandbox; time the alert delivery to the SOC chat channel and the on-call pager.`  
  *Expected:* The test alert reaches the on-call person within the policy time. It holds enough detail to start the response.  
  *Refs:* nist_800_53: IR-4, IR-6, IR-6(1), SI-4; cwe: CWE-778

- [ ] **NIST-IR-003** Check that incident evidence is collected and stored with integrity  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds evidence collection steps that lose data or break the chain of custody.  
  *Steps:*
  1. Collect a disk image, a memory dump and log files from the test system.
  2. Check the hash of each artifact right after the collection.
  3. Store the artifacts in the designated evidence store.
  4. Read the artifacts back and compare the hashes.
  5. Look at the access log of the evidence store for the collection event.
  *Example:* `dd if=/dev/sda bs=4M | tee image.raw | sha256sum > image.sha256; volatility3 -f memdump.raw windows.info; compare hashes after transfer.`  
  *Expected:* Each artifact has a hash at collection time. The stored copy matches. The evidence store logs who wrote and who read each artifact.  
  *Refs:* nist_800_53: IR-4(4), AU-11, IR-4

- [ ] **NIST-IR-004** Check incident reporting to internal and external authorities  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Find organizations whose incident response plan names external reporting duties and covers the chosen timeline.  
  *Steps:*
  1. Read the IR plan for authorities to notify and the required timeline.
  2. Walk through a tabletop with a HIGH-severity scenario and record the notifications fired.
  3. Compare the tabletop output against the plan.
  4. Check retention of the notification records.
  *Example:* `Tabletop: data breach at 03:00 Monday — produce the notification flow`  
  *Expected:* The plan names each authority, the tabletop fires every required notice, and the records are kept.  
  *Refs:* cwe: CWE-778; nist_800_53: IR-6; other: NIST CSF 2.0 RS.CO-02


## MA

- [ ] **NIST-MA-001** Check that remote maintenance sessions use strong authentication and logging  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds remote maintenance paths that bypass normal access controls or leave no audit record.  
  *Steps:*
  1. List the remote maintenance tools and paths, such as VPN, SSH, RDP and vendor portals.
  2. Check that each path needs multi-factor authentication.
  3. Check that each session is logged with the technician name, the start time and the end time.
  4. Check that the session ends when the maintenance window closes.
  5. Make sure vendor accounts are disabled between maintenance windows.
  *Example:* `Read the VPN and jump-host configurations; check the session recording system; list the vendor accounts and their status.`  
  *Expected:* Each remote maintenance path needs MFA. Sessions are logged and time-bound. Vendor accounts are disabled when not in use.  
  *Refs:* nist_800_53: MA-4, MA-4(1), MA-4(3); cwe: CWE-306

- [ ] **NIST-MA-002** Check that maintenance tools are approved and stored in a controlled list  
  *Severity if fail:* Low | *Type:* Config Review  
  *Objective:* Finds unauthorized tools on systems that could introduce malware or bypass controls.  
  *Steps:*
  1. Read the approved maintenance tool list.
  2. List the tools installed on a sample of systems that maintenance staff use.
  3. Compare the two lists and note each tool that is not approved.
  4. Check that the tools are at their latest patched version.
  *Example:* `List installed software: dpkg -l; wmic product list; compare with the approved tool register.`  
  *Expected:* Only approved tools are installed. Each tool is at a supported and patched version.  
  *Refs:* nist_800_53: MA-3, MA-3(1), MA-3(2)


## MP

- [ ] **NIST-MP-001** Check that removable media is encrypted and controlled by policy  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds unencrypted or uncontrolled removable media that can carry data out of the organization.  
  *Steps:*
  1. Read the policy on removable media, such as USB drives and external disks.
  2. Check the endpoint protection for USB device control rules.
  3. Connect an unapproved USB drive to a test workstation. Note whether the system blocks or logs it.
  4. Check that approved drives use hardware or software encryption.
  5. Check the asset register for issued removable media.
  *Example:* `Plug a test USB stick into a managed workstation; check the endpoint detection log for the event; read the BitLocker To Go or LUKS status of an approved drive.`  
  *Expected:* The endpoint blocks or logs unapproved media. Approved media is encrypted. The asset register lists each issued device.  
  *Refs:* nist_800_53: MP-2, MP-4, MP-5, MP-7; cwe: CWE-311

- [ ] **NIST-MP-002** Check that decommissioned media is sanitized before disposal or reuse  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds storage media that keeps data after it leaves the organization.  
  *Steps:*
  1. Read the media sanitization procedure. Find the method for each media type.
  2. Check the disposal log for certificates of destruction or wipe records.
  3. Run a wipe on a lab drive with the approved tool. Try to recover data from the wiped drive.
  4. Make sure SSDs use a secure erase command or physical destruction.
  5. Make sure the disposal log links each record to the asset register.
  *Example:* `Wipe a lab drive: shred -vfz -n 3 /dev/sdX; or nvme format --ses=1 /dev/nvmeN; then try recovery with photorec.`  
  *Expected:* The wipe tool leaves no recoverable data. Each disposed device has a sanitization record. SSDs use the vendor secure erase or are destroyed.  
  *Refs:* nist_800_53: MP-6, MP-6(1), MP-6(2)


## PE

- [ ] **NIST-PE-001** Check physical access controls at the data center and server rooms  
  *Severity if fail:* High | *Type:* Manual  
  *Objective:* Finds entry points where a person without clearance can reach servers or network gear.  
  *Steps:*
  1. Walk the outer perimeter and note each door, loading dock and window.
  2. Check that each entry uses a badge reader, PIN pad or biometric lock.
  3. Try to follow a badged person through the door without a badge.
  4. Read the access list for the server room. Compare it with the list of people who need access.
  5. Check that the visitor log records the name, the sponsor and the time for each visitor.
  *Example:* `Read the badge system export; walk the entry with the facility manager; check the visitor log for the last 30 days.`  
  *Expected:* Every entry needs a credential. Tailgating fails or triggers an alert. The access list holds only current staff. The visitor log is complete.  
  *Refs:* nist_800_53: PE-2, PE-3, PE-3(1), PE-8; cwe: CWE-284

- [ ] **NIST-PE-002** Check the power, cooling and fire suppression of the server room  
  *Severity if fail:* Medium | *Type:* Manual, Config Review  
  *Objective:* Finds environmental weaknesses that can cause a prolonged outage.  
  *Steps:*
  1. Check that the UPS holds enough capacity for the rated load and the rated time.
  2. Check that the generator starts within the switchover time and that it has fuel.
  3. Read the temperature and humidity sensors. Compare the values with the equipment limits.
  4. Check the fire suppression type and the last test date.
  5. Check that water pipes do not run above or through the server racks.
  *Example:* `Read the UPS display and the BMS dashboard; check the generator run log; read the fire suppression test certificate.`  
  *Expected:* UPS and generator cover the rated load and switchover. Temperature and humidity are in range. Fire suppression passed its last test.  
  *Refs:* nist_800_53: PE-9, PE-10, PE-11, PE-13, PE-14


## PL

- [ ] **NIST-PL-001** Check that the system security plan matches the current system state  
  *Severity if fail:* Low | *Type:* Config Review  
  *Objective:* Finds gaps between the documented security controls and what is deployed.  
  *Steps:*
  1. Read the system security plan. Note the boundary, the data flows and the listed controls.
  2. Compare the boundary diagram with the current network topology.
  3. Pick five controls from the plan. Check that each is deployed as described.
  4. Note each difference between the plan and the current state.
  5. Check the last review date of the plan. It must be within the review period.
  *Example:* `Compare the plan boundary diagram with a live network scan: nmap -sn 10.0.0.0/24; compare the listed firewalls with the running rule sets.`  
  *Expected:* The plan matches the deployed system. Each sampled control works as described. The plan was reviewed within the policy period.  
  *Refs:* nist_800_53: PL-2, PL-2

- [ ] **NIST-PL-002** Check that rules of behavior are signed by all users before access  
  *Severity if fail:* Low | *Type:* Config Review  
  *Objective:* Finds users who have access but did not sign the rules of behavior.  
  *Steps:*
  1. List all active user accounts.
  2. Compare the list with the signed rules of behavior records.
  3. Note each user with no signed record or an expired record.
  4. Check that the rules cover acceptable use, data handling and incident reporting.
  *Example:* `Export the user list and the signed-rules tracker; find users with no match: comm -23 <(sort users.txt) <(sort signed.txt).`  
  *Expected:* Every active user has a signed and current rules of behavior record.  
  *Refs:* nist_800_53: PL-4, PL-4(1)


## PS

- [ ] **NIST-PS-001** Check that terminated staff lose all access on the same day  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds accounts and credentials that stay active after a person leaves the organization.  
  *Steps:*
  1. Read the termination checklist. Find the step that disables the account.
  2. Pick a sample of recent departures from the HR list.
  3. Check the account status and last logon date of each person in the identity system.
  4. Check that badges, VPN tokens and SSH keys were revoked.
  5. Check that shared accounts the person knew were changed.
  *Example:* `Cross-reference the HR departure list with the AD disabled-accounts list: Get-ADUser -Filter {Enabled -eq $true} -Properties LastLogonDate | Export-Csv; compare with HR export.`  
  *Expected:* Each departed person has a disabled account and no active badge, token or key. Shared secrets that the person knew are changed.  
  *Refs:* nist_800_53: PS-4, PS-4(2), PS-5; cwe: CWE-284, CWE-262

- [ ] **NIST-PS-002** Check that background screening covers all roles with privileged access  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds privileged users who were not screened or whose screening is out of date.  
  *Steps:*
  1. List the roles that the policy marks as needing a background screen.
  2. List the people who hold each role.
  3. For each person, check that a screening record exists and that it is within the renewal period.
  4. Note each person with no record or an expired record.
  *Example:* `Compare the privileged-role membership list with the HR screening tracker spreadsheet.`  
  *Expected:* Every person in a privileged role has a current screening record. No record is past the renewal date.  
  *Refs:* nist_800_53: PS-3, PS-3(3)


## PT

- [ ] **NIST-PT-001** Check the system processes only PII named in the privacy notice  
  *Severity if fail:* Medium | *Type:* Config Review, Code Review  
  *Objective:* Finds personal data collection that goes beyond what the notice tells the user.  
  *Steps:*
  1. Read the privacy notice. List the PII categories it names.
  2. Read the data flow diagram. List the PII fields that the system collects and stores.
  3. Compare the two lists. Note each field that the system collects but the notice does not name.
  4. Check that each named purpose in the notice matches a function in the system.
  5. Check that the system does not send PII to a third party that the notice does not name.
  *Example:* `Map the database columns that hold PII against the privacy notice categories; trace the data flow for each third-party API call.`  
  *Expected:* The system collects only the PII categories that the notice names. Each third-party data share is in the notice.  
  *Refs:* nist_800_53: PT-3, PT-4, PT-5; cwe: CWE-359

- [ ] **NIST-PT-002** Check that the system supports data subject access and deletion requests  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Finds gaps that stop the organization from answering a data subject request on time.  
  *Steps:*
  1. Submit a data subject access request for the test account.
  2. Check that the response includes all PII fields from the data flow diagram.
  3. Submit a deletion request for the test account.
  4. Check that the system removes or anonymizes all PII for the test account.
  5. Check the backup and log retention to find whether deleted PII stays in those stores.
  *Example:* `Use the self-service portal or the support process to request access and deletion; then search the database and logs for the test account name.`  
  *Expected:* The access response includes all stored PII. The deletion removes or anonymizes PII from primary stores. Backup retention policy is documented.  
  *Refs:* nist_800_53: PT-6, PT-6(1), PT-6(2)


## RA

- [ ] **NIST-RA-001** Check the vulnerability scan schedule and coverage of all assets  
  *Severity if fail:* Medium | *Type:* Config Review  
  *Objective:* Finds assets that the vulnerability scanner does not reach or scan on time.  
  *Steps:*
  1. List the scan targets and compare them with the full asset inventory.
  2. Note each asset that is not in a scan target group.
  3. Read the scan schedule. Make sure it runs at least as often as the policy requires.
  4. Read the last scan report. Note failed scans and hosts that did not respond.
  5. Make sure the scanner uses credentials for authenticated scans on internal hosts.
  *Example:* `Compare the scanner target list with the CMDB export; check the last scan date for each host: nessus-cli scan list; qualys-cli host list --last-scanned.`  
  *Expected:* Every asset in the inventory appears in a scan group. The scan ran within the policy period. Failed hosts have a follow-up ticket.  
  *Refs:* nist_800_53: RA-5, RA-5(2), RA-5(5); cwe: CWE-1059

- [ ] **NIST-RA-002** Check that critical and high vulnerabilities are fixed within the policy time  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds vulnerabilities that stay open past the remediation deadline.  
  *Steps:*
  1. Read the remediation time limits for each severity level.
  2. List the open vulnerabilities with a severity of critical or high.
  3. Note each one whose age is past the time limit.
  4. Look for an approved exception for each overdue item.
  5. Make sure each exception has an owner and an expiry date.
  *Example:* `Export the open findings: jira-cli search "project=VULN AND severity in (Critical,High) AND status != Done"; compare the creation date with the policy limit.`  
  *Expected:* No critical or high vulnerability is past its time limit without an approved and time-bound exception.  
  *Refs:* nist_800_53: RA-5, RA-5(6), SI-2


## SA

- [ ] **NIST-SA-001** Check the security flaw tracking tool and its link to the build  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds security flaws that are found but never tracked, assigned or fixed.  
  *Steps:*
  1. Find the tool that tracks security flaws for the system.
  2. Pick five flaws from scans and reviews of the last quarter.
  3. Look for each flaw in the tool with an owner, a severity and a status.
  4. Make sure the build or release step can see open flaws.
  5. Look for flaws that passed the fix time with no decision.
  *Example:* `Compare scanner exports with the ticket system: jira JQL labels = security AND status != Done; defectdojo findings list`  
  *Expected:* Each flaw has a record with an owner, a severity and a due date. The release step checks open flaws, and late flaws need a recorded decision.  
  *Refs:* nist_800_53: SA-15(2), SA-15, SA-11, SI-2

- [ ] **NIST-SA-002** Check the dynamic and interactive security tests in the development process  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds releases that only get static scans and never run tests on the running application.  
  *Steps:*
  1. Read the pipeline and find the dynamic analysis and interactive test steps.
  2. Look at the last three runs and the code and API coverage.
  3. Make sure the test target is a running build, not a mock.
  4. Open the findings and check that the results are stored.
  5. Check that high findings stop the release or need a signed exception.
  *Example:* `Look at ZAP, Burp or IAST agent runs in the pipeline logs; check agent coverage reports and the exception list`  
  *Expected:* Each release runs dynamic or interactive tests on a running build. The results are stored, and high findings block the release.  
  *Refs:* nist_800_53: SA-11(9), SA-11(8), SA-11(1), SA-15(7)

- [ ] **NIST-SA-003** Check that developer security testing runs and gets reviewed  
  *Severity if fail:* Medium | *Type:* Manual, Code Review  
  *Objective:* Find projects whose developer team runs SAST, DAST and SCA and whose findings reach a review record before release.  
  *Steps:*
  1. Request the developer security testing plan and the last three test reports.
  2. Confirm SAST, DAST, SCA and manual code review each appear with dates.
  3. Match findings to tickets and release approval records.
  4. Check that the test tool versions and rules are kept current.
  *Example:* `Request latest SAST report and the tracker links for high-severity findings`  
  *Expected:* Developer testing runs each release, findings reach a tracker, and the release record names the reviewer.  
  *Refs:* cwe: CWE-1053; nist_800_53: SA-11; other: NIST SSDF PW.7, NIST 800-115 115-5.2


## SC

- [ ] **NIST-SC-001** Review the lifecycle of cryptographic keys from creation to destruction  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds keys that are made weak, kept in clear text, never rotated or never destroyed.  
  *Steps:*
  1. List all keys: TLS, signing, data encryption, token and backup keys.
  2. Read where each key is created, who can read it and where it is stored.
  3. Look at the rotation date of each key.
  4. Revoke or rotate one test key and make sure the system keeps working.
  5. Check how the system gets back data if a user key is lost.
  *Example:* `Key inventory and rotation per provider — AWS: aws kms list-keys and aws kms get-key-rotation-status --key-id ID; Azure: az keyvault key list --vault-name VAULT and az keyvault key show --rotation-policy; GCP: gcloud kms keys list and gcloud kms keys describe KEY --location=L --keyring=R for rotationPeriod. Self-managed: vault read sys/keys/encryption; keytool -list -v`  
  *Expected:* Each key has an owner, a rotation date and protected storage. Rotation and revoke work, and the loss of a key does not cause data loss.  
  *Refs:* nist_800_53: SC-12, SC-12(1), SC-28(3), IA-13(1); cheatsheet: Key_Management_Cheat_Sheet

- [ ] **NIST-SC-002** Check that the system fails to a safe state when security fails  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds systems that open access or lose protection when a security function or boundary device fails.  
  *Steps:*
  1. List the security functions: authentication, authorization, filtering, logging and encryption.
  2. Stop or break one security function on a test system.
  3. Send a request that the function normally blocks.
  4. Make sure the system denies the request or stops, and does not allow it.
  5. Look for an alert, restore the function and make sure it works again.
  *Example:* `Stop the authorization service and call a protected API; stop the WAF or firewall rule engine; block the policy server`  
  *Expected:* When a security function fails the system denies access or stops in a known state. It sends an alert and keeps data safe.  
  *Refs:* nist_800_53: SC-24, SC-7(18), SI-17, SA-8(24); cwe: CWE-636

- [ ] **NIST-SC-003** Check that monitoring tools can see encrypted traffic where policy needs it  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds encrypted paths where attack tools and data loss tools are blind.  
  *Steps:*
  1. Read which traffic the policy says the monitoring tools must inspect.
  2. List where the system encrypts this traffic and who holds the keys.
  3. Send a test payload that the monitor must detect through the encrypted path.
  4. Look for the alert, or for the log of the decrypting proxy or host agent.
  5. Make sure the decrypting point is protected and logs access.
  *Example:* `Send the EICAR test string over HTTPS through the proxy; compare the IDS alerts with and without TLS inspection`  
  *Expected:* The test payload raises an alert on every required path. The point that decrypts traffic is protected and audited.  
  *Refs:* nist_800_53: SI-4(10), SC-8, SI-4(4)


## SI

- [ ] **NIST-SI-001** Check that old software versions are removed after an update  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds old vulnerable versions that stay on the system and can be started after an update.  
  *Steps:*
  1. Update a test component to the new version with the normal process.
  2. List the installed versions of the component, images and packages.
  3. Look for old binaries, libraries, containers and rollback copies.
  4. Try to start the old version.
  5. Read the rule that sets how long a rollback copy may stay.
  *Example:* `dpkg -l | grep PKG; docker images; find / -name 'libssl*' 2>/dev/null; kubectl get rs -A`  
  *Expected:* After the update only the new version stays active. Old copies are removed or locked after the set rollback time.  
  *Refs:* nist_800_53: SI-2(6), SI-2, SA-22; cwe: CWE-1104

- [ ] **NIST-SI-002** Check that integrity violations create an audit record and a response  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds changed files or software that raise no alert and start no action.  
  *Steps:*
  1. List the files, packages and settings that the integrity tool watches.
  2. Change one watched test file on a test system.
  3. Look for an audit record with the actor, the time and the file.
  4. Look for the alert and the automatic action that the policy sets.
  5. Restore the file and make sure the tool reports the clean state.
  *Example:* `aide --check; tripwire --check; auditctl -w /etc/TESTFILE -p wa; sigcheck -h FILE`  
  *Expected:* The tool detects the change and records it. It sends an alert, and the set response, such as restore or isolate, starts.  
  *Refs:* nist_800_53: SI-7(8), SI-7(5), SI-7, AU-2

- [ ] **NIST-SI-003** Check the manual override of input validation  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds override functions that let a user skip validation without a limit or a record.  
  *Steps:*
  1. Search the system for functions that skip or relax input validation.
  2. List the roles that can use each override.
  3. Use an override with a test account that has the right.
  4. Try the same override with an ordinary account.
  5. Look for an audit record of each use.
  *Example:* `Search the code and settings for validate=false, skip_validation, force and import-without-check options`  
  *Expected:* Only named roles can use an override. Each use is limited to defined inputs and creates an audit record.  
  *Refs:* nist_800_53: SI-10(1), SI-10, AU-12; cwe: CWE-20

- [ ] **NIST-SI-004** Check the self-test of security functions at start-up and on a schedule  
  *Severity if fail:* Medium | *Type:* Config Review, Manual  
  *Objective:* Finds security functions that fail silently, such as a broken filter or a stopped log agent.  
  *Steps:*
  1. List the security functions that need a regular test, such as logging, filtering and encryption.
  2. Read when the system tests them and who gets the result.
  3. Break one function on a test system.
  4. Wait for the next test run and look for the alert.
  5. Make sure the result is stored and reported.
  *Example:* `Stop the antivirus service; remove a firewall rule; look at the health check and the alert in the monitoring tool`  
  *Expected:* The system finds a failed security function in the set time. It alerts the named receiver and keeps the test result.  
  *Refs:* nist_800_53: SI-6, SI-4(5), SA-11

- [ ] **NIST-SI-005** Check malicious code protection at the entry and exit points  
  *Severity if fail:* High | *Type:* Config Review, Manual  
  *Objective:* Finds paths where files or messages enter or leave with no malware scan.  
  *Steps:*
  1. List the entry and exit points: upload, email, API, download and removable media.
  2. Send the EICAR test file through each entry point.
  3. Look for the block, the quarantine and the alert.
  4. Check the date of the last signature or rule update of each scanner.
  5. Make sure the update runs by itself.
  *Example:* `curl -F file=@eicar.com https://HOST/upload; clamscan eicar.com; check the scanner update log`  
  *Expected:* Every entry and exit point blocks or quarantines the test file and raises an alert. Scanners update by themselves.  
  *Refs:* nist_800_53: SI-3, SI-4(5); cwe: CWE-434

- [ ] **NIST-SI-006** Check software and firmware integrity through installed-base check  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Find systems whose installed software and firmware is matched to a signed baseline on a routine cadence.  
  *Steps:*
  1. Request the asset inventory with installed software and firmware versions.
  2. Compare each row to the vendor signed baseline.
  3. Record any drift and the ticket that handles it.
  4. Check the cadence of the integrity check and the alert on unapproved change.
  *Example:* `For 20 assets, pull installed build and match to the vendor manifest`  
  *Expected:* Each asset matches the signed baseline, drift is tracked, and the cadence fires at the stated interval.  
  *Refs:* cwe: CWE-345, CWE-347; nist_800_53: SI-7; other: NIST CSF 2.0 PR.DS-01


## SR

- [ ] **NIST-SR-001** Check that third-party components have a software bill of materials  
  *Severity if fail:* Medium | *Type:* Config Review, Automated  
  *Objective:* Finds software and firmware with unknown components that cannot be checked for vulnerabilities.  
  *Steps:*
  1. List the systems that the organization builds or buys.
  2. For each system, find the software bill of materials.
  3. Note each system with no SBOM or an SBOM older than the last release.
  4. Pick a sample of SBOM entries and check them against the vulnerability database.
  5. Make sure the SBOM format is machine-readable, such as SPDX or CycloneDX.
  *Example:* `syft packages ./app -o cyclonedx-json > sbom.json; grype sbom:sbom.json; compare with the vendor-provided SBOM.`  
  *Expected:* Each system has a current and machine-readable SBOM. The SBOM entries match the installed components.  
  *Refs:* nist_800_53: SR-4, SR-4(3), SR-4(4)

- [ ] **NIST-SR-002** Check that supplier access and code contributions go through a review gate  
  *Severity if fail:* High | *Type:* Config Review  
  *Objective:* Finds supplier access paths that bypass the review process and can introduce malicious code.  
  *Steps:*
  1. List the suppliers with access to source code, build systems or production systems.
  2. Check that each supplier account uses MFA and is scoped to only the needed repositories.
  3. Check the code review workflow. Make sure no external contributor can merge without an internal review.
  4. Check the build pipeline for steps that pull code from supplier-owned repositories.
  5. Look at the audit log for supplier commits or deployments in the last 90 days.
  *Example:* `List the GitHub outside collaborators: gh api orgs/{org}/outside_collaborators; check the branch protection rules for required reviews.`  
  *Expected:* Supplier accounts use MFA and least privilege. No external commit merges without an internal review. Build inputs from suppliers are pinned and checked.  
  *Refs:* nist_800_53: SR-3, SR-6, SR-6(1), SR-3; cwe: CWE-829

- [ ] **NIST-SR-003** Check supplier risk assessment and ongoing monitoring  
  *Severity if fail:* Medium | *Type:* Manual  
  *Objective:* Find organizations whose critical suppliers have a documented risk assessment and a routine monitoring cadence.  
  *Steps:*
  1. List the critical suppliers and their category of service.
  2. Read the latest risk assessment on each, with findings and mitigations.
  3. Check the monitoring cadence and the trigger for a reassessment.
  4. Match any recent supplier incident to the risk register update.
  *Example:* `Request supplier register and the latest due-diligence packet for a critical vendor`  
  *Expected:* Each critical supplier has a current assessment, a monitoring cadence, and the register tracks changes.  
  *Refs:* cwe: CWE-1357; nist_800_53: SR-3, SR-6; other: NIST CSF 2.0 GV.SC-01
