# MITRE ATT&CK Coverage Matrix

## Purpose

This matrix maps the Mini SOC Lab's retained telemetry and validated detections
to MITRE ATT&CK Enterprise behaviors. It is an evidence register, not a claim
that malicious activity occurred and not a checklist claiming complete ATT&CK
coverage.

ATT&CK describes adversary behavior:

- A **tactic** describes the adversary's objective, such as Credential Access.
- A **technique** describes a general method used to achieve an objective.
- A **sub-technique** describes a more specific implementation of a technique.

An alert can carry an ATT&CK label without proving that the full behavior
occurred. This matrix therefore separates vendor-provided mappings from
analyst-validated coverage.

## Coverage States

| State | Meaning |
|---|---|
| Telemetry available | The lab collects fields relevant to the behavior, but no suitable detection has been validated. |
| Detection observed | A rule or alert containing the mapping fired, but the available test did not reproduce the complete ATT&CK behavior. |
| Behavior validated | Retained evidence demonstrates the behavior described by the technique, even if the activity was an authorized benign test. |
| Insufficient evidence | A possible behavior is suggested, but the retained evidence does not support a defensible mapping. |
| Gap | Required telemetry or detection coverage has not been implemented. |

These states describe defensive validation maturity. They do not classify an
event as benign or malicious; that determination belongs in the associated
triage record.

## Current Coverage

| Tactic | Technique | Platform | Lab data and detection | Mapping source | Validated state | Evidence-based assessment |
|---|---|---|---|---|---|---|
| Credential Access | [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Linux | Ubuntu `journald`/`sshd`; Wazuh rule `5710` | Wazuh alert | Detection observed | Rule `5710` carried this mapping, but the lab generated one invalid-user attempt with authentication disabled. ATT&CK describes password guessing as systematic, repetitive, or iterative password attempts, so the complete behavior was not validated. |
| Lateral Movement | [T1021.004 — Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/) | Linux | Ubuntu `journald`/`sshd`; Wazuh rule `5710` | Wazuh alert | Telemetry available | The event proves visibility into an SSH connection attempt. It did not use a valid account, establish a session, or move between compromised systems, so lateral movement was not validated. |
| Execution | [T1059.003 — Command and Scripting Interpreter: Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Windows | Sysmon process telemetry; Wazuh `Suspicious Windows cmd shell execution` alert | Analyst mapping from retained process evidence | Behavior validated | The retained event shows `cmd.exe` launching the documented `wevtutil.exe` and `findstr.exe` validation sequence. This validates command-shell telemetry and detection, not malicious intent. |
| Execution | [T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Windows | Sysmon Event ID 1 process telemetry; custom Wazuh rule `100100`, level `5` | Analyst mapping encoded in a controlled custom rule | Behavior validated | Lesson 7 Sysmon record `5154` proved endpoint telemetry but produced no visible alert. After rule `100100` was added in Lesson 8, the exact marker `SOC-LAB-LESSON8-T1059-001` generated Sysmon record `65220` and a live Wazuh alert on 2026-09-15 at 14:24:49.697 dashboard time. Control record `65365` used a different marker and produced no rule `100100` alert in a bounded Wazuh search. The retained evidence validates controlled PowerShell execution and both expected-match and expected-nonmatch paths. |
| Persistence, Privilege Escalation | [T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Windows | Sysmon Event ID 13 Registry telemetry; native Wazuh rule `92302`, level `6` | Wazuh alert corroborated by analyst-controlled simulation | Behavior validated | Lesson 10 created one temporary current-user `Run` value named `SocLabLesson10` with a harmless marker command. Sysmon record `101507` captured the `SetValue` operation from `reg.exe`, and Wazuh generated rule `92302` with the expected `T1547.001` mapping. Cleanup verification proved that the value was removed and the marker file was not created. |
| Defense Impairment, Persistence | [T1112 — Modify Registry](https://attack.mitre.org/techniques/T1112/) | Windows | Sysmon Event ID 1 and 13 telemetry; native Wazuh rule `92041`, level `10` | Wazuh alert, confirmed in the Lesson 11 investigation | Behavior validated | Rule `92041` mapped the Lesson 10 `reg.exe` command to this technique, and Sysmon records `101505` and `101507` show the command and the Registry value it set. The same rule also carried `T1027` (Obfuscated Files or Information), which the evidence does not support because the command is plain text. In Lesson 14, Sysmon record `109058` shows `reg.exe` setting the `SocLabCapstone` Run value. That mapping is an analyst assessment of the event, not a retained alert. |
| Stealth | [T1070.004 — Indicator Removal: File Deletion](https://attack.mitre.org/techniques/T1070/004/) | Windows | Sysmon process telemetry; Wazuh rule `92021`, level `3` | Wazuh alert | Detection observed | Wazuh recorded the separate event on 2026-09-02 at 12:59:53.122 in the dashboard (Sysmon record `8222`). The Wazuh-agent parent launched PowerShell and removed its temporary `secpol.cfg` file, satisfying the vendor mapping. This was benign agent maintenance, not the Lesson 7 marker, and it does not establish detection coverage for `T1059.001`. |

## Lesson 7 Detection-Coverage Finding

The controlled PowerShell test separates two defensive capabilities that are
often described together:

1. **Telemetry coverage:** Sysmon recorded that `powershell.exe` ran, including
   its command line and parent process.
2. **Detection coverage:** No visible Wazuh alert was produced for that specific
   benign marker.

In practical terms, the endpoint recorded the activity, but the current Wazuh
rules did not turn that activity into a visible alert. This is a detection or
rule-matching opportunity rather than evidence that endpoint collection failed.
It became the starting point for the custom rule written in Lesson 8.

The Wazuh-agent `secpol.cfg` deletion is documented as a separate observation. It
shows that another PowerShell-associated Sysmon event can satisfy an existing
Wazuh rule, but it must not be presented as the result of the controlled
PowerShell marker.

## Lesson 8 Detection Follow-Through

Custom rule `100100` converts the Lesson 7 finding into a narrowly scoped
detection. It requires both a Sysmon process-creation event for
`powershell.exe` and the exact marker `SOC-LAB-LESSON8-T1059-001`. The positive
test produced a live level `5` Wazuh alert from agent `001` (`SOC-WIN11`) and
preserved the process image, command line, parent process, rule metadata, and
`T1059.001` mapping. The expected-nonmatch control used the same PowerShell
image with a different marker. Sysmon record `65365` proves that the control
event occurred, while the bounded Wazuh search returned no rule `100100`
results. Together, these tests validate the intended narrow matching behavior.

## Lesson 10 Controlled Persistence Validation

The authorized Lesson 10 simulation created a temporary value named
`SocLabLesson10` under the current user's Registry Run key. The value contained
the deterministic marker `SOC-LAB-LESSON10-T1547-001` and a harmless command
that would have created a text file only after a future logon. No logoff or
restart occurred during the test.

Sysmon Event ID `13`, record `101507`, captured `reg.exe` setting the value.
Wazuh rule `92302`, level `6`, generated an alert carrying the vendor mapping
`T1547.001`. Unlike earlier entries where the available evidence supported only
telemetry or a vendor tag, this controlled procedure reproduced the Registry
Run key behavior itself. The value was then deleted; a subsequent Registry
query returned not found, and a filesystem check confirmed that the marker
file did not exist. The coverage state is therefore **Behavior validated** for
this bounded variation.

## Evidence Register

| Evidence | Supports |
|---|---|
| [`lesson-05-wazuh-linux-ssh-validation.png`](../screenshots/lesson-05-wazuh-linux-ssh-validation.png) | Rule `5710`, Wazuh-provided ATT&CK tags, source, account, and SSH failure details |
| [`lesson-06-linux-alert-surrounding-events.png`](../screenshots/lesson-06-linux-alert-surrounding-events.png) | Linux alert scope and absence of visible successful follow-on authentication |
| [`lesson-04-wazuh-sysmon-event-validation.png`](../screenshots/lesson-04-wazuh-sysmon-event-validation.png) | Windows command line, parent process, marker, and Sysmon telemetry |
| [`lesson-06-windows-alert-surrounding-events.png`](../screenshots/lesson-06-windows-alert-surrounding-events.png) | Windows process sequence and surrounding-event scope |
| [`lesson-06-alert-triage-worksheet.md`](../incident-reports/lesson-06-alert-triage-worksheet.md) | Analyst context, scope, dispositions, limitations, and responses |
| [`lesson-07-sysmon-powershell-marker.png`](../screenshots/lesson-07-sysmon-powershell-marker.png) | Local Sysmon Event ID 1, record `5154`, `powershell.exe` command line, unique Lesson 7 marker, and `cmd.exe` parent |
| [`lesson-07-wazuh-rule-92021-t1070-004.pdf`](evidence/lesson-07-wazuh-rule-92021-t1070-004.pdf) | Wazuh agent `001`, `SOC-WIN11`, Sysmon Event ID 1 record `8222`, `secpol.cfg` removal command, Wazuh-agent parent process, rule `92021`, level `3`, and vendor mapping `T1070.004` |
| [`lesson-08-wazuh-rule-100100-t1059-001-positive-match.pdf`](evidence/lesson-08-wazuh-rule-100100-t1059-001-positive-match.pdf) | Wazuh agent `001`, `SOC-WIN11`, exact Lesson 8 marker, Sysmon Event ID 1 record `65220`, `cmd.exe` parent, rule `100100`, level `5`, and analyst mapping `T1059.001` |
| [`lesson-08-sysmon-control-event-id-1.png`](../screenshots/lesson-08-sysmon-control-event-id-1.png) | Local Sysmon Event ID 1 record `65365`, the nonmatching marker `SOC-LAB-LESSON8-CONTROL-001`, PowerShell image and command line, and `cmd.exe` parent |
| [`lesson-08-wazuh-rule-100100-negative-control-no-alert.png`](../screenshots/lesson-08-wazuh-rule-100100-negative-control-no-alert.png) | Bounded Wazuh Threat Hunting query for agent `001` and rule `100100` returning no results during the control-test window |
| [`lesson-10-wazuh-rule-92302-t1547-001-registry-run-alert.pdf`](evidence/lesson-10-wazuh-rule-92302-t1547-001-registry-run-alert.pdf) | `SOC-WIN11`, Sysmon Event ID `13` record `101507`, `reg.exe`, the `SocLabLesson10` Run value, marker command, native Wazuh rule `92302`, level `6`, and vendor mapping `T1547.001` |
| [`lesson-10-registry-run-key-simulation.md`](../simulations/lesson-10-registry-run-key-simulation.md) | Authorized simulation scope, execution procedure, detection result, limitations, and verified Registry and filesystem cleanup |
| [`lesson-11-wazuh-rule-92041-registry-process-alert.json`](evidence/lesson-11-wazuh-rule-92041-registry-process-alert.json) | `SOC-WIN11`, Sysmon Event ID `1` record `101505`, `reg.exe` command line, `cmd.exe` parent, rule `92041`, level `10`, and vendor mappings `T1112` and `T1027` |
| [`lesson-11-registry-run-key-investigation.md`](../incident-reports/lesson-11-registry-run-key-investigation.md) | Why `T1112` and `T1547.001` are supported, and why `T1027` and `T1105` are not |
| [`lesson-14-wazuh-rule-92302-registry-run-alert.json`](evidence/lesson-14-wazuh-rule-92302-registry-run-alert.json) | `SOC-WIN11`, Sysmon Event ID `13` record `109058`, `reg.exe`, and the `SocLabCapstone` Run value |
| [`lesson-14-powershell-run-key-capstone.md`](../incident-reports/lesson-14-powershell-run-key-capstone.md) | `T1112` as an analyst assessment of record `109058`, with the process chain and cleanup |

The Lesson 7 PowerShell Event ID 1 now has sanitized public screenshot evidence.
The separate rule `92021` observation is retained as a three-page PDF export so
the process, parent-process, rule, severity, and ATT&CK fields remain readable
in one evidence artifact. The Lesson 8 positive-match result is retained in a
separate three-page PDF so it cannot be confused with the earlier agent
maintenance event.

## Mapping Rules

Future entries must follow these rules:

1. Link every technique to the official ATT&CK page.
2. Identify whether the mapping came from Wazuh, another detection source, or
   analyst interpretation.
3. Cite retained evidence for every claimed coverage state.
4. Do not equate a tool name, protocol, or alert tag with complete adversary
   behavior.
5. Do not classify authorized testing as malicious merely because its behavior
   maps to ATT&CK.
6. Downgrade the state when the evidence does not establish required elements
   such as repetition, valid credentials, execution, persistence, or lateral
   movement.

## Current Gaps and Next Validation Opportunities

- Generate a bounded password-guessing simulation only after defining a safe
  threshold, account-lockout protections, and cleanup procedure.
- Extend PowerShell coverage beyond the deterministic lab marker only after
  defining additional behaviors, test cases, and false-positive boundaries.
- Extend persistence coverage to another bounded Windows or Linux mechanism
  only after defining its safety boundaries and cleanup checks.
- Record ATT&CK version or access date when the matrix is finalized because
  technique definitions and detection guidance evolve.

## Official References

- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)
- [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [T1021.004 — SSH](https://attack.mitre.org/techniques/T1021/004/)
- [T1059.003 — Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [T1070.004 — File Deletion](https://attack.mitre.org/techniques/T1070/004/)
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [T1112 — Modify Registry](https://attack.mitre.org/techniques/T1112/)

Technique names and descriptions were reviewed against the live official
ATT&CK pages on 2026-09-10. `T1112` was added and all tactic names were checked
against ATT&CK v20.2 on 2026-12-27.
