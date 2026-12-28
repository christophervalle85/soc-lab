# Mini SOC Lab

A small security operations lab for practicing an analyst's work from end to end: collect logs, write detections, investigate the alerts, and record what the evidence does and doesn't show.

![A Wazuh event from the Windows endpoint, showing the command line, file hash and parent process that Sysmon recorded](screenshots/lesson-04-wazuh-sysmon-event-validation.png)

[Wazuh](https://wazuh.com/) collects logs from a Windows 11 machine running Sysmon and from an Ubuntu machine. Every simulation uses harmless commands and stays inside the lab.

## Start here

| Read | What it covers |
|---|---|
| [Capstone case](incident-reports/lesson-14-powershell-run-key-capstone.md) | Two alerts traced to one command. Process GUIDs link PowerShell to `reg.exe` and to the Registry Run key it changed. |
| [A severity 15 false alarm](incident-reports/lesson-11-registry-run-key-investigation.md) | An alert labeled as a tool transfer turned out to come from the investigation's own PowerShell query. |
| [Tuning that alert](docs/detection-tuning-validation.md) | A narrow rule lowers the known harmless pattern to level 3. A script with a different name still alerts at level 15. |
| [Closing a detection gap](docs/custom-wazuh-rule-development.md) | Sysmon recorded a PowerShell test that raised no visible alert, so a custom rule was written and tested with a match and a non-match. |
| [The same rule in Sigma](docs/sigma-detection-engineering.md) | A portable version, translated to an OpenSearch query and tested with one matching and one non-matching sample event. |
| [ATT&CK coverage](docs/mitre-attack-coverage.md) | Techniques from Lessons 5 to 10, what the evidence supports, and where an alert's label claims more than the evidence shows. |

## The lab

| System | Operating system | vCPU | RAM | Disk |
|---|---|---:|---:|---:|
| Wazuh server | Ubuntu Server 24.04 LTS ARM64 | 4 | 8 GB | 60 GB |
| Windows endpoint | Windows 11 ARM64 | 4 | 5 GB | 64 GB |
| Linux endpoint | Ubuntu 24.04 LTS ARM64 | 2 | 3 GB | 40 GB |

The machines run in VMware Fusion on an Apple silicon Mac, on a host-only network that my home network cannot reach. A separate adapter gives them internet access for updates and can be switched off during a simulation. See the [network plan](architecture/network-plan.md) and [safety boundaries](docs/safety-boundaries.md).

## Summarize alerts

A read-only Python tool turns Wazuh alert JSON into a short summary. It needs Python 3.11 or newer and no other packages.

```bash
python3 automation/wazuh_alert_summary.py sample-data/wazuh-alerts-example.json
```

Run its tests with:

```bash
python3 -m unittest discover -s tests
```

[How it handles missing fields and bad files](docs/python-alert-automation.md)

## Limits

- The tests use known markers in a controlled lab. The custom PowerShell rule matches one marker and is not a general PowerShell detection.
- The published evidence is a reviewed selection, not a full record of each machine. Matching hashes show that exported files were copied intact, not a legal chain of custody.
- Some screenshots are cropped or have a gray box where something unrelated was on screen.

## All documentation

- **Setup:** [Wazuh server](docs/wazuh-server-deployment.md), [Windows endpoint](docs/windows-endpoint-deployment.md), [Linux endpoint](docs/linux-endpoint-deployment.md), [host computer](docs/host-specifications.md)
- **Design:** [objectives](docs/lab-objectives.md), [data flow](architecture/data-flow.md), [resources](architecture/resource-plan.md), [snapshots](architecture/snapshot-plan.md)
- **Exercises:** [alert triage worksheet](incident-reports/lesson-06-alert-triage-worksheet.md), [Run key simulation](simulations/lesson-10-registry-run-key-simulation.md), [capstone plan](simulations/lesson-14-capstone-plan.md)
- **Evidence records:** [Lesson 11](docs/evidence/lesson-11-evidence-manifest.md), [Lesson 14](docs/evidence/lesson-14-evidence-manifest.md)
