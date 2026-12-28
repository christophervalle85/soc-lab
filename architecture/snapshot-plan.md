# Virtual-Machine Snapshot Plan

## Wazuh Server

- [x] `01-clean-os` — updated Ubuntu ARM64 baseline with validated SSH and
  networking, before Wazuh installation
- [x] `02-wazuh-installed` — verified Wazuh manager, indexer, dashboard,
  Filebeat, ports, and Mac dashboard access
- [x] `03-before-custom-rules` — powered-off Wazuh server checkpoint created
  after endpoint enrollment and before Lesson 8 custom-rule changes
- [x] `04-custom-rule-validated` — powered-off Wazuh server checkpoint created
  after rule `100100`, positive-match, and expected-nonmatch validation

## Windows Endpoint

- [x] `01-clean-windows` — updated Windows 11 ARM64 baseline with VMware Tools,
  SSH, both network adapters, internet access, and Wazuh reachability validated
- [x] `02-sysmon-installed` — Sysmon 15.21 ARM64 service, driver,
  configuration, and Operational event logging validated
- [x] `03-wazuh-agent-installed` — enrolled Wazuh agent, Sysmon event-channel
  collection, active dashboard status, and end-to-end telemetry validated
- [x] `04-before-simulation` — created on 2026-09-23, before the Lesson 10
  Registry Run-key simulation
- [x] `lesson-14-before-capstone` — created on 2026-09-26, before the Lesson 14
  capstone command

## Ubuntu Endpoint

- [x] `01-clean-ubuntu` — fresh Ubuntu 24.04.4 ARM64 installation with static
  lab networking and key-based SSH validated
- [x] `02-updated` — current Ubuntu updates applied; post-reboot identity,
  routing, SSH, DNS, and outbound HTTPS validated
- [x] `03-wazuh-agent-installed` — Wazuh agent `4.14.7-1` active and
  controlled SSH authentication telemetry validated as rule `5710`
- `04-before-simulation`

## Rules

- Take a snapshot before major configuration changes.
- Take a snapshot before controlled simulations.
- Use descriptive names.
- Record why each snapshot was created.
- Confirm that restoration works before relying on snapshots.
- Do not treat snapshots as backups.
