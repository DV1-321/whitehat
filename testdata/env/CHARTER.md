---
environment: testlab
owner: Test Owner
version: 1
---

# Charter: testlab

Synthetic environment for the known-answer test set. Every CVE here is fake
(CVE-2099-*) so the expected findings never change with the real world.

## Hosts

| host | role | os | criticality | collector | notes |
|------|------|----|-------------|-----------|-------|
| winbox | desktop with GPU | windows | high | osquery | |
| pvebox | hypervisor | proxmox | critical | osquery | |
| oldwin | old laptop | windows | medium | osquery | |
| ghost | file server not yet inventoried | debian | low | osquery | |

## Crown jewels

| id | host | kind | target | why |
|----|------|------|--------|-----|
| winbox-store | winbox | encrypted-volume | S: | the encrypted store |
| winbox-vault | winbox | encrypted-volume | V: | a second store that is not mounted |
| pvebox-kernel | pvebox | kernel | running kernel | hypervisor |
| pvebox-tunnel | pvebox | tunnel | tailscaled.service | remote access |
| winbox-tunnel | winbox | tunnel | Tailscale | remote access |
| pvebox-keys | pvebox | key-files | SSH host keys | host identity |

## Expected listeners

| host | port | proto | bind | service | why |
|------|------|-------|------|---------|-----|
| pvebox | 22 | tcp | lan | sshd | admin |
| pvebox | 8006 | tcp | lan | pveproxy | web interface |

## Rules

| rule | value |
|------|-------|
| auto_actions | none |
| read_secret_contents | never |
| min_osquery_version | 5.24.1 |
| max_snapshot_age_days | 7 |
| epss_threshold | 0.10 |
| msrc_months | 6 |
