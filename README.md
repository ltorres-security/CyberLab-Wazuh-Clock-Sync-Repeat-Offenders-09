# CyberLab 09: Clock Sync and Repeat Offenders in Wazuh Active Response

## Objective

Lab 08 left two open items: the victim VM's clock had drifted about 78 minutes, and every IP block lasted the same fixed time. This lab fixes both:

1. Diagnose and permanently fix the clock drift with `chrony`.
2. Make Wazuh active response escalate: the second block of the same IP lasts longer than the first (`repeated_offenders`).

## Environment

| Machine | Role | IP |
|---|---|---|
| Wazuh server (4.14.11 all-in-one OVA) | Manager / SIEM | 192.168.56.103 |
| Ubuntu 26.04.1 LTS (`ubuntu-victim`) | Wazuh agent, SSH target | 192.168.56.101 |
| Kali Linux | Attacker (Hydra) | 192.168.56.102 |

Network: VirtualBox host-only, 192.168.56.0/24. Builds on [Lab 07](https://github.com/ltorres-security/CyberLab-Wazuh-SIEM-Detection-07) (custom rule 100002) and [Lab 08](https://github.com/ltorres-security/CyberLab-Wazuh-Active-Response-08) (firewall-drop active response).

## Part 1: Diagnosing the clock drift

Wazuh correlates events by the time the manager receives them, but logs, alerts and block timestamps are only trustworthy if every machine agrees on the time. In Lab 08 the Ubuntu VM was about 78 minutes behind.

Symptoms on `ubuntu-victim`:

```text
$ timedatectl
Local time: ... 19:00:24      (real time was about 20:16)
System clock synchronized: no
NTP service: active

$ chronyc tracking
System time     : 4563.61 seconds slow of NTP time

$ chronyc sources -v
^* ntp-nts-3.ps6.canonical.com    (Reach 377)
```

Findings:

- Ubuntu 26.04 uses **chrony**, not `systemd-timesyncd` (`timesync-status` fails with "systemd-timesyncd not available").
- chrony was healthy: `Reach 377` means the last 8 polls to the NTP source all succeeded, and `^*` marks the selected source.
- The clock was **76 minutes** off and chrony was not correcting it.

## Part 2: Root cause

The default `/etc/chrony/chrony.conf` contains:

```text
makestep 1 3
```

This lets chrony **step** the clock (jump it instantly) only during the **first 3 updates** after start, and only if the offset is above 1 second. After that it will only slew (speed up or slow down gently), which would take many hours to fix 76 minutes. A VirtualBox VM that is paused by its host falls behind long after chrony started, so the 3 allowed steps were already used.

After a manual `sudo chronyc makestep` the time was correct, but `timedatectl` still reported `System clock synchronized: no` until chrony was restarted with the new configuration.

## Part 3: The fix

The main config already includes `confdir /etc/chrony/conf.d`, so I added a drop-in instead of editing the package-owned file:

```text
# /etc/chrony/conf.d/cyberlab-makestep.conf
# CyberLab 09: lab VMs get paused by the host and fall behind.
# Allow chrony to step the clock whenever the offset exceeds 1 second.
makestep 1 -1
```

Then `sudo systemctl restart chrony`. After the restart `timedatectl` showed `System clock synchronized: yes`.

### Proof: the clock now corrects itself

I deliberately set the clock 30 minutes back with `date -s "30 minutes ago"` and watched it recover.

![chrony autocorrects clock drift](screenshots/01_ubuntu_chrony_autocorrects_clock_drift.png)

The clock jumped back from 19:52:11 to 20:22:16 within 5 seconds, and `chronyc tracking` then reported the system only 0.000347 s fast.

## Part 4: Repeat offenders

Goal: first block 120 s, then longer for the same IP.

The Wazuh `repeated_offenders` option takes a comma-separated list of timeouts **in minutes** (maximum 5 entries). I tried it first in the **manager's** `ossec.conf`, inside the `<active-response>` block for rule 100002:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100002</rules_id>
  <timeout>120</timeout>
  <repeated_offenders>3,6</repeated_offenders>
</active-response>
```

### Result: the directive was ignored

Two Hydra attacks from Kali produced two blocks of the same length:

![both blocks lasted 120 seconds](screenshots/02_ubuntu_blocks_both_120s_directive_ignored.png)

| Block | Start | End | Duration |
|---|---|---|---|
| 1 | 20:31:33 | 20:33:34 | about 120 s |
| 2 | 20:34:48 | 20:36:48 | about 120 s |

No escalation. Worse, `wazuh-analysisd -t` printed `CONFIG OK`, so **the manager's validator does not flag a directive in the wrong place**. A green config check does not prove the setting is active.

### Correction

The Wazuh 4.14 documentation states that `repeated_offenders` is read by the **agent**, because the agent is the one that tracks how many times it blocked each IP. I removed the line from the manager:

```bash
sudo sed -i '/<repeated_offenders>3,6<\/repeated_offenders>/d' /var/ossec/etc/ossec.conf
sudo grep -c "repeated_offenders" /var/ossec/etc/ossec.conf   # 0
sudo /var/ossec/bin/wazuh-analysisd -t                        # CONFIG OK
sudo systemctl restart wazuh-manager
```

and added it to the existing `<active-response>` block in the **agent's** `/var/ossec/etc/ossec.conf` on `ubuntu-victim` (backup taken first as `ossec.conf.bak-lab09`):

![agent ossec.conf with repeated_offenders](screenshots/03_ubuntu_agent_ossec_conf_repeated_offenders.png)

### Result: the block time escalates

![blocks escalate from 120 s to 180 s](screenshots/04_ubuntu_blocks_escalate_120s_then_180s.png)

| Block | Start | End | Duration | Configured |
|---|---|---|---|---|
| 1 | 20:44:32 | 20:46:33 | 121 s | `timeout` = 120 s |
| 2 | 20:48:50 | 20:51:51 | 181 s | `repeated_offenders` first value = 3 min |

The `timeout` value applies only to the first offense; later offenses use the `repeated_offenders` list in order. The extra second on each block comes from the active-response check interval.

## Conclusion

- The clock drift was not a chrony failure. The default `makestep 1 3` simply cannot recover a VM that is paused after startup. A one-line drop-in fixed it and the fix survives reboots.
- Repeat-offender escalation works: 120 s, then 181 s for the same attacker IP.
- Two practical lessons: configuration placement matters as much as syntax, and a passing validator is not proof that a setting is applied. Only an end-to-end test shows that.

## Limitations and caveats

- `makestep 1 -1` is appropriate for lab VMs. On production servers an unlimited step can make logs and time-sensitive services jump, so a bounded `makestep` is the safer choice there.
- The repeat-offender counter lives in the agent, so it resets when the agent restarts.
- Only the second offense was tested (3 minutes). The third value (6 minutes) was configured but not exercised.
- Blocking source IPs is reactive containment. As Lab 08 showed, it does not undo a password that Hydra already found before the block.
- The 120 s and 3 min values are short on purpose, to keep the lab fast. Real deployments would use much longer timeouts and an allowlist for trusted addresses.

## Skills demonstrated

Time synchronization troubleshooting (chrony), Wazuh active response tuning, configuration validation limits, controlled attack testing, evidence-based documentation.
