[README.md](https://github.com/user-attachments/files/37015575/README.md)
# Industrial cyber resilience testbed

**A simulated water plant for measuring how an industrial network copes with failures, tampering and lost data.**

Three software controllers (PLCs, programmable logic controllers) run tanks and pumps. They sit in a five-zone network behind a deny-by-default firewall, watched by a health monitor and protected by a signed backup vault. One command breaks the plant in a dozen ways and measures what happens.

> Everything here is simulated on one computer with synthetic data. The controllers are software models, the networks have no route to the internet, and nothing connects to real equipment.

**[▶ Open the interactive status page](https://josehernandez-git.github.io/cyber-resilience-testbed/)**

![Status page showing three tank levels and the five network zones](docs/img/dashboard.png)

## Results

| Question | Measured |
|---|---|
| What can reach what? | Unneeded network paths open between zones fell from **23 to 0** of the 32 paths tested. All 9 needed paths kept working. |
| Can an office computer change a pump setpoint? | **Yes** on a flat network, **no** once segmented. |
| How fast are faults noticed? | **72 of 72** injected faults detected, median **2.4 s**, slowest 6.2 s. No false alarms in a 10-minute quiet run (1,800 polls). |
| Can slow wear be caught early? | A statistical drift rule alerted after **2.7 s**, against 40.7 s for a fixed alarm limit (medians, accelerated wear). |
| Can an erased controller be restored? | **12 of 12** were running their approved program again, median **2.3 s** after the erasure. |
| Can a tampered backup get through? | **3 of 3** altered backups were refused and an older good copy was used. |

These figures show the design working as intended on faults I chose. They do not predict performance on a real plant; see [Limits](#limits). Full tables: [results/results.md](results/results.md). The interactive status page is `docs/index.html`; it opens in any browser and can be served by GitHub Pages.

![Vibration rising during simulated bearing wear, with the drift rule alerting long before the fixed limit](docs/img/early-warning.png)

## Design

```mermaid
flowchart LR
  subgraph Enterprise
    W[Office workstation]
  end
  subgraph DMZ
    R[Status page copy]
  end
  subgraph Operations
    M[Monitor, inventory, historian]
  end
  subgraph Control
    P[PLC 1, PLC 2, PLC 3]
  end
  subgraph Recovery
    B[Backup vault]
  end
  W -- "read status, 8080" --> R
  M -- "publish status, 8080" --> R
  M -- "Modbus reads only, 502" --> P
  B -- "programs, 9100" --> P
  B -- "history, 8000" --> M
```

Every arrow crosses one firewall container, the only machine attached to more than one zone. Anything not drawn is refused.

| Part | What it does | Code |
|---|---|---|
| PLCs | Three simulated controllers. Each runs a tank and pump loop five times a second and speaks Modbus/TCP. | `src/plc.py`, `src/modbus.py` |
| Firewall | Denies by default. Also looks inside Modbus messages so the monitor can read from PLCs but not write to them. | `firewall/segmented.nft` |
| Monitor | Polls each PLC every second, applies nine health rules, sweeps the control zone for new devices, stores history in SQLite. | `src/monitor.py`, `src/rules.py` |
| Backup vault | Every 30 seconds pulls PLC programs and history and signs the set. Restores only a set that passes three checks. | `src/backup.py` |
| Status page copy | Holds the last status pushed to it. It cannot open a connection to the plant. | `src/report.py` |

### Decisions worth knowing

- **The firewall inspects the Modbus function code.** Modbus has no login, so anyone who can reach a PLC on port 502 can change it. Opening the port for monitoring would also allow writes. The rule reads the function code and resets any message from the monitor that is not a read.
- **Backups are pulled, not pushed.** The vault starts every connection and accepts none, so a compromised PLC or monitor has no path to the backups.
- **A valid backup can still be wrong.** If a program is altered before the backup runs, the backup faithfully keeps the altered version. A restore therefore checks the signature, then the file checksum, then that the program matches the approved version.
- **Slow wear needs a different kind of rule.** A fixed limit waits until a machine is already in trouble. The drift rule keeps an exponentially weighted moving average (EWMA) of how far vibration is from normal. Random noise cancels out, a small steady rise adds up, and the alert comes early.
- **The PLCs do not depend on the network.** Control logic runs inside each PLC, so losing the firewall, monitor and vault stops the view of the plant, not the plant.

The design follows ideas in [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final), the guide to operational technology security, and CISA's [asset inventory guidance for operational technology](https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators). It has not been assessed against either one.

## What the experiments do

| Experiment | What happens | MITRE ATT&CK for ICS |
|---|---|---|
| Segmentation | Every zone tries every service, first on a flat network, then with the policy on. Also tries to route around the firewall. | |
| Rogue devices | Six unapproved devices join the control zone. | |
| Tampering | A setpoint is changed; a controller program is replaced. | [T0836 Modify Parameter](https://attack.mitre.org/techniques/T0836/), T0889 Modify Program |
| Equipment faults | A sensor sticks, a motor overheats, a control loop freezes, a controller goes offline, a bearing wears. | |
| Destruction | A controller's program is erased and the history database is damaged, then both are restored. | T0809 Data Destruction |
| Bad backups | Backups are edited three ways, including one that was signed after the controller had already been altered. | |
| Loss of supervision | The firewall, monitor and vault all stop. The controllers must keep the tanks in range alone. | |

## Run it

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine on Linux) and Python 3.9 or newer. There are no Python packages to install.

```
python3 testbed.py up            # build and start
python3 testbed.py status        # readings, alerts, inventory
python3 testbed.py experiment    # every experiment, about 3 minutes
python3 testbed.py dashboard     # write docs/index.html
python3 testbed.py down --wipe   # stop and delete the plant's data
```

`experiment` exits with an error if any safety property fails, so it doubles as the test that [GitHub Actions](.github/workflows/test.yml) runs on every change. `experiment --rounds 4` repeats the fault and recovery trials, and `soak --minutes 10` counts false alarms. The published results used both. After changing code, run `up --build`. `baseline` relearns normal vibration from a healthy plant. The logic tests need no Docker: `python3 -m unittest discover tests`.

On Linux, if `up` says the monitor cannot reach the PLCs, check that `sysctl net.bridge.bridge-nf-call-iptables` is 0. When it is 1, Docker drops traffic that the firewall container forwards.

## Limits

- The PLCs are software models. Real controllers are slower, more varied and easier to upset, and an address sweep that is harmless here can disturb old equipment.
- The faults were written by the same author as the rules that detect them. A high detection rate shows that the rules work as designed, not that they would catch unknown faults.
- The simulated bearing wears out in under a minute. Real wear takes weeks, so read the drift result as a comparison between two rules, not as a warning time.
- Recovery times cover only the automated steps. In a real plant, people diagnosing the fault and approving a restart take far longer.
- The address sweep covers only the control zone. In other zones a device is noticed when its traffic reaches the firewall, so a silent one stays unseen.
- The firewall does not see traffic between two devices in the same zone. A rogue device inside the control zone can write to a PLC. That is detected, not prevented.
- The function code rule assumes each Modbus message starts its own packet. A purpose-built industrial firewall reassembles the stream first.
- The engineering port, status and backup traffic use a shared key over plain HTTP. A real system would use TLS and separate credentials.
- There is one vault and it is online. Good practice adds an offline copy.


## License

[MIT](LICENSE)
