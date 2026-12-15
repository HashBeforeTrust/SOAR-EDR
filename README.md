# Reviewing LimaCharlie alerts in Discord

I built a Python bot so I could review a Windows process alert before deciding whether to isolate the machine. LimaCharlie sends the detection to Tines, which forwards it to the bot. The Discord message shows the command line, parent process, host and file hash alongside the rule that fired.

Only the configured reviewer can choose **Isolate Machine** or **Do Not Isolate**. The bot sends that choice to Tines. If the reviewer approves isolation, Tines calls LimaCharlie.

**How do I know the machine is isolated?** A 2xx response only tells me that Tines accepted the webhook. I check the sensor state in LimaCharlie. If the request times out, I check the Tines run history before trying again.

![Discord Detection Alert](docs/discord-alert.png)

## Tines Workflow

![Tines Workflow](docs/tines-workflow.png)

## Decision handling

- Missing host, sensor SID or organization ID leaves the alert read-only.
- The analyst has ten minutes to choose. The bot accepts one decision per active message in a single process. Duplicate webhook deliveries can still create separate messages.
- The Discord message ID travels as `decision_id`. The exported Story does not deduplicate decisions.
- The bot compares a shared secret and requires HTTPS for outgoing decisions. Use a TLS proxy for incoming traffic and restrict access to the listener. Only send sanitized lab telemetry to Discord.

## Offline tests

From the repository root, run these commands with Python 3.12 in a virtual environment.

```bash
python -m pip install -r requirements.txt PyYAML
python -m unittest discover -s tests -v
```

The bot tests use a local HTTP server and simulated Discord interactions and Tines responses. They require no tokens or live endpoint.

## Detection validation

Run the [offline checks](tests/README.md) before importing changes. The 14 rules include two separate LSASS indicators. LaZagne has its own rule. ATT&CK IDs are investigation leads. A process name alone cannot establish that credentials were accessed.

## Detection Rules

Custom LimaCharlie D&R rules are included in the `limacharlie/` directory.

Current detections include:

| Detection | MITRE ATT&CK |
|---|---|
| Credential dumping tools | T1003 |
| ProcDump or Rundll32 referencing LSASS | T1003.001 |
| Suspicious PowerShell indicators | T1059.001 |
| PowerShell TCP client indicator | T1059.001 |
| Netcat reverse shell | T1059 |
| Certutil download/decode | T1105 |
| BITSAdmin download | T1197 |
| Regsvr32 proxy execution | T1218.010 |
| Scheduled Task creation | T1053.005 |
| Windows Service creation | T1543.003 |
| Windows Defender tampering | T1562.001 |
| Office application spawning shell | T1204.002 |
| LaZagne indicator | T1555 |

Example response metadata:

```yaml
- action: report
  name: Suspicious PowerShell Execution
  priority: 4
  metadata:
    level: high
    technique: T1059.001
```

The bot displays the technique from the Tines payload. In the live Story, check that the HTTP Request action maps `mitre` to `<<retrieve_detections.body.detect_mtd.technique>>`. Verify the field against a sample detection before enabling the change. Editing this repository does not update a deployed Story.

## Discord bot

The [bot](bot/Discord_Bot.py) uses discord.py and aiohttp. It checks the X-Tines-Secret header on incoming POST requests to /tines-alert and restricts decisions to DISCORD_USER_ID. See the [exported Tines Story](tines/hbt-soar-edr.json) for the corresponding workflow.

## Configuration

Install dependencies:

```bash
pip install -r requirements.txt
```

Create `.env`:

```env
DISCORD_TOKEN=
DISCORD_USER_ID=
TINES_SECRET=
TINES_DECISION_WEBHOOK=
TINES_DECISION_SECRET=
PORT=8080
```

Start the bot:

```bash
python bot/Discord_Bot.py
```

The real `.env` file is excluded from Git.

## Security

No API keys, Discord tokens or webhook secrets are stored in the repository.

Sensitive values are managed through:

```text
.env
Tines Credentials
Shared webhook secrets
```

The exported Tines Story included in the repository is sanitized.


## Disclaimer

This project was built and tested in a controlled lab environment for cybersecurity learning and authorized testing.
