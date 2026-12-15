# Detection checks

From the repository root, install PyYAML in a test environment and run:

```sh
python -m pip install PyYAML
python tests/test_rules.py -v
```

The tests parse 14 YAML files, check report metadata and compare 25 synthetic process records against every rule. Sixteen records should match exactly one named rule each. Nine should produce no reports. No commands from the records run.

The local matcher handles the operators used here. It models parent and child events as a nested record. It cannot verify LimaCharlie schema acceptance, sensor field availability, correlation timing or delivery to Tines. Validate in the LimaCharlie rule editor with representative lab events before enabling a new version. Update existing rules in place to avoid duplicate reports.

| Signal | Reason to investigate | Benign explanation or limitation |
|---|---|---|
| LaZagne | Exact image name or the original lab hash | A filename can be misleading. A reference in arbitrary command text no longer triggers this rule. |
| LSASS | The command line mentions LSASS and the image is ProcDump or Rundll32 | A diagnostic session may be authorized. Verify process access separately. |
| Regsvr32 | Script component or URL indicator | Confirm the registration source and change ticket. |
| PowerShell TCP client | TCP client class in command text | Internal automation may use sockets. Check destination and parent process. |
| Office child | An Office application starts a shell or script host | Check approved macros and document origin. |

The historical YAML filenames are retained for existing imports. See [Regsvr32](https://attack.mitre.org/techniques/T1218/010/) and [LaZagne](https://attack.mitre.org/software/S0349/) for context. A tool indicator alone cannot identify its exact behavior.
