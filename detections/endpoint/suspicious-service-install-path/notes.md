# Detection Notes — DET-END-004

## Hypothesis

A newly installed service whose binary resides in a user-writable directory or a remote UNC share can indicate service persistence or remote service creation. Attackers and lateral-movement tooling often install services from Temp, Public, AppData, or a network share.

## Query design

The native query requires:

- `source = windows-security`
- `event_code = 7045` (service installed)
- `service_path_suspicious = true`

The Windows Security normalizer maps `ServiceName`, `ImagePath`, `ServiceType`, `StartType`, and `AccountName`. It sets `service_path_suspicious` when the image path is a UNC path or contains `\Windows\Temp\`, `\Users\Public\`, `\AppData\`, or `\Temp\`. Normal Program Files, System32, ProgramData, and non-system-drive installs do not match.

The Sigma rule represents the service-install event. The path classification is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover service installs from user-writable and remote paths |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: services installed from Windows Temp, Users Public, AppData, a UNC share, and ProgramData Temp.
- 5 negative events: Program Files, System32, an authentication event, a service event without an image path, and a path that contains Temp only as a folder name.
- 5 benign events: approved Program Files, System32, ProgramData, and non-system-drive services, plus a normal authentication event.

## Known gaps

- Approved software deployment to a non-standard path can be legitimate.
- Svchost service DLL paths, driver services, and service configuration changes are not evaluated.
- The detection observes installation, not whether the service started or was used remotely.
- A remote service creation may appear as an SCM event without a UNC path.
- Path normalization does not resolve short names, symlinks, or environment variables.
- The Sigma representation does not execute the path classification.

## Next tuning step

Correlate suspicious service installs with `sc.exe` or remote SCM activity, add signed-binary and path allow-lists, and evaluate service start and logon events.
