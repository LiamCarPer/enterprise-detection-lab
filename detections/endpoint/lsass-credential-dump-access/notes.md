# Detection Notes — DET-END-003

## Hypothesis

A process opening `lsass.exe` with the `PROCESS_VM_READ` access right can indicate credential dumping or credential theft. The access right is necessary for tools such as ProcDump, comsvcs MiniDump, and custom LSASS readers.

## Query design

The native query requires:

- `source = sysmon`
- `event_code = 10` (process access)
- `process_access.target_process = lsass.exe`
- `credential_dump_access = true`

The Sysmon normalizer maps `SourceImage`, `TargetImage`, `GrantedAccess`, and `CallTrace` into `process_access`; parses the access mask into `granted_access_mask`; sets `lsass_access` for LSASS targets; and sets `credential_dump_access` when the mask contains `PROCESS_VM_READ` (`0x0010`). Query-only LSASS access (`0x1000`) does not match.

The Sigma rule represents LSASS process access. The access-mask decision is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover LSASS memory-read access |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: dump tooling and scripting hosts opening LSASS with memory-read or full access.
- 5 negative events: non-LSASS memory-read access, query-only LSASS access, invalid mask, process creation, and services access.
- 5 benign events: EDR and backup query-only access, normal process inspection, process creation, and Windows Error Reporting.

## Known gaps

- Some EDR, backup, and diagnostics products read LSASS memory and require an approved allow-list.
- The detection uses `PROCESS_VM_READ` as the primary signal; other access combinations are not separately scored.
- MiniDump through `comsvcs.dll` can use different access masks.
- Direct kernel or hypervisor credential theft is out of scope.
- The detection observes access, not whether credentials were extracted.
- The Sigma representation does not execute the access-mask parsing.

## Next tuning step

Add source-image allow-listing for approved EDR and backup products, score additional access combinations, and correlate LSASS access with subsequent authentication or lateral movement.
