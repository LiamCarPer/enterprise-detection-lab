# Runbook — LSASS Process Access With Credential-Dumping Rights

## Alert meaning

A process opened `lsass.exe` with `PROCESS_VM_READ` access. The process can read LSASS memory containing credential material and may be dumping credentials.

## Triage

1. Identify the source process, command line, parent process, user, host, and timestamp.
2. Review the requested access mask and call trace.
3. Determine whether the source is an approved EDR, backup, forensic, or diagnostic tool.
4. Check for a corresponding process creation event and command line.
5. Review file creation, archive creation, or network activity after the access.
6. Check for subsequent authentication, lateral movement, or privileged access.
7. Review other hosts with the same source process or user.

## Evidence

- `event_time`, `host`, `user`, and `event_code`
- `process_access.source_image`, `process_access.source_process`, `process_access.target_image`, and `process_access.target_process`
- `process_access.granted_access`, `granted_access_mask`, `call_trace`, `lsass_access`, and `credential_dump_access`
- Source process creation and command line
- File and network activity after the access
- Endpoint protection or backup product inventory
- Authentication and lateral-movement events after the access

## Escalation

Escalate when:

- The source process is not an approved security or backup tool.
- The source image is in a user-writable or temporary path.
- The access mask includes full or broad memory access.
- A dump file or archive is created.
- The host shows subsequent authentication or lateral movement.
- Multiple hosts show the same source process or user.

## Containment

- Isolate the host if credential theft is suspected.
- Terminate the source process after preserving evidence.
- Reset credentials for accounts that logged on to the host.
- Rotate privileged and service-account credentials.
- Review and revoke sessions and tokens.
- Collect memory, process, and file evidence according to incident procedure.
- Add the approved security product to a narrow allow-list after review.

## False positives

- Endpoint protection or EDR components that inspect LSASS.
- Approved backup, forensics, or diagnostics tooling.
- Windows Error Reporting or crash-dump collection.
- Security testing and detection validation activity.

## Closure

Record the source process, access mask, user, host, tool approval, dump activity, downstream authentication, containment, and allow-list decision. Allow-list a specific signed product and path, not all LSASS access.

## References

- Microsoft Sysmon Event ID 10
- MITRE ATT&CK T1003.001 — OS Credential Dumping: LSASS Memory
