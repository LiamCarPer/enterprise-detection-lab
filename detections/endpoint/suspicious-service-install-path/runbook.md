# Runbook — Service Installed From User-Writable or UNC Path

## Alert meaning

A Windows service was installed with its binary in a user-writable directory or a remote UNC share. The service can provide persistence, privilege escalation, or remote execution.

## Triage

1. Identify the service name, image path, service account, start type, host, and timestamp.
2. Review the process and user that installed the service.
3. Determine whether the installation matches approved software deployment.
4. Review the binary path, signer, and file reputation.
5. Check whether the service started and what process or network activity followed.
6. Review authentication and remote-access events around the installation.
7. Check other hosts for the same service name or image path.

## Evidence

- `event_time`, `host`, `event_code`, and `action`
- `service_name`, `service_image_path`, `service_type`, `start_type`, and `service_account`
- `service_path_suspicious`
- Installing process, user, and command line
- Service start and process activity after installation
- Binary signer and file reputation
- Remote logon and SMB activity around the installation
- Change ticket or deployment reference

## Escalation

Escalate when:

- The installation is not tied to an approved deployment.
- The binary is unsigned or in a user-writable path.
- The service runs as LocalSystem or another privileged account.
- The service starts and launches a script, shell, or unknown binary.
- A remote logon or SMB session precedes the installation.
- The same service appears on multiple hosts.

## Containment

- Stop and disable the service.
- Preserve the service binary and configuration before removal.
- Isolate the host if remote execution or credential theft is suspected.
- Remove the service and any persistence mechanism.
- Reset credentials for accounts that logged on to the host.
- Review remote-access and SMB activity.
- Add the approved deployment path or signer to a narrow allow-list after review.

## False positives

- Approved software deployment to a non-standard path.
- A temporary diagnostic service installed by an administrator.
- A vendor agent installed from a network share during onboarding.
- A security testing or detection validation service.

## Closure

Record the service, image path, signer, account, installer, approval reference, start activity, remote activity, containment, and allow-list decision. Allow-list a specific signed binary or deployment workflow, not all service installs.

## References

- Microsoft Windows Security Event ID 7045
- MITRE ATT&CK T1543.003 — Create or Modify System Process: Windows Service
- MITRE ATT&CK T1021.002 — Remote Services: SMB/Windows Admin Shares
