# Synthetic approval keys

`synthetic-approval.key` is a fixed, non-secret key used only by the local response
simulation. It is committed so that local approvals are reproducible and every clone uses
the same test trust anchor.

This key is public and provides no confidentiality or production authentication. It must
never be used for a real system, a real containment action, or any credential. The
simulation never talks to an external system; the key only separates the local approval
issuer from the local playbook executor for testing and demonstration.

The approval token format is a standard JSON Web Token signed with HS256 using PyJWT. The
issuer and executor have separate code paths and responsibilities, but share this
synthetic symmetric key because HS256 is symmetric.
