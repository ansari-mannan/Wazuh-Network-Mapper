# Documentation

- [CODE_TOUR.md](CODE_TOUR.md): the parts of the system and their files, how data moves through a scan, the stages in order, and every class.
- [DECISIONS.md](DECISIONS.md): design decisions agreed with the team (liveness interval, the TLS warning, CI).
- [RELEASING.md](RELEASING.md): how to cut a release for `ntm-install.sh`.
- [OPERATIONS.md](OPERATIONS.md): installing a self-built zip, scheduled scans and history, SNMP credential order, the NVD key, refreshing the threat feeds.

## archive/

The archive holds documents from earlier stages of the project. They are kept
for reference and are not maintained, so paths and details in them may be out
of date.

- [CODE_UNDERSTANDING.md](archive/CODE_UNDERSTANDING.md): walkthrough of the codebase as it was before the reorganization.
- [MERGE_VERIFICATION_REPORT.md](archive/MERGE_VERIFICATION_REPORT.md): report on porting the earlier Vite GUI into the Next.js app.
- [REFACTOR_NOTES.md](archive/REFACTOR_NOTES.md): decisions log of the scanner consolidation refactor.
- [comware_verification_report.txt](archive/comware_verification_report.txt): output of the HP Comware switch verification script.
- [vulnmapper-README-old.md](archive/vulnmapper-README-old.md): the scanner's earlier README.
- [liveness_spec.md](archive/liveness_spec.md): the task specification the liveness check was built from.
- [diagrams/](archive/diagrams/): class, object and sequence diagrams (Mermaid, draw.io) of the structure before the M3 cleanup, including the Next.js app that was removed.
