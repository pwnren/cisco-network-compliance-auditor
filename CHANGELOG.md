# Changelog

## 1.4.0
- Simplify displayed reference labels; remove repetitive topic suffixes without changing audit logic or scoring.
- Remove personal repository links from the GUI, reports and bundled documentation; retain all controls and rename the selection profile to Hardening baseline.
- Expand 52 built-in rules to 104, including Cisco management, AAA, L2/L3, BGP and operational review.
- Add source profiles and role/platform selection; preserve local custom controls and input workflows.
- Add reference, applicability, scoring and OT caution metadata to catalog and exports.
- Add Cisco guide topics and informal framework families. No STIG IDs verified.
- Remove CIS-specific mappings and selection profile; retain the public CIS website as general reading only. Rename the score to Baseline Security Score and include an independent-tool disclaimer in the GUI, README and reports. Version retained at 1.4.0.
- Demote reversible AES key storage, legacy password obfuscation, TCP keepalive and recovery policy to unscored guidance. Other policy-dependent controls may also be unscored.
- Add catalog generator, sample report, license and regression tests.
- Scores are not comparable with earlier releases or different selections. Context-sensitive predicates may remain Review rather than infer compliance.

## 1.3.0
- Persistent custom controls with exact-match and manual modes.
