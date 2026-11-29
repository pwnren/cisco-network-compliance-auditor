# Cisco Network Configuration Compliance Auditor

**Version 1.4.0** | Offline Python desktop GUI for Cisco IOS and IOS XE routers and switches.

Assess selected configuration controls using NSA guidance, Cisco hardening guidance, and built-in hardening baseline domains. No external Python packages, credentials, device connections or network calls are required for an audit.

## Launch

1. Install Python 3.10+ with Tkinter.
2. On Windows, double-click `launch.bat` (or run `launch.ps1` from PowerShell).
3. Choose **Select audit controls**. Select all, NSA guidance, Hardening baseline, Cisco guide, application additions, or configuration checks only; customize each control with its checkbox.
4. Set Platform and Device role for the batch (Unknown permits conservative role inference from explicit switchport commands). For mixed device roles, audit separate batches. Choose **Import configuration files** for one or more sanitized full `show running-config` captures, or **Paste configuration** to enter a single capture directly (Ctrl+V or Paste from clipboard). Give pasted text an optional device label, then click **Run audit**. You can also choose **Load demo**.
5. Filter results by severity, status or search; select a row to see evidence, references and recommendations.
6. Export all selected findings to HTML, CSV or JSON. Changing controls reruns the current configuration snapshot, whether imported or pasted. Each new successful import or paste replaces the previous audit.

Linux/macOS: `python3 app.py` (Linux may require `python3-tk`).

## Custom Audit Controls

Open the separate **Custom Audit Controls** tab to add any number of local checks, edit them, enable or disable them, or delete them. Give each control a name, severity (Critical, High, Medium, Low, Informational), audit method, scope and optional remediation. Use one exact command per line. The three methods are:

- **Require all commands:** Pass if all commands are present; Fail if any is missing from an apparently complete capture, otherwise Review.
- **Prohibit any command:** Fail if any listed command is present; Pass if none is present in an apparently complete capture, otherwise Review.
- **Manual review:** Always Review, not scored. No commands are needed.

Choose global commands or all parsed commands. Matching ignores case and repeated whitespace, including in command arguments; do not use it to validate case-sensitive identifiers or secrets. A match anywhere in the chosen scope does not prove a setting applies to every interface or VTY line. This is not a regex engine and does not resolve IOS defaults or effective behavior. For example, require `ip ssh version 2` globally, prohibit `ip http server` globally, or create a manual control for OT segmentation. Built-in profiles only select built-in checks; custom checks are enabled independently.

Definitions are saved to `~/.cisco-compliance-auditor/custom-controls.json` (under your user home directory), not the repository. Do not include credentials, keys or confidential policy details in shared files or control names. Imported configurations remain in memory. Custom findings are included in the same dashboard, score and exports; edits rerun the current audit. Informational controls carry zero score weight. Copy the local JSON file separately if you need to migrate your policy.

## Coverage

104 individually selectable built-in controls, including 26 explicitly manual-only and 4 informational checks. Configuration checks can still return Review when evidence is incomplete. Source profiles overlap; selecting a profile replaces the prior selection. Severity and timeouts are local baseline choices. Switch-only controls return N/A for a selected router, or Review when role is unknown; BGP can occur on multilayer switches as well as routers. Platform selection is not automatic validation of command support. See the generated `controls.csv` inventory.

## References

- [NSA Network Infrastructure Security Guide](https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF), U/OO/118623-22, October 2023 v1.2 (the historical filename contains 20220615). Rule references use verified section headings. Alternate [official PDF URL](https://media.defense.gov/2022/Jun/15/2003018261/0/0/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF).

- [Cisco Harden IOS Devices](https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html), document 13608, updated September 12, 2024; broad topic headings reviewed November 28, 2026.
- [Cisco IOS XE Software Hardening Guide](https://sec.cloudapps.cisco.com/security/center/resources/IOS_XE_hardening), companion vendor reference.
- [CIS Cisco benchmarks](https://www.cisecurity.org/benchmark/cisco) — optional general reading only. No CIS-specific audit profile, section mappings, benchmark text or PDFs are included.
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) and [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final); IEC 62443 is referenced at the segmentation topic level only. Framework family labels are informal, not assessed controls.

The built-in hardening baseline retains the original domain-level mappings; it is an internal selection profile, not an external reference link or a file-by-file assessment. The GUI includes clickable links to public security guidance. The source PDFs are linked, not bundled. See `controls.csv` for the full rule inventory and mappings.

## Interpretation and safety

- **Pass:** narrow selected configuration predicate matched; not proof of control effectiveness.
- **Fail:** explicit conflicting or insecure configuration detected.
- **Review:** missing evidence, platform-dependent behavior, or manual assessment required.
- **N/A:** visible context or declared role/platform indicates a control does not apply.

The severity-weighted **Baseline Security Score** is calculated only from Pass and Fail (Critical 5, High 4, Medium 3, Low 1, Informational 0); Review, N/A, and controls flagged unscored are excluded. Low findings have deliberately small weight to avoid obscuring more serious exposure. Scores from v1.3 and earlier are not comparable with v1.4. Always report the assessed count and selected scope alongside the score. Scores from different rule selections are not directly comparable.

This is a lightweight configuration parser, not a full IOS grammar. A `version` line plus `end` is only a heuristic for a complete capture. Implicit defaults, inherited settings, interface roles, ACL semantics, credential strength, platform differences and operational state cannot be fully resolved. Do not use partial captures or `show tech` output. No support for NX-OS, IOS XR, ASA or non-Cisco platforms. Platform detection is heuristic. See the disclaimer below; no formal benchmark certification is claimed. Manual reviews are not scored; no changes are made automatically. Validate proposed changes, preserve console access and follow maintenance/change-control procedures, particularly for OT devices.

Reports omit raw commands and credential values; filenames, device labels and line numbers remain and may reveal hostnames. Custom policy names and remediation are exported verbatim; never include secrets in those fields. Keep configurations and reports private and use synthetic examples on GitHub. The application does not store imported or pasted configuration contents persistently. The current snapshot remains in application memory for re-auditing until replaced or the app is closed; the OS may retain clipboard contents independently. Clicking reference links opens a browser.

## Tests

`python -m unittest discover -s tests -v`

## Files

- `app.py`: Tkinter GUI
- `custom_controls.py`: custom policy storage and audit logic
- `auditor.py`: rule catalog, lightweight parser and report export
- `controls.csv`: control inventory and references
- `samples/demo.cfg`: synthetic test configuration
- `tests/test_auditor.py`: unit tests
- `launch.bat`, `launch.ps1`: Windows launchers

## How to add a built-in control

1. Add an original `Rule` to `auditor.py` with unique ID, metadata, severity, and remediation; use `extended_checks.py` for additional contextual predicates.
2. Run `python generate_catalog.py` to regenerate `controls.csv` (do not edit CSV alone; it is an inventory, not the runtime ruleset).
3. Add positive, negative, incomplete-capture and applicability tests in `tests/`.
4. Update the total count here and add a changelog entry; verify the source mapping and version independently.

## Sample report

Open `samples/sample-report.html` in a browser for a synthetic audit of the intentionally insecure configuration.

## Disclaimer

This application is an independent, open-source network configuration security assessment tool intended for educational purposes and authorized infrastructure assessments.

The application references publicly available industry and government security guidance. It is not affiliated with, sponsored by, endorsed by, or certified by Cisco Systems, the National Security Agency (NSA), the Center for Internet Security (CIS), or any other referenced organization.

Security checks and scoring represent application-defined hardening criteria and do not constitute formal compliance certification against any third-party standard or benchmark.

All third-party trademarks and referenced materials belong to their respective owners. The MIT license applies only to the original application code and does not grant rights to third-party copyrighted materials.

Users are responsible for independently validating findings and remediation recommendations before implementing changes in production environments.

## License

MIT for this project's original code; external references remain subject to their own terms. Confirm that you have the rights to license any third-party contributions before publishing.

## Roadmap

Full parser, named per-site policy profiles, formal applicability and exception workflows, additional IOS XE operational-state evidence and CI.
