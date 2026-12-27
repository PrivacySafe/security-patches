# External Secrets Operator: CVE-2026-130877 check, hunt and admission policy

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="eso-token-leak-check"></a>

## External Secrets Operator sends its own token to an attacker (CVE-2026-130877)

**Script:** [`servers/external-secrets/eso-token-leak-check.sh`](eso-token-leak-check.sh)

A user who may create or change External Secrets resources in one namespace can make the operator send its own Kubernetes ServiceAccount token to a server the user names. That identity, `system:serviceaccount:external-secrets:external-secrets`, reads every Secret in the cluster and can create tokens for any ServiceAccount, so the result is cluster administrator. Red Hat rates it 9.9 and published it on Dec. 12, 2026 with bulletin RHSB-2026-022; its knowledge base describes the same mechanism under CVE-2026-133354. No exploitation had been reported as of Dec. 20, 2026. Red Hat released fixed operator images on Dec. 21 ([RHSA-2026:120286](https://access.redhat.com/errata/RHSA-2026:120286); [RHSA-2026:120342](https://access.redhat.com/errata/RHSA-2026:120342), [RHSA-2026:120371](https://access.redhat.com/errata/RHSA-2026:120371), [RHSA-2026:120397](https://access.redhat.com/errata/RHSA-2026:120397), [RHSA-2026:120546](https://access.redhat.com/errata/RHSA-2026:120546), and [RHSA-2026:120550](https://access.redhat.com/errata/RHSA-2026:120550)): update the operator, and keep the admission policy as a second barrier.

The trigger is a Kubernetes auth block that names neither `secretRef` nor `serviceAccountRef`, so the operator authenticates with its own token to whatever `server` the object names:

| Kind | Path |
|---|---|
| SecretStore, ClusterSecretStore | `spec.provider.vault.auth.kubernetes` |
| SecretStore, ClusterSecretStore | `spec.provider.akeyless.authSecretRef.kubernetesAuth` |
| VaultDynamicSecret | `spec.provider.auth.kubernetes` |
| ClusterGenerator | `spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes` |

Namespace `edit` is enough, because the operator keeps `external-secrets-edit` and `external-secrets-view` ClusterRoles that aggregate into `edit` in every namespace, and puts them back if they are deleted.

`check` (with `kubectl` or `oc` and read access to the cluster) lists the operator's deployments and OLM install, every store and generator that uses the operator's own identity, with the server it would send the token to, whether the aggregated role is there, and whether an admission policy is in place. `hunt` reads the API server audit log (`AUDIT_LOGS`, or `oc adm node-logs` on OpenShift) for tokens the operator's identity created for ServiceAccounts outside its namespace, and for stores the policy flagged.

`mitigate` applies three ValidatingAdmissionPolicies (`psf-eso-explicit-auth-*`) and their bindings, after the shape Red Hat's knowledge base gives: an auth block must name `secretRef` or `serviceAccountRef`. They start with `validationActions: [Audit, Warn]`, so nothing is refused while the audit events show which stores would be; `mitigate --enforce` switches them to `[Deny, Audit]` (the API server rejects Deny together with Warn). Before enforcing, move legitimate stores to an explicit `serviceAccountRef` with a least-privilege identity, and save their old configuration. `--dry-run` has the API server check the policies without applying them. `rollback` deletes the policies and bindings. It needs Kubernetes 1.30 or later; for OpenShift 4.12 to 4.16, Red Hat says to contact its support. Do not edit the `external-secrets-controller` ClusterRole, which the operator puts back. The policies' expressions were checked against sample objects with a CEL evaluator, and the tool was tested against a stand-in `kubectl`, not a live cluster: run `--dry-run` first.

### If `hunt` finds a token minted for another ServiceAccount

Preserve the audit evidence, contact your platform vendor, and plan the rotation with your incident response before changing anything: every Secret the operator's identity could read, and the tokens of the ServiceAccounts it minted them for.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/external-secrets/eso-token-leak-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/external-secrets/eso-token-leak-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less eso-token-leak-check.sh
   chmod +x eso-token-leak-check.sh
   ```

3. Check the cluster (with kubectl or oc pointed at it).

   ```bash
   ./eso-token-leak-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only (kubectl or oc): the operator, ambient-identity stores, the aggregated roles, the policy |
| `hunt` | Read-only: API server audit log for tokens the operator minted for other ServiceAccounts |
| `mitigate [--enforce] [--dry-run]` | **Changes the cluster.** ValidatingAdmissionPolicies that refuse auth blocks without an explicit identity (Audit and Warn first) |
| `rollback [--dry-run]` | **Changes the cluster.** Deletes the policies and bindings mitigate applied |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 exposed or findings, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No External Secrets in the cluster: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Red Hat, [RHSB-2026-022](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022) and [CVE-2026-130877](https://access.redhat.com/security/cve/CVE-2026-130877) (Dec. 12, 2026); [Bugzilla 2582108](https://bugzilla.redhat.com/show_bug.cgi?id=2582108)
- Red Hat, [Mitigating CVE-2026-133354 on clusters using the External Secrets Operator](https://access.redhat.com/kb/7151145): the vulnerable paths, the admission policy, and the detection queries
- TheHackerWire, CVE-2026-130877 overview (CVSS 9.9, not on CISA KEV)

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

These are the images of RHSB-2026-022: the operator's own for CVE-2026-130877 (Dec. 21, 2026), and the OpenShift platform images for CVE-2026-133354.

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:120286](https://access.redhat.com/errata/RHSA-2026:120286) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-operator-rhel9` (container image) | CVE-2026-130877 |
| [RHSA-2026:120342](https://access.redhat.com/errata/RHSA-2026:120342) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-operator-rhel9` (container image) | CVE-2026-130877 |
| [RHSA-2026:120371](https://access.redhat.com/errata/RHSA-2026:120371) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-rhel9` (container image) | CVE-2026-130877 |
| [RHSA-2026:120397](https://access.redhat.com/errata/RHSA-2026:120397) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-operator-rhel9` (container image) | CVE-2026-130877 |
| [RHSA-2026:120546](https://access.redhat.com/errata/RHSA-2026:120546) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-rhel9` (container image); `external-secrets-operator/bitwarden-sdk-server-rhel9` (container image); `external-secrets-operator/external-secrets-operator-rhel9` (container image); and 1 more | CVE-2026-130877 |
| [RHSA-2026:120550](https://access.redhat.com/errata/RHSA-2026:120550) | 2026-12-21 | Important | `external-secrets-operator/external-secrets-operator-bundle` (container image) | CVE-2026-130877 |

- [CVE-2026-133354](https://access.redhat.com/security/cve/CVE-2026-133354): 22 advisories, 2026-12-08 to 2026-12-24; 22 important; by stream, container image 22; most often `openshift4/ose-cluster-autoscaler-rhel9` (4), `openshift-serverless-1/logic-operator-bundle` (3), `openshift4/ose-cluster-autoscaler` (2), `openshift5/ose-hyperkube-rhel9` (1). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-133354).

<!-- rhsa:end -->

---

## ⚠️ Important notice

We test these scripts and use them on our production systems, but they may require adaptation for other environments. Review the source code before running a script, test changes outside production where possible, and maintain current backups. This software is provided without warranty.

## 🏛️ Support PrivacySafe Foundation

[PrivacySafe Foundation](https://privacysafe.foundation) is a 501(c)(3) nonprofit public charity supporting Free/Libre and Open Source Software (FLOSS), cybersecurity education, decentralized technology, documentation, standards work, and public-interest privacy and security research.

Security work continues long after a vulnerability is disclosed. If this repository has helped you protect your users, please support our work:

* **[Donate directly to the Foundation](https://privacysafe.foundation)**
* [Open Collective](https://opencollective.com/privacysafe)
* [Ko-fi](https://ko-fi.com/R6R1194HN7)
* [Liberapay](https://liberapay.com/PrivacySafe/donate)

The Foundation website accepts donations by card, PayPal, Venmo, cryptocurrency, check, and other methods. Donations may be tax-deductible in the U.S. Federal EIN: 41-5237617.

## 🤝 Contributing

If you find a bug or have a mitigation to contribute, please fork the repository and submit a focused pull request.

⚠️ **Do not report unpatched vulnerabilities in a public issue.** Follow our [security policy](../../SECURITY.md) instead. Never send sensitive information through ordinary direct messages or unencrypted email.

- **Contribution terms:** [`CONTRIBUTING.md`](../../CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](../../CODE_OF_CONDUCT.md)
- **AI Contribution Policy:** [`AI_POLICY.md`](../../AI_POLICY.md)
- **Security and vulnerability reporting:** [`SECURITY.md`](../../SECURITY.md)

## 🔐 More from PrivacySafe

* **[PrivacySafe](https://privacysafe.app):** Privacy-by-design software for home, teams, and organizations. Sign up free, no phone number required.
* **[Bits On Tape](https://bitsontape.com):** Our newsletter covering cybersecurity, privacy, FLOSS, AI, and digital culture.
* **[Ivy Cyber](https://ivycyber.com):** Hosting, enterprise deployment, training, and technical support, including help hardening your own infrastructure.

## ⚖️ License

<a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow"><img src="https://licensebuttons.net/p/zero/1.0/88x31.png" alt="CC0" /></a>

Security patches belong to everyone. To the extent possible under law, <a href="https://ivycyber.com" rel="nofollow">Ivy Cyber LLC</a> has waived all copyright and related or neighboring rights to this repository, including its scripts and documentation, under the <a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow">Creative Commons CC0 1.0 Universal Public Domain Dedication</a> (`CC0-1.0`). Feel free to copy, remix, and share. If you'd like to give back, please [donate to PrivacySafe Foundation](https://privacysafe.foundation) 501c3 nonprofit.

See [`NOTICE`](../../NOTICE) and [`LICENSE`](../../LICENSE). Third-party components retain their original copyrights and licenses.

CC0 does not waive trademark or patent rights. PrivacySafe® and 3NWeb® are registered trademarks. PrivacySafe Foundation™ and Ivy Cyber™ are pending trademarks. This dedication does not grant permission to use these marks in a manner that suggests sponsorship, endorsement, affiliation, or origin.
