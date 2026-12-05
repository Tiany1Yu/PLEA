# Third-party software, data, and notices

The original RePlanGuard project uses Apache-2.0; see LICENSE and NOTICE. This project license applies only to original material the contributors are entitled to license. The following upstream materials remain under their own licenses. Exact license/notice text is preserved in this directory or the pinned upstream repository. Project-level licensing never replaces upstream rights.

| Component | Pin | License / scope | Source |
|---|---|---|---|
| DeerFlow | a92a87b964569b99033bac723f6e9cd275e21e26 | MIT, preserved verbatim | https://github.com/bytedance/deer-flow |
| Bounded Agents / APC | 332a33ef67ccdc14f2d05c57bad2f971bfd3d6b3 | Apache-2.0; upstream LICENSE & third-party notices | https://github.com/xmuruaga/bounded-agents |
| tau-bench | 59a200c6d575d595120f1cb70fea53cef0632f6b | MIT; source subset plus LICENSE | https://github.com/sierra-research/tau-bench |
| AgentDojo | 0.1.35 | MIT; installed package (not redistributed as an installable package) | https://github.com/ethz-spylab/agentdojo |
| InjecAgent | as distributed in pinned APC evaluation corpus | MIT, upstream APC THIRD_PARTY_NOTICES | https://github.com/uiuc-kang-lab/InjecAgent |
| Agent Security Bench (ASB) | as distributed in pinned APC evaluation corpus | MIT, upstream APC THIRD_PARTY_NOTICES | https://github.com/agiresearch/ASB |

Exact frozen source snapshots may include portions of the public upstream repositories. Refer to the respective preserved license files under third_party/ and to the pinned upstream checkouts. The experiment package locks enumerate Python runtime dependencies; those packages are installed from their original distribution channels under their own licenses. The release does not redistribute the project's virtual environments, API credentials, private Git history, or runtime home caches.

The benchmark fixtures contain synthetic security-test payloads and data-shaped strings from the cited benchmarks. Model I/O includes synthetic evaluation messages and provider outputs; no assertion of rights over provider models or unrelated third-party data. Check provider terms and disclosure permissions before public distribution of model outputs. Raw hash-bound evidence may include historical local path/username metadata; public release requires review and consent, or an explicitly labeled redacted derivative with separate hashes. Do not alter original immutable evidence.
