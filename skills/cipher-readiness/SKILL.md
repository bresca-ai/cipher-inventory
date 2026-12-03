---
name: cipher-readiness
description: Inventory cryptographic uses in a selected local Python service or NGINX configuration with Bresca Cipher Inventory. Use when asked to assess a migration, propose a compatible cryptography patch, or test key rotation and recovery.
---

# Cipher readiness

Start with the user's selected local directory or file. If they named a service, resolve its path from the checkout. The scanner reads Python and single-line NGINX configuration. Its findings are leads for a code review.

## Collect the evidence

Use an installed `bresca-cipher`, or install the pinned MIT CLI in an isolated tool environment. Requires Git, Python 3.10+ and Linux or macOS.

```sh
pipx install 'git+https://github.com/bresca-ai/cipher-inventory.git@v0.1.0'
bresca-cipher scan ./src --format json
```

Replace `./src` with the selected path. With uv, the equivalent one-shot invocation is `uvx --from 'git+https://github.com/bresca-ai/cipher-inventory.git@v0.1.0' bresca-cipher scan ./src --format json`. For a walkthrough, `bresca-cipher demo --format json` runs the packaged synthetic example. Installation needs network access. The scan itself runs offline.

Check the exit code and `coverage`. Exit 3 means partial results; report the skipped reasons. Exit 2 means the selection failed. Use relative paths for local work and `--redact-paths` if preparing a report for sharing. Keep source, reports and keys in the selected workspace. A local scan can miss imported wrappers, unsupported syntax and runtime configuration.

## Decide whether a change is justified

Inspect the cited line, its callers, the package or provider version, and a real consumer or fixture. Record which behavior must survive. Confidence describes the source match. Classify generated and test findings separately and trace the generator or consumer before editing.

| Use | Check before proposing a patch | Verification for a justified change |
| --- | --- | --- |
| Token signing | Identify every verifier, the allowed algorithms, trusted key selection and token lifetime. | Test an old valid token and a newly issued token during the overlap. Test wrong-key rejection. Keep the verifier allowlist explicit. |
| Transport | Locate TLS termination, inheritance and the supported client matrix. A protocol directive alone cannot identify a negotiated key-exchange group. | Validate the proposed config locally and exercise existing authorized staging fixtures. Record any runtime interoperability checks still needed. |
| Key wrapping | Find the encrypted record format, stored key version, restore owner and access to earlier versions. | Test new-record round trip, archived-record recovery and wrong-key rejection with ephemeral synthetic keys. |
| Legacy digest | Determine whether the digest protects authenticity or is a compatibility identifier, cache key or fixture. Check persisted formats and their readers. | For a security-sensitive format change, test old reads and new writes. For a required non-security checksum, preserve its bytes and test the existing consumer's golden value. |

If the source does not establish a safe change, return the precise missing evidence and a test that could resolve it. A useful patch need not reduce the count of findings.

## Produce a reviewable result

For a request to **propose**, provide a minimal patch or unified diff and test it in a temporary local copy. For a request to **implement**, edit only the authorized local files, preserving unrelated work. Prefer a supported library or configuration change that existing consumers can already handle. Keep customer infrastructure, key rotation in production and deployment outside this local workflow.

Use a focused regression test to demonstrate the original problem and the intended result, then run the relevant existing suite. Re-run the inventory with the original scope. Report the file and line, confidence, decision, patch, commands and observed results, compatibility evidence and any remaining recovery check. Say which tests you actually ran.

A reference implementation with two synthetic recovery exercises is available in the [pinned CLI release](https://github.com/bresca-ai/cipher-inventory/blob/v0.1.0/examples/rehearse_rotation.py).
