# Bresca Cipher Inventory

Find cryptographic decisions in a selected Python service and its NGINX configuration. Each observation gives the relative file and line, purpose, confidence, a compatible next step and a verification exercise. Run it on a checkout you control. The scanner uses the Python standard library and runs offline.

## Install and try the synthetic service

Requires Git, Python 3.10+ and Linux or macOS. Install with pipx in an isolated environment.

```sh
pipx install 'git+https://github.com/bresca-ai/cipher-inventory.git@v0.1.0'
bresca-cipher demo
bresca-cipher scan ./src
bresca-cipher scan ./nginx/site.conf --format json
```

With uv, use `uv tool install 'git+https://github.com/bresca-ai/cipher-inventory.git@v0.1.0'`. Installation fetches the release and build tools. Both inventory commands run locally. No account, telemetry, package imports from the selected project, network probes or automatic edits.

The [synthetic service](src/bresca_cipher/demo_data/) has five observations. Inspect the [complete JSON](examples/sample.json) or reproduce it byte for byte from the release checkout.

```sh
bresca-cipher demo --format json > sample.actual.json
cmp examples/sample.json sample.actual.json
```

| Evidence | Purpose | First engineering question |
| --- | --- | --- |
| `tokens.py:6` | RS256 signing | Which verifiers must accept both keys during rotation? |
| `edge.conf:4` | TLS 1.2 and 1.3 transport policy | Which group does each supported client negotiate at termination? |
| `storage.py:6` | AES key wrapping | Can a previous key version still recover an archived record? |
| `manifest.py:6` | SHA-1 legacy digest | Does this field provide compatibility, collision resistance or authenticity? |
| `generated/checksums.py:6` | Generated MD5 checksum fixture | Does production consume this output or the generator? |

## Use with a coding agent

Install the single-file **cipher-readiness** skill from the root of the project you want to inspect. Choose the command for your agent. The skill and CLI have independent version tags.

**Codex**

```sh
curl -fL --create-dirs https://raw.githubusercontent.com/bresca-ai/cipher-inventory/skill-v1.0.0/skills/cipher-readiness/SKILL.md -o .agents/skills/cipher-readiness/SKILL.md
```

**Claude Code**

```sh
curl -fL --create-dirs https://raw.githubusercontent.com/bresca-ai/cipher-inventory/skill-v1.0.0/skills/cipher-readiness/SKILL.md -o .claude/skills/cipher-readiness/SKILL.md
```

Start a fresh session in that project and ask: “Use cipher-readiness to inspect ./src, propose one compatible cryptography patch and test it locally.” For a demo, ask it to use the packaged synthetic report. The resulting review includes file/line evidence, a tested diff when justified, and any missing runtime checks. [Read the skill](skills/cipher-readiness/SKILL.md).

## Read a report

The four rules recognize the following constructs.

- **Signing** — Python calls to imported `jwt.encode` with common literal RS, PS, ES, EdDSA or HS identifiers. The recognizer considers literal header overrides. A dynamic or unrecognized selection is recorded as unresolved. Confirm the installed distribution, effective key and verifier policy. [PyJWT API](https://pyjwt.readthedocs.io/en/stable/api.html)
- **Transport** — a single-line NGINX `ssl_protocols` directive in a UTF-8 `.conf` file. Validate the applicable server block, includes, default server and actual termination point. A protocol-version directive does not identify a key exchange group. [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols)
- **Wrapping** — calls to the imported `cryptography` AES-KW and AES-KWP wrap/unwrap functions. These protect other keys with a symmetric key. Inspect wrapping-key custody, versioning and restore procedures. [cryptography key wrapping](https://cryptography.io/en/latest/hazmat/primitives/keywrap/)
- **Legacy digest** — calls to imported `hashlib.md5`, `hashlib.sha1` or `hashlib.new` with the corresponding literal selector. An explicit `usedforsecurity=False` declaration is retained as context. Determine how consumers use the digest before changing formats. [Python hashlib](https://docs.python.org/3/library/hashlib.html)

**High confidence** means a recognized imported API and explicit algorithm in parsed source. **Medium confidence** means a dynamic signing algorithm or an NGINX-like declaration requiring verification. Confidence describes the source match. Runtime reachability, deployment, impact, key size and quantum readiness require separate evidence. A SHA-1 checksum, symmetric key wrap and classical public-key signature have distinct migration considerations. NIST's migration project describes how to start with discovery and prioritize actual uses. [NIST NCCoE](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)

`source`, `test` and `generated` describe file context. The scanner recognizes common test/fixture path components and generated-file markers in the first five lines. Owners should confirm these classifications. A source tree may contain dead code, mock imports, shadowed modules or examples. The Python rules resolve unique, absolute, module-level imports, including aliases. Dynamic imports, application wrappers, files that cannot be parsed by the installed Python, other languages, runtime libraries, inherited TLS configuration and vendor-managed cryptography need separate review. A clean result means no covered rule matched the files read.

## Privacy and coverage

Evidence text is generated from a fixed rule vocabulary. Reports omit raw lines, argument values, account names in literals, keys and file contents. Local relative paths and line numbers remain visible. Review filenames before sharing or use deterministic path pseudonyms.

```sh
bresca-cipher scan ./src --format json --redact-paths > inventory.json
```

Pseudonyms are derived from relative paths using truncated SHA-256. A recipient who knows a likely filename can test a guess. Project structure and findings can still be sensitive.

The scanner accepts one explicit directory or supported regular file. It skips dot entries, common dependency/build directories, symbolic links, hardlinked files, FIFOs and devices. It opens directories and files through POSIX no-follow descriptors. Files must be UTF-8, at most 256 KiB. A scan is bounded to 32 MiB of eligible content, 4,000 eligible files, 40,000 directory entries, 32 directory levels and 2,500 observations. Large statements and deep indentation are capped before Python parsing. Hidden and vendor/build directories are pruned without listing their contents. Coverage counts describe the selected subset.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan finished within its documented scope. Findings are informational. |
| 2 | Invalid command or inaccessible/unsupported selection. |
| 3 | Partial inventory. Check the JSON coverage for read, encoding, parsing, change or resource-limit reasons. |

## Rehearse a supported change

The [rotation rehearsal](examples/rehearse_rotation.py) uses ephemeral synthetic keys. It exercises RS256 key rotation with overlapping verifier keys and AES key-wrap rotation with recovery of an archived record. It checks wrong-key rejection. Use your staging provider, an authorized test tenant and representative consumers before applying the pattern. The rehearsal is separate from the scanner and uses optional dependencies.

```sh
python -m venv .venv
.venv/bin/python -m pip install '.[rehearsal]'
.venv/bin/python examples/rehearse_rotation.py
.venv/bin/python -m unittest discover -s tests -v
```

## Bring a service to review

Bresca's paid **Cryptographic Readiness Review** covers one service. Bring an inventory you have reviewed locally. Define owners, order dependent changes and agree on a recovery rehearsal with the team that runs the service. Start an enquiry through [Bresca Security](https://security.bresca.ai/). Keep repositories, inventories and customer data out of public issues.

The CLI is available under the [MIT License](LICENSE).
