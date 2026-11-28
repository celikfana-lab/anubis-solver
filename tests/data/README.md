# CrowdSec fixtures

`crowdsec_module.js` is the per-epoch key module from
`crowdsec/pkg/appsec/challenge/dynamic_module.js.tmpl`, rendered with

- key  `deadbeefcafebabe00112233445566778899aabbccddeeff0123456789abcdef`
- epoch `12345`

and obfuscated with the repository's own copy of javascript-obfuscator
(`crowdsec/pkg/appsec/challenge/js/obfuscate/javascript-obfuscator.js`) using
the **high-obfuscation** preset, `reservedStrings` for the two `__CSEC_*`
sentinels, and `disableConsoleOutput: false` — the exact options the server
uses. The key does not appear in the file in plaintext or base64; it is only
recoverable by running the module.

Regenerate with `python3 tests/gen_crowdsec_fixture.py` (needs Node).
