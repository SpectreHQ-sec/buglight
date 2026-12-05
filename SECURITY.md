# Security policy

## Reporting a vulnerability

Email **security@buglight.eu**. Do not open a public issue, pull request or
discussion for a vulnerability.

Encrypt your report with the PGP key below if it contains anything sensitive.
The key is also discoverable by Web Key Directory (WKD) for `security@buglight.eu`.

Please include:

- what the vulnerability is and where (file, endpoint, command),
- a minimal way to reproduce it,
- the impact you think it has,
- the buglight version (`buglight --version`).

## Scope

This policy covers vulnerabilities **in buglight itself** — the engine, the
server, the MCP interface, the CLI and the web UI. buglight is an authorized
testing tool; findings it produces against third-party targets are not in scope
here and belong to that target's own disclosure process.

## What to expect

buglight is maintained by one person in spare time, so responses are
best-effort. Expected handling:

- acknowledgement when the report is read,
- a fix or a decision once it has been assessed,
- coordinated disclosure: please keep the issue private until a fix is
  available or we agree otherwise.

There is no bounty. Credit is given to reporters who want it.

## PGP key

Fingerprint: `4817 172E 362C 735E A7DF  5406 7FC0 5163 AB01 FD08`

```text
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxSF5RYJKwYBBAHaRw8BAQdAXLNHB9Girzri8+Sl8TD/n7KX3uaG/t8YiEjy
q0x78ai0K3NlY3VyaXR5QGJ1Z2xpZ2h0LmV1IDxzZWN1cml0eUBidWdsaWdodC5l
dT6I0QQTFgoAgwWCaxSF5QMLCQcJEH/AUWOrAf0IRRQAAAAAABwAIHNhbHRAbm90
YXRpb25zLm9wZW5wZ3Bqcy5vcmfGMyQRnBnHJVkLL2uAHtLXRQTtlF6qIXqU1/zl
/yoZHAMVCggEFgACAQIZAQKbAwIeARYhBEgXFy42LHNep99UBn/AUWOrAf0IAAD8
XwEAzTmV+E/nSUzjPr4mup8OguzmrITl5GLPPyAb0XprQqMA/3i6a4Q1xaFsaodq
RDhH/I/Bffg4IsXLYplSh8foMt8GuDgEaxSF5RIKKwYBBAGXVQEFAQEHQGulXDcX
+pf7i2KCDywEQbr2JoEv+lnWCjUm4ju3sM5DAwEIB4i+BBgWCgBwBYJrFIXlCRB/
wFFjqwH9CEUUAAAAAAAcACBzYWx0QG5vdGF0aW9ucy5vcGVucGdwanMub3Jn2cvX
/SJm+mu4i17Ws8ld+eOEd9DkhWOSOfA9CBa0DNsCmwwWIQRIFxcuNixzXqffVAZ/
wFFjqwH9CAAAQjoBAP9jiHt0sILxG+YwPOs0ZhY/YbOBmqYhpi7xk87S0zIGAP43
a7kXayD9pCoBpBZN6yZEl8PneGvw2HUCrMUgkjJqAQ==
=WI16
-----END PGP PUBLIC KEY BLOCK-----
```
