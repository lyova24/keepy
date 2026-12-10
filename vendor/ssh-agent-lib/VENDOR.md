# ssh-agent-lib

Keepy vendors the `ssh-agent-lib` 0.6.0 library source and its MIT and Apache
licenses from crates.io. The published crate identifies upstream commit
`59707d160628ca4804a7e21cf4e8a5cdc59f2e02` in
[wiktor-k/ssh-agent-lib](https://github.com/wiktor-k/ssh-agent-lib/tree/59707d160628ca4804a7e21cf4e8a5cdc59f2e02).

The local compatibility patch updates the library to `ssh-key` 0.7,
`ssh-encoding` 0.4 and `signature` 3. This lets Keepy use the fixed
Curve25519 and elliptic-curve arithmetic releases while retaining the
upstream SSH agent protocol and transport code.
