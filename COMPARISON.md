# Reversible privacy plugins for CLIProxyAPI compared
English | [简体中文](COMPARISON.zh-CN.md)

This page compares three plugins for [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) that replace confidential values before a request leaves the machine and put them back into the answer: this one, Pseudonymizer, [cpa-reductant](https://github.com/Moraxyc/cpa-reductant), which builds on the redaction package of [Magpie](https://github.com/yetone/magpie), and [cpa-masking](https://github.com/ygq-future/cpa-masking), modelled after Magpie. A fourth, [SecretGuard](https://github.com/OnCloud125252/cpa-secretguard), does the same for credentials only and is not measured here.

It is written by the author of Pseudonymizer. Compared are Pseudonymizer 1.0.0, cpa-reductant v0.1.13 at `0e22abf` and cpa-masking v0.1.3 at `17c557d`, as of 24 December 2026. Rows marked "measured" come from a test that sent the same invented values through the request and response code of all three; the other rows come from documentation and source. The test ran against the plugins' Go code, not inside a running proxy, and without the optional NER models and image recognition. The scripts, how to run them yourself and how to read their output are in [compare](compare/README.md). Corrections are welcome as an issue.


## Which one fits
- **Pseudonymizer** if you work with Claude Code on servers and networks, and the model has to handle hosts, addresses and paths it must not know. It supports the Anthropic format only, refuses requests in others, and has no web panel.
- **cpa-reductant** if you use several client formats, want a panel, metrics and rules per model, or need names recognised that are on no list. It leaves private addresses and directory names alone.
- **cpa-masking** if you want to configure everything in a panel. In the version tested, values inside earlier tool calls leave in clear text.

---


# What the model sees
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| Stand-in | Same shape as the value: a host name, an address, a valid IBAN, a person's name | `{{KIND_xxxxxxxx}}`; with `shape: true` a made-up key of the same form, for secrets only [1](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/shape.go#L23) | `{{TYPE_xxxxxxxx}}` [2](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/vault.go#L206) |
| Listed networks keep host, gateway and neighbour related | Yes | No | No |
| Same value in another conversation (measured) | Another stand-in | The same stand-in | The same stand-in |
| Rest of the request byte for byte unchanged (measured) | Yes | Yes | No, the JSON is rebuilt and integers beyond 2^53 lose digits |

---


# What is detected
Measured, one sentence per value. "Option" means off by default and found once switched on. A value on your own word list is replaced by all three.

| Value | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| E-mail address, GitHub token | Yes | Yes | Yes |
| Chinese mobile number | Option | Yes | Yes |
| IBAN, MAC address, labelled serial number | Yes | Yes | No |
| Public IPv4 address | Yes | Option | Option |
| IPv6 address | Yes | Option | No |
| Private IPv4 address, network in CIDR notation | Yes | No [3](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/more.go#L151) | No |
| UUID, machine id, SSH host key fingerprint | Yes | No | No |
| User name in a home directory | Yes | Option | No |
| Unknown directory name, such as a customer's | Yes | No | No |
| Host name in a shell prompt | Only if listed | Option | Only if listed |

Not measured, from documentation and source:

| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| Credential rules | Gitleaks rules; betterleaks in a separate build | Own rules from Magpie | Gitleaks rules, updated from the panel [4](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md) |
| Names and addresses on no list | No | Optional NER model, local or over HTTP, including Presidio [5](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/pii-model.md) | Optional NER model, local or over HTTP [6](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#astrlink-guard-entity-detection) |
| Text in images | No | Optional OCR, in the code but not in the documentation [7](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/config/config.go#L68) | No |
| Script that collects a machine's identifiers for the list | Yes, `machine-ids.py` | No | No |
| List of values to leave alone | Directory names only | Yes, with wildcards | Yes, exact values |

---


# Where values are replaced
Measured with a listed word in each place of the request. Pseudonymizer refuses requests in the OpenAI and Gemini formats, so for it these rows speak of the Claude format; nothing leaves in the others.

| Place | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| System prompt, user text, tool results (Claude), function output (OpenAI Responses) | Yes | Yes | Yes |
| Input of earlier tool calls: Claude `tool_use`, OpenAI `arguments`, Gemini `functionCall` | Yes | Yes | **No** [8](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L1257) |
| Gemini `functionResponse` | Refused | Yes | No |
| Object keys inside a tool input | Yes | No | No |
| Tool descriptions | Yes | Yes | No |
| A token restored into a tool call stays protected in the next request | Yes | Yes | **No** |

The last row matters most for coding agents. A plugin restores the original into the tool call so that the command works, and the client sends that call back as part of the history. If the way out skips it, the provider receives the original with the next request.

---


# The way back
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| Restored formats | Anthropic Messages only; requests in other formats are refused, or pass unfiltered if you exempt them | Claude, OpenAI Chat and Responses, Gemini, Codex and others [9](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md) | Claude, OpenAI Chat and Responses, Gemini [10](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#overview) |
| Stand-in split across two stream events (measured) | Yes | Yes | Yes |
| Multi-line private key restored into a streamed tool call (measured) | Valid JSON | Valid JSON | Broken JSON [11](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L985) |
| Streamed Claude text that ends in `{` (measured) | Complete | Complete | The brace is lost |
| Claude thinking in the client (measured) | Shows the stand-ins | Shows the originals | Shows the originals |
| The same thinking in the next request (measured) | As the model wrote it | As the model wrote it | With the originals, so the text no longer matches its signature |

---


# Isolation, storage and failure
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| Another caller can have a stand-in resolved (measured) | No | Yes by default, no with `scope_isolation: true` | Yes |
| Originals on disk | No, unless the audit log is switched on | No, only a key and hashes with `key_path` [12](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md) | Yes, `history.json` holds the latest masked requests with their originals, mode 0600 [13](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/history.go#L105) |
| Stand-ins stable across a restart | Yes | With `key_path` | Yes |
| Request body that is not JSON | Blocked, configurable | Blocked [14](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/interceptor.go#L108) | Forwarded unfiltered [15](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L693) |
| NER model not available | Not applicable | Continues with the rules, or 503 with `strict: true` | Always continues with the rules [16](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/config.go#L151) |
| Text added between the two request hooks | Second pass with the same stand-ins | Not filtered in requests without streaming; streamed ones take another route that was not examined [17](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/cpa.go#L294) | Second pass |

---


# Operation
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| Installation | Plugin store; binaries for Linux, macOS and Windows | Plugin store; binaries for Linux, macOS and Windows; Nix [18](https://github.com/Moraxyc/cpa-reductant/releases/tag/v0.1.13) | Plugin store; binaries for Linux, macOS, Windows and FreeBSD [19](https://github.com/ygq-future/cpa-masking/releases/tag/v0.1.3) |
| Configuration | `config.yaml` and a term file | `config.yaml` | Web panel |
| Web panel | No; the separate [cpa-wiretap](https://github.com/ToS0/cpa-wiretap) shows the traffic | Yes, with preview and capture [20](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/management.md) | Yes, with preview and request records |
| Warn or block instead of replacing | No | Per kind of value | One setting for everything |
| Different rules per model or format | Skip only | Yes | Skip only |
| Metrics and alerts | Log lines | Prometheus and webhook | Statistics in the panel |
| License | MIT | MIT | MIT |

---


# Sources
1. [Magpie: which values get a made-up key instead of a placeholder](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/shape.go#L23)
2. [cpa-masking: how a placeholder is made](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/vault.go#L206)
3. [Magpie: the IP rule excludes private addresses](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/more.go#L151)
4. [cpa-masking README: Gitleaks rules](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md)
5. [cpa-reductant: PII model](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/pii-model.md)
6. [cpa-masking README: AstrLink Guard](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#astrlink-guard-entity-detection)
7. [cpa-reductant: image settings in the configuration](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/config/config.go#L68)
8. [cpa-masking: block types the way out skips](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L1257)
9. [cpa-reductant: supported protocols](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md)
10. [cpa-masking README: overview](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#overview)
11. [cpa-masking: originals restored into stream fragments without JSON escaping](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L985)
12. [cpa-reductant: state and isolation settings](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md)
13. [cpa-masking: request records written to history.json](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/history.go#L105)
14. [cpa-reductant: a body that is not JSON is refused](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/interceptor.go#L108)
15. [cpa-masking: a body that is not a JSON object passes](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L693)
16. [cpa-masking: the guard always fails open](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/config.go#L151)
17. [cpa-reductant: the hook after authentication returns unchanged](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/cpa.go#L294)
18. [cpa-reductant v0.1.13](https://github.com/Moraxyc/cpa-reductant/releases/tag/v0.1.13)
19. [cpa-masking v0.1.3](https://github.com/ygq-future/cpa-masking/releases/tag/v0.1.3)
20. [cpa-reductant: web UI and HTTP API](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/management.md)
