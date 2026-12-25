# CLIProxyAPI 可还原隐私插件对比
[English](COMPARISON.md) | 简体中文

本页对比三个 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 插件，它们都会在请求离开本机之前替换机密值，并在回答中把原值放回去：本插件 Pseudonymizer；基于 [Magpie](https://github.com/yetone/magpie) 脱敏包的 [cpa-reductant](https://github.com/Moraxyc/cpa-reductant)；以及参照 Magpie 实现的 [cpa-masking](https://github.com/ygq-future/cpa-masking)。第四个插件 [SecretGuard](https://github.com/OnCloud125252/cpa-secretguard) 只对凭据做同样的事，未在此实测。

本页由 Pseudonymizer 的作者撰写。对比的版本是 Pseudonymizer 1.0.0、cpa-reductant v0.1.13（`0e22abf`）和 cpa-masking v0.1.3（`17c557d`），截至 2026 年 12 月 24 日。标有“实测”的行来自一项测试，它把同样的虚构值送入三个插件的请求和响应代码；其余各行来自文档和源码。测试直接调用插件的 Go 代码，没有经过运行中的代理，也没有启用可选的 NER 模型和图像识别。脚本、如何自己运行以及如何阅读结果，见 [compare](compare/README.md)（英文）。欢迎通过 issue 指正。


## 适合谁
- **Pseudonymizer**：你用 Claude Code 管理服务器和网络，模型需要处理它不该知道的主机、地址和路径。只支持 Anthropic 格式，其他格式的请求会被拒绝；没有网页面板。
- **cpa-reductant**：你使用多种客户端格式，想要面板、指标和按模型区分的规则，或者需要识别不在任何列表上的人名。它不处理私有地址和目录名。
- **cpa-masking**：你想在面板中完成全部配置。在所测版本中，先前工具调用里的值会以明文离开本机。

---


# 模型看到什么
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 替身 | 与原值同形：主机名、地址、有效的 IBAN、人名 | `{{KIND_xxxxxxxx}}`；`shape: true` 时为同形的虚构密钥，仅限密钥类 [1](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/shape.go#L23) | `{{TYPE_xxxxxxxx}}` [2](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/vault.go#L206) |
| 列出的网络中，主机、网关和邻居的关系得以保留 | 是 | 否 | 否 |
| 同一个值在另一个会话中（实测） | 不同的替身 | 相同的替身 | 相同的替身 |
| 请求的其余部分逐字节不变（实测） | 是 | 是 | 否，JSON 会被重建，超过 2^53 的整数丢失精度 |

---


# 检测什么
实测，每种值一句话。“可选”表示默认关闭，开启后能识别。写进自己词表的值，三个插件都会替换。

| 值 | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 邮箱、GitHub 令牌 | 是 | 是 | 是 |
| 中国大陆手机号 | 可选 | 是 | 是 |
| IBAN、MAC 地址、带标签的序列号 | 是 | 是 | 否 |
| 公网 IPv4 地址 | 是 | 可选 | 可选 |
| IPv6 地址 | 是 | 可选 | 否 |
| 私有 IPv4 地址、CIDR 写法的网络 | 是 | 否 [3](https://github.com/yetone/magpie/blob/d6f224b544d2d48613c9e9dcd8c6a7697589e0ce/internal/redact/more.go#L151) | 否 |
| UUID、machine-id、SSH 主机密钥指纹 | 是 | 否 | 否 |
| 主目录中的用户名 | 是 | 可选 | 否 |
| 未知的目录名，例如客户的目录 | 是 | 否 | 否 |
| shell 提示符中的主机名 | 仅当在列表中 | 可选 | 仅当在列表中 |

未实测，来自文档和源码：

| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 凭据规则 | Gitleaks 规则；betterleaks 需单独构建 | 来自 Magpie 的自有规则 | Gitleaks 规则，可在面板中更新 [4](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md) |
| 不在任何列表上的人名和住址 | 否 | 可选 NER 模型，本地或 HTTP，支持 Presidio [5](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/pii-model.md) | 可选 NER 模型，本地或 HTTP [6](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#astrlink-guard-entity-detection) |
| 图片中的文字 | 否 | 可选 OCR，代码中有，文档中没有 [7](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/config/config.go#L68) | 否 |
| 为列表收集本机标识的脚本 | 有，`machine-ids.py` | 无 | 无 |
| 放行列表 | 仅目录名 | 有，支持通配符 | 有，精确值 |

---


# 在哪些位置替换
实测，把一个列表中的词放在请求的各个位置。Pseudonymizer 拒绝 OpenAI 和 Gemini 格式的请求，因此这些行对它而言只涉及 Claude 格式；其他格式下没有任何内容离开本机。

| 位置 | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 系统提示、用户文本、工具结果（Claude）、函数输出（OpenAI Responses） | 是 | 是 | 是 |
| 先前工具调用的输入：Claude `tool_use`、OpenAI `arguments`、Gemini `functionCall` | 是 | 是 | **否** [8](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L1257) |
| Gemini `functionResponse` | 拒绝 | 是 | 否 |
| 工具输入中的对象键 | 是 | 否 | 否 |
| 工具描述 | 是 | 是 | 否 |
| 还原到工具调用中的令牌，在下一个请求中仍受保护 | 是 | 是 | **否** |

最后一行对编程代理最重要。插件把原值放回工具调用，命令才能执行；客户端随后把这次调用作为历史记录再发出去。如果出站方向跳过它，提供商就会在下一个请求中收到原值。

---


# 返回方向
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 可还原的格式 | 仅 Anthropic Messages；其他格式的请求会被拒绝，若将其排除则不经过滤通过 | Claude、OpenAI Chat 和 Responses、Gemini、Codex 等 [9](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md) | Claude、OpenAI Chat 和 Responses、Gemini [10](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/README.en.md#overview) |
| 替身被拆在两个流事件中（实测） | 是 | 是 | 是 |
| 多行私钥还原到流式工具调用中（实测） | JSON 有效 | JSON 有效 | JSON 损坏 [11](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L985) |
| 以 `{` 结尾的 Claude 流式文本（实测） | 完整 | 完整 | 丢失该括号 |
| 客户端中的 Claude thinking（实测） | 显示替身 | 显示原值 | 显示原值 |
| 同一段 thinking 在下一个请求中（实测） | 与模型所写一致 | 与模型所写一致 | 带有原值，文本与签名不再匹配 |

---


# 隔离、存储与故障
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 另一个调用方能否让替身被还原（实测） | 否 | 默认可以，`scope_isolation: true` 时不可以 | 可以 |
| 原值写入磁盘 | 否，除非开启审计日志 | 否，设置 `key_path` 时只写密钥和哈希 [12](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/configuration.md) | 是，`history.json` 保存最近被脱敏的请求及其原值，权限 0600 [13](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/history.go#L105) |
| 重启后替身保持不变 | 是 | 设置 `key_path` 时 | 是 |
| 请求体不是 JSON | 拦截，可配置 | 拦截 [14](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/interceptor.go#L108) | 未经过滤直接转发 [15](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/service.go#L693) |
| NER 模型不可用 | 不适用 | 继续使用规则，`strict: true` 时返回 503 | 始终继续使用规则 [16](https://github.com/ygq-future/cpa-masking/blob/17c557def3e582ba52d09419530ac2f13e728922/internal/masking/config.go#L151) |
| 两个请求钩子之间加入的文本 | 第二遍处理，替身相同 | 非流式请求不过滤；流式请求走另一条路径，未作检查 [17](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/internal/adapter/cpa.go#L294) | 第二遍处理 |

---


# 运维
| | Pseudonymizer | cpa-reductant | cpa-masking |
|---|---|---|---|
| 安装 | 插件商店；Linux、macOS、Windows 二进制文件 | 插件商店；Linux、macOS、Windows 二进制文件；Nix [18](https://github.com/Moraxyc/cpa-reductant/releases/tag/v0.1.13) | 插件商店；Linux、macOS、Windows、FreeBSD 二进制文件 [19](https://github.com/ygq-future/cpa-masking/releases/tag/v0.1.3) |
| 配置 | `config.yaml` 和词条文件 | `config.yaml` | 网页面板 |
| 网页面板 | 无；独立的 [cpa-wiretap](https://github.com/ToS0/cpa-wiretap) 可显示流量 | 有，带预览和抓包 [20](https://github.com/Moraxyc/cpa-reductant/blob/0e22abfcf59de2cb1ab86a6af6637554ecca0b85/docs/en/management.md) | 有，带预览和请求记录 |
| 告警或拦截，而不是替换 | 否 | 按值的类别 | 全局一个设置 |
| 按模型或格式使用不同规则 | 只能跳过 | 可以 | 只能跳过 |
| 指标与告警 | 日志行 | Prometheus 和 webhook | 面板中的统计 |
| 许可证 | MIT | MIT | MIT |

---


# 来源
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
