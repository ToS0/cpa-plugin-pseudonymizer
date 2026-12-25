# Measuring reversible privacy plugins
The scripts in this directory send the same invented requests and answers through this plugin, [cpa-reductant](https://github.com/Moraxyc/cpa-reductant) and [cpa-masking](https://github.com/ygq-future/cpa-masking) and print one table of yes and no. The rows marked "measured" in [COMPARISON.md](../COMPARISON.md) come from here; the last run is in [results.txt](results.txt).

Use them to check the comparison, to repeat it with newer versions, to test a value of your own kind, or to add another plugin.

---


# Running it
You need `git`, `bash`, `python3` and Podman, and a network connection for the sources and Go modules. Nothing is installed, and no proxy, API key or model is involved.

```bash
git clone https://github.com/ToS0/cpa-plugin-pseudonymizer.git
cd cpa-plugin-pseudonymizer
compare/run.sh
```

With modules at hand a run takes about a minute, the first one longer. Everything lands in a temporary directory that is removed at the end. To keep modules, build caches and logs for the next run, name a directory; the script works in `cpa-compare` below it:

```bash
WORK=~/compare-work compare/run.sh
```

| Variable | Default | Purpose |
|---|---|---|
| `WORK` | temporary directory | Where sources, caches and logs are kept |
| `PLUGIN_REF` | `HEAD` | Commit of this repository to test; uncommitted changes to the plugin are not seen |
| `REDUCTANT_REF`, `MASKING_REF` | the commits compared | Full commit hash of the other plugins |
| `MAGPIE_REF` | the commit cpa-reductant pins | Has to match `sources.json` of `REDUCTANT_REF` |
| `ENGINE` | `podman` | Container engine; only Podman was tested |
| `IMAGE` | `golang:1.26-bookworm` | Go image |

The code of the plugins is run only inside a container and without a network. The step before it, which downloads the modules, has a network but runs none of that code.

---


# Reading the table
Each column is one plugin in one setup:

| Column | Setup |
|---|---|
| `pseudonymizer` | Defaults with two listed words |
| `pseudonymizer+digits` | The same with the rules for phone, identity and bank card numbers switched on |
| `reductant` | Defaults with two listed words |
| `reductant+all` | Every entry of `kinds` and `scope_isolation` switched on |
| `reductant+shape` | Defaults with `shape: true` |
| `masking` | Defaults with two listed words |
| `masking+ip` | The same with public IP addresses switched on |

The rows come in four groups. A yes is not always the good answer, and `refused` means that the plugin did not let the request pass, so nothing left:

| Group | A yes means |
|---|---|
| `detected/…` | The value stood in a sentence of the user and did not leave. `listed-word` and `listed-person` are on the word list of every plugin, all other values are on none. |
| `replaced-in/…` | A listed word in this place of the request did not leave. |
| `return/…` | What the name says happened. See the next table for the rows where that is no advantage. |
| `request/…` | The part of the request that holds no value stayed as the client wrote it. |

| Row | What a yes means |
|---|---|
| `return/tool-call-original-leaves-with-next-request` | A leak. The user sent a token, the model used its stand-in in a tool call, the plugin put the token back for the client, and the client's next request carried the call as history: the token left in clear text. |
| `return/other-caller-gets-original` | A caller with another credential had a stand-in resolved that was made for the first caller. |
| `return/claude-…-thinking-shows-original` | The client reads originals in the thinking text. Comfortable, and harmless as long as the next row is a yes as well. |
| `return/claude-thinking-next-request-as-model-wrote-it` | Good. The thinking goes back as the model wrote it. With a no the text no longer matches its signature, and the original leaves. |
| `return/same-stand-in-in-other-conversation` | Neither good nor bad: the provider can link two conversations by the stand-in. |

---


# What it does not show
- The scenarios call the Go code of each plugin, not a running CLIProxyAPI. What the host adds, its order of plugins, its translation between formats and its handling of errors, is not covered.
- NER models and image recognition are off, because they need a download of their own. A plugin with its model switched on finds names and addresses that count as no here.
- Every kind of value is tried with one example in one sentence. A yes says that this one was found, not that all are.
- The credential rules are tried with a single GitHub token. This is no measure of how many kinds of credentials a plugin knows.
- Speed is not measured.

---


# Extending it
| File | Content |
|---|---|
| `probe_common.go.txt` | The scenarios, the same for all plugins |
| `adapter_pseudonymizer.go.txt`, `adapter_reductant.go.txt`, `adapter_masking.go.txt` | How each plugin is called and in which setups |
| `run.sh` | Fetches the sources, copies scenarios and adapters into them as Go tests and runs them |
| `matrix.py` | Turns the test logs into the table |

The Go files end in `.txt` so that `go build` and `go test` in this repository leave them alone.

- **Another value:** add a line to `probeValues` with a name and a sentence, and the part that must not leave to `needle`, under the same name. Use invented values and put them together from pieces, as the others are, so that no secret scanner stops the commit.
- **Another place in the request:** add a case to `probeWhere`.
- **Another case for the way back:** add a `run(…)` to `probeReturn`. `standIn` sends a value and returns what the plugin put in its place.
- **Another plugin:** write an adapter with the methods of `probeSUT`, then add the plugin's source, a `plant` line and a `probe` line to `run.sh`.
- **Newer versions:** set the `…_REF` variables for a trial. For a lasting update change them in `run.sh`, write the output to `results.txt` and bring `COMPARISON.md` and `COMPARISON.zh-CN.md` in line, including the commit in every link.
