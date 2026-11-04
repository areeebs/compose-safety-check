# Compose Safety Check

A small, beginner-focused command-line tool that explains a few Docker Compose settings worth reviewing before you start a stack.

> **Status:** Early learning project (v0.1.0). Rules are intentionally limited and have not been independently audited. This is not a replacement for a security scanner or a production review.

## What it does

- Reads one or more Compose files through `docker compose config`.
- Flags selected risky settings and explains what a beginner can review.
- Supports human-readable and JSON output.
- Does not build or start containers.
- Does not print environment values, Compose stderr, or suspected secret contents.

## Requirements

- Python 3.10 or newer
- Docker CLI with the Docker Compose plugin

Check that both are available:

```sh
python3 --version
docker compose version
```

## Run it

From this repository:

```sh
python3 compose_safety_check.py --file examples/review-me/compose.yaml
```

To merge an override file just as Compose does, pass both files in order:

```sh
python3 compose_safety_check.py \
  --file examples/review-me/compose.yaml \
  --file examples/review-me/compose.override.yaml
```

Machine-readable output is available for editor integrations or learning exercises:

```sh
python3 compose_safety_check.py --file examples/review-me/compose.yaml --json
```

## Use it in GitHub Actions

The repository also provides a composite action. It needs Python 3 and the Docker CLI with the Compose plugin already available on the runner. It does not build or start services. This early project does not have a tagged action release yet; the example uses `main` so you can try it. For a production workflow, review and pin a specific commit before adopting it.

```yaml
name: Compose review
on:
  pull_request:
  push:

jobs:
  compose-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: areeebs/compose-safety-check@main
        with:
          files: |
            compose.yaml
            compose.override.yaml
```

The action returns a failing status for high-severity findings. Medium findings are reported without failing the job. Review the rule list and limitations below before relying on it in a deployment workflow.

Exit codes: `0` means no high-severity findings, `1` means at least one high-severity finding, and `2` means the configuration could not be read. Medium findings do not change the exit code.

## Current rules

| Rule | Severity | What it checks |
| --- | --- | --- |
| CSC001 | High | `privileged: true` |
| CSC002 | High | Host network, PID, or IPC namespace |
| CSC003 | High | A mount that references `docker.sock` |
| CSC004 | Medium | Broad capabilities such as `SYS_ADMIN`, `NET_ADMIN`, or `ALL` |
| CSC005 | Medium | An image with no tag or the mutable `latest` tag |
| CSC006 | Medium | A published host port not explicitly bound to loopback |
| CSC007 | High | A non-empty environment entry with a secret-like key name |

The tool asks Compose for canonical JSON with interpolation and `.env` resolution disabled, so the checker can inspect structure without expanding local variables. It never includes raw environment values in its findings. Docker documents the canonical configuration output and these options in [`docker compose config`](https://docs.docker.com/reference/cli/docker/compose/config/).

## Example

The intentionally risky sample in `examples/review-me/compose.yaml` should produce findings. Read it, run the checker, then edit the file and see which findings disappear. The values in the sample are fake; never put real credentials in an example file.

## Limits

This is a small ruleset, not a full security analysis. It does not inspect image contents, Dockerfiles, runtime behavior, remote registries, secrets referenced outside the Compose model, or every possible spelling of a risky configuration. A clean result does not mean a stack is secure. For real deployments, use maintained security tooling and review the actual threat model.

## Contributing

Beginner-friendly rule explanations and examples are welcome. Please include the Compose setting being discussed, its expected finding, a safe suggestion, and the Docker Compose version used to check it. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
