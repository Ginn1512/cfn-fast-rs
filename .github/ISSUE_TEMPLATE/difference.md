---
name: Output differs from cfn-lint
about: cfnrs prints something cfn-lint 1.61.0 does not, misses a line, or differs in message, position, order or exit code
labels: difference
---

**System:** Linux / macOS / Windows

**Command:**

```
cfnrs -f parseable template.yaml
```

**Template** (or the smallest part of it that shows the difference):

```yaml

```

**cfnrs output:**

```

```

**cfn-lint 1.61.0 output** (`cfn-lint -f parseable template.yaml`):

```

```
