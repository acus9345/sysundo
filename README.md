# sysundo

Undo for AI agents across a whole Windows PC: files on every fixed NTFS volume, the registry, window layout, the clipboard and processes started since a checkpoint.

Status: `0.1.0` in development, not released. Design and slices: [`docs/SPEC.md`](docs/SPEC.md).

```
sysundo checkpoint --agent claude      # mark now
sysundo undo                           # preview what the agent changed
sysundo undo --apply                   # put it back (re-checks every step)
sysundo redo --apply                   # undo the undo
```

Whole-system coverage needs the elevated helper (`sysundo broker install`, one UAC prompt). Without it, sysundo covers chosen folders and HKCU only.
