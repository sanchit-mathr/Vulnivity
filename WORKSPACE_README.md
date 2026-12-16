# Finding the Vulnivity project root

Run `Get-Location` and `Get-ChildItem -Name` in PowerShell. The application root contains `start.ps1`, `backend`, `frontend` and `scripts` together. A directory containing only a README and a nested checkout is the parent workspace.

## Running Vulnivity

| Current directory | Isolated check | Normal startup |
| --- | --- | --- |
| Parent of `vulnivity` | `.\vulnivity\start.ps1 -Check` | `.\vulnivity\start.ps1` |
| Application root | `.\start.ps1 -Check` | `.\start.ps1` |

The launcher resolves the virtual environment relative to its own location. Run setup from the application root because the setup script uses relative paths.

## When two editors disagree

In each editor, run the following from the application root.

```powershell
git rev-parse --show-toplevel
git status --short --branch
git log -1 --oneline
```

Compare the root first, then the commit and the list of changed files. Two editors can show the same commit while one checkout has local edits. A branch name alone cannot identify the code running in an already open terminal.

Return to the [project overview](README.md) or [first-time setup](docs/INSTALLATION.md).
