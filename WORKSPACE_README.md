# Finding the Vulnivity project root

Run `Get-Location` and `Get-ChildItem -Name` in PowerShell. The application root (`vulnivity/`) contains `start.ps1`, `backend`, `frontend`, `config`, and `scripts` together. A parent directory containing only a `README.md` and a nested `vulnivity/` checkout is the outer workspace.

## Running Vulnivity and checks

| Current directory | Isolated check | Normal startup |
| --- | --- | --- |
| Parent workspace (`lvapt/`) | `.\vulnivity\start.ps1 -Check` | `.\vulnivity\start.ps1` |
| Application root (`vulnivity/`) | `.\start.ps1 -Check` | `.\start.ps1` |

The launcher resolves the virtual environment relative to its own location. Run setup, `pytest`, `ruff`, and `mypy` **from the `vulnivity/` application root** because setup scripts use relative paths and integration subprocess tests expect `backend.*` on `PYTHONPATH` from the repository root:

```powershell
.\scripts\setup_windows.ps1
.\.venv\Scripts\python.exe -m pytest backend/tests -q
.\.venv\Scripts\python.exe -m ruff check backend
.\.venv\Scripts\python.exe -m mypy backend
```

Configuration files live under `vulnivity/`: copy `.env.example` to `.env` in the application root, and edit `config/tool_config.yaml` and `config/scan_profiles.yaml` there.

## Nested Git repositories and worktrees

The parent workspace and `vulnivity/` may belong to **separate Git repositories** (for example, an outer workspace repository or linked worktree holding local planning notes vs. the `vulnivity/` application repository). Always run `git` commands inside `vulnivity/` (or with `git -C vulnivity ...`) when checking application code or pushing to `dev2`.

## When two editors disagree

In each editor, run the following from the `vulnivity/` application root:

```powershell
git rev-parse --show-toplevel
git status --short --branch
git log -1 --oneline
```

Compare the repository root first (`.../vulnivity`), then the active branch (`dev2` on the `vulnivity` remote), commit hash, and changed files. Two editors can show the same commit while one checkout has local edits. A branch name alone cannot identify the code running in an already open terminal.

Return to the [project overview](README.md), [product vision](docs/VULNIVITY_VISION.md), [first-time setup](docs/INSTALLATION.md), or [documentation index](docs/INDEX.md).
