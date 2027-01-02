# Ordinality Neovim Plugin (`ordinality.nvim`)

> **Early developer preview.** This Neovim plugin is early developer preview
> software under active development—not a production release, a
> production-readiness claim, or a compatibility promise. File formats are
> drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated
> build or cryptographic certification is offered.

Dependency-light Neovim 0.10+ Lua plugin for [Ordinality](https://github.com/Ordinality-Labs/ordinality), backed strictly by `ord --json` (`ordinality.cli.v1`) using standard `vim.system` and `vim.json` APIs.

## Requirements

- Neovim `0.10+` (`vim.system`, `vim.json`)
- `ord` CLI on your `PATH` (or configured via `executable`)
- Optional: [`telescope.nvim`](https://github.com/nvim-telescope/telescope.nvim), [`fzf-lua`](https://github.com/ibhagwan/fzf-lua), or [`snacks.nvim`](https://github.com/folke/snacks.nvim) (`Snacks.picker`) for fuzzy revision/branch pickers with live async previews and quick actions (falls back to built-in `vim.ui.select` when none are installed)

## Installation

### [`lazy.nvim`](https://github.com/folke/lazy.nvim)

```lua
{
  "Ordinality-Labs/ordinality",
  subdir = "editors/neovim",
  config = function()
    require("ordinality").setup({
      executable = "ord",
      lock_timeout = "5s",
      log_limit = 50,
      picker = "auto", -- "auto" | "telescope" | "fzf-lua" | "snacks" | "select"
      pickers = {
        preview = true,
        actions = {
          details = "<C-o>",
          evolog = "<C-e>",
          yank = "<C-y>",
        },
      },
      blame = {
        mode = "all", -- "all" | "current_line"
        relative_time = true,
        show_provenance = true,
      },
      keymaps = {
        enabled = true,
        prefix = "<leader>o",
      },
    })
  end,
}
```

### Local checkout / native `pack`

```bash
mkdir -p ~/.local/share/nvim/site/pack/ordinality/start
ln -s /path/to/ordinality/editors/neovim ~/.local/share/nvim/site/pack/ordinality/start/ordinality.nvim
```

## Commands

| Command | Description |
| --- | --- |
| `:OrdStatus` | Open floating working-copy status window (`<CR>` diff, `o` open, `r` refresh, `w` save, `d` describe, `u` undo, `y` yank, `?` help, `q` close) |
| `:OrdBlame` | Toggle inline virtual-text blame annotations (`Change ID · signer · relative time · [provenance]`) on the active buffer; refreshes asynchronously on save |
| `:OrdBlameHover` | Open a floating card with full revision ID, change ID, signer, timestamp, structured provenance details, and description for the cursor line (`d` diff, `e` evolog, `b` toggle blame, `y` yank Change ID, `q`/`<Esc>` close) |
| `:OrdOps [limit]` | Open floating operation log browser (`ord op log --json`): `<CR>` Operation Details (`ord op show --stat`), `d` diff vs `@`, `D` two-op range diff (`ord op diff`), `u` dry-run undo (`ord undo --op`), `R` dry-run restore (`ord op restore`), `r` refresh, `y` yank, `?` help, `q` close |
| `:OrdHistory [path]` | Open rename-following per-file history (`ord log --follow --json`); `<CR>` opens syntax-highlighted diff vs parent |
| `:OrdLog [rev]` | Open repository revision log with DAG glyphs and branch/remote/tag/conflict badges (`<CR>` revision details + file diff drill-down, `e` evolog, `s` switch, `d` describe, `y` yank, `r` refresh) |
| `:OrdEvolog [rev]` | Open Change ID evolution history (`ord evolog -r <rev> --json`, defaulting to `@`) with `<CR>` predecessor interdiff (fallback to parent diff), `m` toggle predecessor/parent mode, `r` refresh, `y` yank, `?` help, and `q` close |
| `:OrdSave [message]` | Save working copy changes via `ord save -m <msg> --non-interactive --json` |
| `:OrdDescribe [message]` | Update the active revision description via `ord describe -m <msg> --json` |
| `:OrdSwitch [target]` | Switch to a branch or revision; opens the branch picker when called without arguments |
| `:OrdUndo [op_id]` | Preview via `--dry-run` and confirm undo when called without an operation ID, or undo a specific operation ID |
| `:OrdPick` | Fuzzy-pick a revision via Telescope, fzf-lua, `Snacks.picker`, or `vim.ui.select` with live previews and quick actions (`<C-o>` details, `<C-e>` evolog, `<C-y>` yank ID) |
| `:OrdConflictNext` / `:OrdConflictPrev` | Jump to the next or previous inline conflict hunk in the active buffer |
| `:OrdConflictTake [side]` | Resolve the conflict hunk at cursor via `ord resolve --take <side> --hunk <N>` (prompts if omitted) |
| `:OrdConflictPick` | Interactively pick a valid side for the conflict hunk at cursor (`merge`, `rebase`, `undo-run`, or stacked multi-sided) |
| `:checkhealth ordinality` | Verify Neovim 0.10+, `ord` binary version, enclosing `.ord` repository, and optional picker availability |

## Statusline Integration

The plugin maintains an asynchronously refreshed, repository-keyed working-copy cache (debounced on `BufEnter` for file buffers, and refreshed on `BufWritePost` and Ordinality mutations):

```lua
-- Never spawns a subprocess during statusline redraws:
require("ordinality").statusline()      -- e.g. "ord:main (abc12345)*" or ""
require("ordinality").current_change()  -- { branch, short_change_id, change_id, dirty, conflicts, repo_root } | nil
```

## Floating Window Keymaps & Highlights

- Shared window keymaps: `<CR>` inspect/diff, `o` open file in previous window, `r` async refresh in place, `y` yank path or change ID, `?` toggle keymap legend, `q` close window (and closes side-by-side diff tabs cleanly).
- Side-by-side diffs detect the target file's filetype via `vim.filetype.match` for syntax/Treesitter highlighting.
- All floating windows and provenance badges use default linkable `Ordinality*` highlight groups (`default = true`, e.g. `OrdinalityHeader`, `OrdinalityWorkingCopy`, `OrdinalityConflict`, `OrdinalityAdded`, `OrdinalityModified`, `OrdinalityDeleted`, `OrdinalityRef`, `OrdinalityTag`, `OrdinalityFooter`, `OrdinalityProvenanceTrusted`, `OrdinalityProvenanceAgent`, `OrdinalityProvenanceUntrusted`, `OrdinalityProvenanceRevoked`, `OrdinalityProvenanceWorkingCopy`, `OrdinalityProvenanceUnknown`) that can be overridden by any colorscheme.

## Optional Default Keymaps

When `keymaps.enabled = true` (default prefix `<leader>o`):

- `<leader>os` — Status
- `<leader>ob` — Toggle inline blame
- `<leader>oB` — Blame hover card
- `<leader>oh` — Per-file history (`--follow`)
- `<leader>ol` — Revision log
- `<leader>oe` — Change ID evolution log
- `<leader>oo` — Operation log browser
- `<leader>ow` — Save working copy
- `<leader>od` — Describe change
- `<leader>ou` — Interactive undo (with dry-run preview)

## Running Headless Automated Tests

```bash
# Uses target/debug/ord by default (or set ORD_BIN=/path/to/ord)
./editors/neovim/tests/run.sh
```
