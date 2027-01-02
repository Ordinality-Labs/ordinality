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
  config = function(plugin)
    vim.opt.rtp:append(plugin.dir .. "/editors/neovim")
    require("ordinality").setup({
      executable = "ord",
      lock_timeout = "5s",
      log_limit = 50,
      status_debounce_ms = 100,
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
        highlight = "Comment",
        prefix = "  ",
        mode = "all", -- "all" | "current_line"
        relative_time = true,
        show_provenance = true,
      },
      signs = {
        enabled = false,
        debounce_ms = 120,
        priority = 6,
        add = "┃",
        change = "┃",
        delete = "▁",
        topdelete = "‾",
        changedelete = "~",
      },
      conflicts = {
        enabled = true,
        highlights = true,
        virtual_text = true,
        debounce_ms = 80,
        priority = 200,
        keymaps = {
          enabled = true,
          next = "]x",
          prev = "[x",
          pick = nil, -- defaults to <keymaps.prefix>x when keymaps.enabled is true
        },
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
| `:OrdOps [limit]` | Open floating operation log browser (`ord op log --json`); `<CR>` previews and confirms `ord undo --op <id>` |
| `:OrdHistory [path]` | Open rename-following per-file history (`ord log --follow --json`); `<CR>` opens syntax-highlighted diff vs parent |
| `:OrdLog [rev]` | Open repository revision log with DAG glyphs and branch/remote/tag/conflict badges (`<CR>` revision details + file diff drill-down, `e` evolog, `s` switch, `d` describe, `y` yank, `r` refresh) |
| `:OrdEvolog [rev]` | Open Change ID evolution history (`ord evolog -r <rev> --json`, defaulting to `@`) with `<CR>` revision details, `r` refresh, `y` yank, `?` help, and `q` close |
| `:OrdSave [message]` | Save working copy changes via `ord save -m <msg> --non-interactive --json` |
| `:OrdDescribe [message]` | Update the active revision description via `ord describe -m <msg> --json` |
| `:OrdSwitch [target]` | Switch to a branch or revision; opens the branch picker when called without arguments |
| `:OrdUndo [op_id]` | Preview via `--dry-run` and confirm undo when called without an operation ID, or undo a specific operation ID |
| `:OrdPick` | Fuzzy-pick a revision via Telescope, fzf-lua, `Snacks.picker`, or `vim.ui.select` with live previews and quick actions (`<C-o>` details, `<C-e>` evolog, `<C-y>` yank ID) |
| `:OrdSigns [on\|off\|toggle]` | Toggle asynchronous gutter diff signs against parent revision `@-` |
| `:OrdNextHunk` / `:OrdPrevHunk` | Jump to the next or previous diff hunk in the active buffer |
| `:OrdPreviewHunk` | Open a floating preview of the diff hunk at cursor |
| `:OrdResetHunk` | Reset the diff hunk at cursor via `ord restore` after a `--dry-run` confirmation preview |
| `:OrdConflicts [rev]` | Open the conflicts browser (`ord resolve --list`) |
| `:OrdResolveTake [side] [paths...]` | Take a conflict side (`ours`, `theirs`, `base`, `both`) via `ord resolve --take` (prompts if side is omitted) |
| `:OrdResolveMark [paths...]` | Mark conflict path(s) resolved via `ord resolve --mark-resolved` |
| `:OrdConflictNext` / `:OrdConflictPrev` | Jump to the next or previous inline conflict hunk in the active buffer |
| `:OrdConflictTake [side]` | Resolve the conflict hunk at cursor via `ord resolve --take <side> --hunk <N>` (prompts if omitted) |
| `:OrdConflictPick` | Interactively pick a valid side for the conflict hunk at cursor (`merge`, `rebase`, `undo-run`, or stacked multi-sided) |
| `:OrdRestore [--from rev] [paths...]` | Restore file(s) from parent or a revision with dry-run preview (`ord restore`) |
| `:OrdRebase [dest] [source]` | Rebase revisions onto `dest` with dry-run preview (`ord rebase`) |
| `:OrdSquash [message]` | Squash working copy into parent with dry-run preview (`ord squash`) |
| `:OrdAbandon [revs...]` | Abandon revision(s) with dry-run preview (`ord abandon`) |
| `:OrdStash [list\|push\|pop\|apply\|drop] [arg]` | Open the stash browser (`list`) or run `ord stash` `push`, `pop`, `apply`, or `drop` (with dry-run preview) |
| `:OrdRedo` | Redo the last undone operation with dry-run preview (`ord redo`) |
| `:OrdBranchCreate [name] [rev]` | Create a new branch (`ord branch create`) |
| `:OrdBranchDelete [name]` | Delete a branch (`ord branch delete`) after confirmation |
| `:OrdAgents` | Open the agent runs browser (`ord agent list`); press `<CR>` or `u` on a run to preview and confirm rollback via `ord undo --run <id>` |
| `:OrdAgentRollback [run_id]` | Preview (`ord undo --run <id> --dry-run`) and roll back an agent run (`ord undo --run <id> --yes`) |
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

- `<leader>os` — Status (`:OrdStatus`)
- `<leader>ob` — Toggle inline blame (`:OrdBlame`)
- `<leader>oB` — Blame hover card (`:OrdBlameHover`)
- `<leader>oh` — Per-file history (`--follow`) (`:OrdHistory`)
- `<leader>ol` — Revision log (`:OrdLog`)
- `<leader>oe` — Change ID evolution log (`:OrdEvolog`)
- `<leader>oo` — Operation log browser (`:OrdOps`)
- `<leader>ow` — Save working copy (`:OrdSave`)
- `<leader>od` — Describe change (`:OrdDescribe`)
- `<leader>ou` — Interactive undo (with dry-run preview) (`:OrdUndo`)
- `<leader>op` — Preview diff hunk at cursor (`:OrdPreviewHunk`)
- `<leader>or` — Reset diff hunk at cursor (`:OrdResetHunk`)
- `<leader>oc` — Conflicts browser (`:OrdConflicts`)
- `<leader>ox` — Pick conflict hunk side at cursor (`:OrdConflictPick`)
- `<leader>oz` — Stash browser (`:OrdStash`)
- `<leader>oa` — Agent runs browser (`:OrdAgents`)
- `]c` — Next diff hunk (`:OrdNextHunk`)
- `[c` — Previous diff hunk (`:OrdPrevHunk`)
- `]x` — Next conflict hunk (`:OrdConflictNext`)
- `[x` — Previous conflict hunk (`:OrdConflictPrev`)

## Running Headless Automated Tests

```bash
# Uses target/debug/ord by default (or set ORD_BIN=/path/to/ord)
./editors/neovim/tests/run.sh
```
