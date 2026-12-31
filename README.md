# disk-steward

A std-only Rust job that keeps a host's free space above a floor. One run measures free space, walks the **declared**
consumers and sweeps them by policy (smallest blast radius first: logs, scratch Rust `target/` dirs, age-limited files,
then `nix-collect-garbage`), writes `report.txt` / `report.json`, and optionally sends one contentless ntfy pointer per
incident and a chitin `disk.report`. Undeclared big directories are only listed, never deleted.

**Safe by default:** `live = false` and every consumer's `enable = false`. Deletion needs both. It never deletes a git
checkout (a dir holding `.git`), a dir with open files (per `lsof`), or anything newer than `min_age_hours`.
`age-files` also skips `.git` dirs and bare repos under its `path`, and refuses the whole consumer (its row says so)
when `path` cannot be resolved or resolves to a place inside a checkout, a `.git` dir or a bare repo.

**No silent defaults:** a setting that is left out has its default. One that is written down but cannot be read (`30d` for a
number of days), a name the kind does not know (misspelt, or from a newer version), or one name with two values refuses that
consumer: nothing of it is deleted, and its row in the report says why. Such a fault in a global setting refuses every consumer.

## Home Manager

```nix
inputs.disk-steward = { url = "github:bdelanghe/disk-steward"; inputs.nixpkgs.follows = "nixpkgs"; inputs.home-manager.follows = "home-manager"; };
# modules = [ disk-steward.homeManagerModules.default ];
programs.diskSteward = {
  enable = true;
  consumers.scratch-rust-targets = { kind = "rust-target"; settings = { roots = "/tmp/scratch"; budget_gb = 60; min_age_hours = 24; }; };
  consumers.nix-store = { kind = "nix-gc"; settings = { keep_days = 14; bin = "/nix/var/nix/profiles/default/bin/nix-collect-garbage"; }; };
  consumers.big-db = { kind = "watch"; settings = { path = "/var/db/x"; budget_gb = 50; }; };
};
```

Consumer kinds and their settings: `logs` (`files`, `rotate_mb`, `keep`), `rust-target` (`roots`, `budget_gb`,
`min_age_hours`, `exclude`, `depth`, `orphans`; it also takes Bazel output bases found under `roots`. With `orphans = "reclaim"`, one whose
workspace was deleted goes whatever the budget says, still only when old enough and with no open files. A workspace
that cannot be reached does not count as deleted: nothing under `/Volumes`, `/mnt`, `/media`, `/net` or `/run/media`
ever does. A workspace on a mount point somewhere else can still read as deleted while unmounted, which costs a cold
build. Off by default, and `reclaim` is the only value), `age-files` (`path`, `max_age_days`, `budget_gb`; the budget is only shown), `watch` (`path`, `budget_gb`; report only), `nix-gc`
(`keep_days`, `bin`, `settle_secs`: a gc waits this long after the machine wakes, default 600, 0 = no wait; launchd
fires a missed interval the moment a Mac wakes, and the next interval run does the gc instead; `max_hold_secs`: a gc
that has waited this long runs anyway, default 21600, so a machine that only wakes briefly still collects). Optional: `ntfy` (a binary called as `<bin> push -t TITLE MESSAGE`), `chitin.package` / `chitin.as`.

## Checks

`nix flake check`: the crate's unit tests (in the package build), the conf renderer, static safety properties, and on
macOS the module evaluated under Home Manager.
