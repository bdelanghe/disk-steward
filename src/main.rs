//! disk-steward: a std-only host disk steward (Bobby 2026-10-25).
//!
//! One run = measure free space, walk the DECLARED consumers, sweep by policy (smallest blast radius first:
//! logs, then scratch rust targets, then age-limited captures, then nix gc), write a report table, and send
//! at most one contentless ntfy pointer per incident (free space under the floor). Nothing outside a declared
//! consumer is ever deleted; undeclared big directories are only reported. Deletion needs BOTH `mode=live`
//! and `enabled=true` on the consumer; the default is a read-only dry run.
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

const GB: u64 = 1024 * 1024 * 1024;
const MB: u64 = 1024 * 1024;

#[derive(Debug, Clone, Default)]
struct Consumer {
    name: String,
    kv: BTreeMap<String, String>,
    /// What `parse_config` could not take as a setting (see `faults`).
    unread: Vec<String>,
}

impl Consumer {
    fn s(&self, k: &str) -> Option<&str> {
        self.kv.get(k).map(|v| v.as_str())
    }
    fn n(&self, k: &str, d: u64) -> u64 {
        self.s(k).and_then(|v| v.parse().ok()).unwrap_or(d)
    }
    fn list(&self, k: &str) -> Vec<String> {
        self.s(k)
            .map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
            .unwrap_or_default()
    }
    fn enabled(&self) -> bool {
        self.s("enabled") == Some("true")
    }
}

#[derive(Debug, Default)]
struct Config {
    global: BTreeMap<String, String>,
    consumers: Vec<Consumer>,
    /// As `Consumer::unread`, for the lines above the first consumer.
    unread: Vec<String>,
}

impl Config {
    fn g(&self, k: &str) -> Option<&str> {
        self.global.get(k).map(|v| v.as_str())
    }
    fn gn(&self, k: &str, d: u64) -> u64 {
        self.g(k).and_then(|v| v.parse().ok()).unwrap_or(d)
    }
    fn live(&self) -> bool {
        self.g("mode") == Some("live")
    }
}

/// What a setting takes.
enum Takes {
    Text,
    /// A whole number, which this program multiplies by the given unit: the product has to fit too, or it would wrap to a small one.
    Whole(u64),
    OneOf(&'static [&'static str]),
}
use Takes::{OneOf, Text, Whole};

const GLOBALS: &[(&str, Takes)] = &[
    ("mode", OneOf(&["live", "dry-run"])), ("volume", Text), ("floor_gb", Whole(GB)), ("state_dir", Text), ("lsof", Text), ("ntfy", Text),
    ("chitin", Text), ("chitin_as", Text), ("scan_roots", Text), ("undeclared_gb", Whole(GB)),
];

/// Every setting a kind reads, beside `kind` and `enabled`. None: there is no such kind. A setting that the code starts to read is added
/// here, or its consumer is refused.
fn settings_of(kind: &str) -> Option<&'static [(&'static str, Takes)]> {
    let own: &'static [(&'static str, Takes)] = match kind {
        "logs" => &[("files", Text), ("rotate_mb", Whole(MB)), ("keep", Whole(1))],
        "rust-target" => &[
            ("roots", Text), ("exclude", Text), ("budget_gb", Whole(GB)), ("min_age_hours", Whole(3600)), ("depth", Whole(1)), ("orphans", OneOf(&["reclaim"])),
        ],
        "age-files" => &[("path", Text), ("max_age_days", Whole(86400)), ("budget_gb", Whole(GB))],
        "watch" => &[("path", Text), ("budget_gb", Whole(GB))],
        "nix-gc" => &[("keep_days", Whole(1)), ("bin", Text), ("settle_secs", Whole(1)), ("max_hold_secs", Whole(1))],
        _ => return None,
    };
    Some(own)
}

fn fault(k: &str, v: &str, takes: &Takes) -> Option<String> {
    match takes {
        Text => None,
        Whole(unit) => match v.parse::<u64>() {
            Ok(n) if n.checked_mul(*unit).is_some() => None,
            Ok(_) => Some(format!("{}={} is too big", k, v)),
            Err(_) => Some(format!("{}={} is not a whole number", k, v)),
        },
        OneOf(words) if words.contains(&v) => None,
        OneOf(words) => Some(format!("{}={} is not {}", k, v, words.join(" or "))),
    }
}

fn faults(kv: &BTreeMap<String, String>, unread: &[String], known: &[&[(&str, Takes)]]) -> Vec<String> {
    let mut out = unread.to_vec();
    for (k, v) in kv {
        match known.iter().flat_map(|s| s.iter()).find(|(name, _)| name == k) {
            Some((_, takes)) => out.extend(fault(k, v, takes)),
            None => out.push(format!("{} is not a setting it knows", k)),
        }
    }
    out
}

/// Why nothing of this consumer may be deleted, if so. A default in place of a limit that was written down but cannot be read, or whose
/// name is misspelt, can delete what the limit was to keep, so the consumer is refused and its row says why. A name that a newer version
/// may know looks the same from here and is refused too. A fault in a global setting refuses every consumer.
fn refusal(cfg: &Config, c: &Consumer) -> Option<String> {
    let mut why: Vec<String> = faults(&cfg.global, &cfg.unread, &[GLOBALS]).into_iter().map(|f| format!("global: {}", f)).collect();
    let kind = c.s("kind").unwrap_or("");
    match settings_of(kind) {
        Some(own) => why.extend(faults(&c.kv, &c.unread, &[&[("kind", Text), ("enabled", OneOf(&["true", "false"]))], own])),
        None => why.push(format!("kind={} is not a kind it knows", kind)),
    }
    if why.is_empty() { None } else { Some(why.join(", ")) }
}

/// `key=value` lines; `[consumer NAME]` opens a consumer; `#` comments. A line that is none of these, and a key given again with another
/// value, are kept in `unread`: `refusal` acts on them, and on keys and values that are not known.
fn parse_config(text: &str) -> Config {
    let mut c = Config::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[consumer ").and_then(|r| r.strip_suffix(']')) {
            c.consumers.push(Consumer { name: rest.trim().to_string(), ..Default::default() });
            continue;
        }
        let (kv, unread) = match c.consumers.last_mut() {
            Some(cons) => (&mut cons.kv, &mut cons.unread),
            None => (&mut c.global, &mut c.unread),
        };
        let Some((k, v)) = line.split_once('=') else {
            unread.push(format!("cannot read the line {:?}", line));
            continue;
        };
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        if kv.get(&k).map_or(false, |old| *old != v) {
            unread.push(format!("{} is given twice", k));
        }
        kv.insert(k, v);
    }
    c
}

/// Disk usage of a tree in bytes (allocated blocks), and the newest mtime inside it. Symlinks are not followed.
fn tree_stats(p: &Path) -> (u64, SystemTime) {
    let mut bytes = 0u64;
    let mut newest = SystemTime::UNIX_EPOCH;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let md = match fs::symlink_metadata(&d) {
            Ok(m) => m,
            Err(_) => continue,
        };
        bytes += md.blocks() * 512;
        if let Ok(t) = md.modified() {
            if t > newest {
                newest = t;
            }
        }
        if md.is_dir() {
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        }
    }
    (bytes, newest)
}

fn is_rust_target(p: &Path) -> bool {
    p.join(".rustc_info.json").is_file() || (p.join("CACHEDIR.TAG").is_file() && (p.join("debug").is_dir() || p.join("release").is_dir()))
        || is_bazel_output_base(p)
}

/// A Bazel output base (`<output_user_root>/<md5 of the workspace>`): Bazel writes `DO_NOT_BUILD_HERE` (the workspace path) at its top
/// and keeps its build tree in `execroot`. It is a build cache shaped like a cargo target: the workspace rebuilds it, and a live Bazel
/// server holds `server/jvm.out` open, so the lsof guard keeps a running one. On one Mac four idle ones held 25 GiB.
fn is_bazel_output_base(p: &Path) -> bool {
    p.join("DO_NOT_BUILD_HERE").is_file() && p.join("execroot").is_dir()
}

/// An output base whose workspace is gone: `DO_NOT_BUILD_HERE` holds the workspace path, and nothing is at that path any more
/// (a deleted worktree or scratch checkout). Only a workspace made again at the same path would use it, and that costs one cold
/// build, so with `orphans = reclaim` it goes whatever the budget says; the age and lsof guards still apply. Only a dir named as
/// Bazel names an output base (32 lowercase hex digits, the md5 of the workspace path) is ever called an orphan.
///
/// "Gone" is only said when it can be told apart from "not reachable right now" (see `workspace_is_gone`). Anything else, and a
/// marker that is empty, unreadable or not an absolute path, is not an orphan: only the budget and the floor can take it.
fn is_orphaned_bazel_base(p: &Path) -> bool {
    if !is_bazel_output_base(p) {
        return false;
    }
    let hash_named = p.file_name().and_then(|n| n.to_str()).map_or(false, |n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    if !hash_named {
        return false;
    }
    let Ok(text) = fs::read_to_string(p.join("DO_NOT_BUILD_HERE")) else { return false };
    // The marker is the path and at most one closing newline. Nothing is trimmed: a path may end in a space. More than one
    // line, or a control character, is not a path this can judge.
    let ws = text.strip_suffix('\n').unwrap_or(&text);
    if ws.is_empty() || ws.chars().any(|c| c.is_control()) {
        return false;
    }
    workspace_is_gone(Path::new(ws))
}

/// Dirs that hold mount points. A workspace anywhere under one is never called deleted: a name missing there may be a drive
/// that is not plugged in or a share that is not mounted, and a folder left behind at the mount point looks like any other.
const MOUNT_DIRS: [&str; 5] = ["/Volumes", "/mnt", "/media", "/net", "/run/media"];

/// True only when `ws` was deleted, as far as this process can tell:
///   - it is not under a directory of mount points, and not directly under `/`;
///   - the lookup fails with "not found" (a permission or I/O error is not an answer);
///   - its parent is a real directory that still holds something. A mount that is absent takes the workspace's parents with
///     it or leaves an empty mount point, so both read as "cannot tell".
fn workspace_is_gone(ws: &Path) -> bool {
    if !ws.is_absolute() || MOUNT_DIRS.iter().any(|m| ws.starts_with(m)) {
        return false;
    }
    match fs::symlink_metadata(ws) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    let Some(parent) = ws.parent() else { return false };
    if parent == Path::new("/") {
        return false;
    }
    match fs::symlink_metadata(parent) {
        Ok(md) if md.is_dir() => {}
        _ => return false,
    }
    fs::read_dir(parent).map_or(false, |mut rd| rd.next().is_some())
}

/// `remove_dir_all`, and when that fails, again after giving the owner write on every dir under `p`: Bazel leaves its external
/// repositories and action outputs read-only, and a file in a read-only dir cannot be unlinked.
fn remove_tree(p: &Path) -> std::io::Result<()> {
    if fs::remove_dir_all(p).is_ok() {
        return Ok(());
    }
    use std::os::unix::fs::PermissionsExt;
    let mut st = vec![p.to_path_buf()];
    while let Some(d) = st.pop() {
        let Ok(md) = fs::symlink_metadata(&d) else { continue };
        if !md.is_dir() {
            continue;
        }
        let mut perm = md.permissions();
        perm.set_mode(perm.mode() | 0o700);
        let _ = fs::set_permissions(&d, perm);
        if let Ok(rd) = fs::read_dir(&d) {
            st.extend(rd.flatten().map(|e| e.path()));
        }
    }
    fs::remove_dir_all(p)
}

/// Deletes the tree `p`, which held `held` bytes: is it gone, and how many of those bytes really went. A tree that could not be removed
/// may still have lost a part.
fn remove_counted(p: &Path, held: u64) -> (bool, u64) {
    if remove_tree(p).is_ok() {
        return (true, held);
    }
    (false, held.saturating_sub(tree_stats(p).0))
}

/// Cargo target dirs under `root` (depth-limited; a found target is not descended into). Never returns a dir holding a `.git`.
fn find_targets(root: &Path, depth: u32, exclude: &[String], out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let rd = match fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let p = e.path();
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "node_modules" || exclude.iter().any(|x| p.starts_with(x)) {
            continue;
        }
        if is_rust_target(&p) {
            if !p.join(".git").exists() {
                out.push(p);
            }
        } else {
            find_targets(&p, depth - 1, exclude, out);
        }
    }
}

fn has_open_files(p: &Path, lsof: &str) -> bool {
    // lsof -t +D lists pids with files open under the dir. If lsof is missing or fails we say "open": the safe answer.
    match Command::new(lsof).arg("-t").arg("+D").arg(p).output() {
        Ok(o) => !o.stdout.is_empty() || !(o.status.success() || o.status.code() == Some(1)),
        Err(_) => true,
    }
}

fn free_bytes(volume: &str) -> Option<u64> {
    let o = Command::new("df").arg("-k").arg(volume).output().ok()?;
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    let line = t.lines().nth(1)?;
    let f: Vec<&str> = line.split_whitespace().collect();
    f.get(3)?.parse::<u64>().ok().map(|k| k * 1024)
}

fn gb(b: u64) -> String {
    format!("{:.1}", b as f64 / GB as f64)
}

struct Row {
    name: String,
    kind: String,
    enabled: bool,
    size: u64,
    budget: u64,
    action: String,
}

/// Rotate `path` copy-truncate style (the writer keeps its fd). `.1` is newest, `.keep` is dropped: it is written over by the one before
/// it, and only once the new copy is whole. Whatever fails before that leaves every older log and the log itself as they were.
fn rotate_log(path: &Path, keep: u64, live: bool) -> String {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if !live {
        return format!("would rotate {} MB", size / MB);
    }
    // Opened for writing first: a log that cannot be truncated would be copied again on every run, each time pushing an older one out.
    let log = match fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) => return format!("truncate failed: {}", e),
    };
    // A giant file (>1 GB) is truncated without a copy: copying it would need as much free space as it holds. The older logs stay in place.
    if size > GB {
        return match log.set_len(0) {
            Ok(_) => format!("truncated {} MB (too big to keep a copy)", size / MB),
            Err(e) => format!("truncate failed: {}", e),
        };
    }
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let sib = |i: u64| path.with_file_name(format!("{}.{}", name, i));
    let copy = path.with_file_name(format!("{}.disk-steward-copy", name));
    if let Err(e) = fs::copy(path, &copy) {
        let _ = fs::remove_file(&copy);
        return format!("copy failed, not truncated: {}", e);
    }
    for i in (0..keep).rev() {
        let from = if i == 0 { copy.clone() } else { sib(i) };
        match fs::rename(&from, sib(i + 1)) {
            Ok(_) => {}
            Err(e) if i > 0 && e.kind() == std::io::ErrorKind::NotFound => {}
            // Going on would write the next one over the log that could not move.
            Err(e) => {
                let _ = fs::remove_file(&copy);
                return format!("{} could not be moved, not truncated: {}", from.file_name().unwrap().to_string_lossy(), e);
            }
        }
    }
    match log.set_len(0) {
        Ok(_) => format!("rotated {} MB", size / MB),
        Err(e) => format!("truncate failed: {}", e),
    }
}

struct Run<'a> {
    cfg: &'a Config,
    /// None when `df` could not measure the volume: then only budgets drive deletion, never the floor.
    free: Option<u64>,
    floor: u64,
    now: SystemTime,
}

/// One rust-target consumer's state across the two reclaim phases (see `sweep_rust_target_group`).
struct TargetGroup<'c> {
    c: &'c Consumer,
    budget: u64,
    found: usize,
    total: u64,
    /// Oldest-first, already past the age/lsof filters: still-deletable candidates after phase 1 (budget-only trim).
    leftover: Vec<(PathBuf, u64, SystemTime)>,
    done: usize,
    /// Live: the bytes that really went, so the floor pass never stops on space that is still taken. Dry run: what would go.
    freed: u64,
    /// Live: how many it tried to delete and could not.
    stuck: usize,
    /// How many of `done` were Bazel output bases whose workspace is gone (taken whatever the budget said).
    orphans: usize,
}

/// Phase 1: each consumer, independently, trims its own items down to its own `budget_gb` (oldest first,
/// skipping anything younger than `min_age_hours` or with an open fd). The capacity line plays no part here:
/// a consumer under its own budget is left alone even while the whole disk is below the floor.
fn budget_trim<'c>(r: &Run, c: &'c Consumer) -> TargetGroup<'c> {
    let roots = c.list("roots");
    let exclude = c.list("exclude");
    let budget = c.n("budget_gb", 60) * GB;
    let min_age = Duration::from_secs(c.n("min_age_hours", 24) * 3600);
    let lsof = r.cfg.g("lsof").unwrap_or("lsof").to_string();
    let mut found = Vec::new();
    for root in &roots {
        find_targets(Path::new(root), c.n("depth", 5) as u32, &exclude, &mut found);
    }
    let mut items: Vec<(PathBuf, u64, SystemTime)> = found.into_iter().map(|p| { let (b, t) = tree_stats(&p); (p, b, t) }).collect();
    let found_n = items.len();
    let total: u64 = items.iter().map(|i| i.1).sum();
    items.sort_by_key(|i| i.2); // oldest first
    // Age/lsof are checked once, up front: mtime only moves forward during one run, so once an item is too
    // young everything after it (oldest-first) is too young as well.
    let eligible: Vec<(PathBuf, u64, SystemTime)> = items.into_iter().filter(|(p, _, newest)| {
        r.now.duration_since(*newest).unwrap_or(Duration::ZERO) >= min_age && !has_open_files(p, &lsof)
    }).collect();
    // Oldest first, an item goes while the consumer is over its budget. An orphaned Bazel output base goes whatever the budget
    // says, but only where the consumer asks for it (`orphans = reclaim`; the default leaves them to the budget). `cur` only falls, so once it is at the budget every later item that is not an
    // orphan stays, exactly as before.
    let orphans_go = c.s("orphans") == Some("reclaim");
    let mut cur = total;
    let mut take: Vec<(PathBuf, u64, bool)> = Vec::new();
    let mut leftover: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    for (p, b, t) in eligible {
        let orphan = orphans_go && is_orphaned_bazel_base(&p);
        if orphan || cur > budget {
            cur -= b;
            take.push((p, b, orphan));
        } else {
            leftover.push((p, b, t));
        }
    }
    let live_here = r.cfg.live() && c.enabled();
    let (mut done, mut freed, mut stuck, mut orphans) = (0usize, 0u64, 0usize, 0usize);
    for (p, b, orphan) in &take {
        // An item that cannot be removed is met again on every run, so in a live run it counts only once it is really gone:
        // counting it as freed would let the floor pass stop short each time.
        let (gone, went) = if live_here { remove_counted(p, *b) } else { (true, *b) };
        freed += went;
        if !gone {
            stuck += 1;
            continue;
        }
        done += 1;
        orphans += *orphan as usize;
    }
    TargetGroup { c, budget, found: found_n, total, leftover, done, freed, stuck, orphans }
}

/// Phase 2: ONLY if free space is still projected below the floor after every consumer's own budget trim,
/// pool every consumer's remaining eligible items (phase 1's leftovers) into one list and delete oldest
/// first ACROSS consumers, stopping as soon as the floor is satisfied. This is what makes the steward act
/// on the capacity line rather than just on per-consumer budgets: without it, a consumer visited first could
/// drain itself completely while a sibling consumer still holds older, safer-to-delete data untouched.
fn sweep_rust_target_group(r: &Run, consumers: &[&Consumer]) -> Vec<Row> {
    let mut groups: Vec<TargetGroup> = consumers.iter().map(|c| budget_trim(r, c)).collect();
    // Only consumers the operator has actually enabled can change real free space once `mode=live`.
    // A report-only (disabled) consumer's phase-1 numbers are for display ("would delete") only: they
    // must never count toward the floor check or feed the phase-2 pool, or an enabled sibling could
    // stop reclaiming early against a deficit that a disabled consumer will never actually relieve.
    let freed_phase1_real: u64 = groups.iter().filter(|g| g.c.enabled()).map(|g| g.freed).sum();
    let still_below = r.free.map_or(false, |f| f.saturating_add(freed_phase1_real) < r.floor);
    // Display-only: what a disabled (report-only) consumer's leftover items would total if the floor
    // check ran against them too. Never added to freed_running or the phase-2 pool below - a disabled
    // consumer deletes nothing, live or not - this exists purely so a week of dry-run reports gives an
    // operator a real number to judge a flip by, instead of always reading "0 deleted" regardless of
    // how much is actually sitting there eligible.
    let eligible_under_floor: Vec<u64> = groups.iter().map(|g| {
        if still_below && !g.c.enabled() { g.leftover.iter().map(|(_, b, _)| *b).sum() } else { 0 }
    }).collect();
    if still_below {
        // (group_idx, bytes, newest, path), oldest first across every ENABLED group only.
        let mut pool: Vec<(usize, u64, SystemTime, PathBuf)> = groups.iter().enumerate()
            .filter(|(_, g)| g.c.enabled())
            .flat_map(|(gi, g)| g.leftover.iter().map(move |(p, b, t)| (gi, *b, *t, p.clone())))
            .collect();
        pool.sort_by_key(|(_, _, t, _)| *t);
        let mut freed_running = freed_phase1_real;
        for (gi, b, _, p) in &pool {
            if r.free.map_or(true, |f| f.saturating_add(freed_running) >= r.floor) {
                break;
            }
            let g = &mut groups[*gi];
            let (gone, went) = if r.cfg.live() { remove_counted(p, *b) } else { (true, *b) };
            g.freed += went;
            freed_running += went;
            if gone { g.done += 1 } else { g.stuck += 1 }
        }
    }
    groups.into_iter().enumerate().map(|(gi, g)| {
        let over = g.total > g.budget || g.done > 0 || g.stuck > 0;
        let mut action = if !over {
            format!("{} targets", g.found)
        } else {
            let verb = if r.cfg.live() && g.c.enabled() { "deleted" } else { "would delete" };
            format!("{} targets; {} {} ({} GB)", g.found, verb, g.done, gb(g.freed))
        };
        if g.stuck > 0 {
            action.push_str(&format!("; {} could not be deleted", g.stuck));
        }
        if g.orphans > 0 {
            action.push_str(&format!("; {} of them Bazel output bases whose workspace is gone", g.orphans));
        }
        let eligible = eligible_under_floor[gi];
        if eligible > 0 {
            action.push_str(&format!("; eligible under floor: {} GB (report-only, not deleted)", gb(eligible)));
        }
        Row { name: g.c.name.clone(), kind: "rust-target".into(), enabled: g.c.enabled(), size: g.total, budget: g.budget, action }
    }).collect()
}

fn sweep_logs(r: &Run, c: &Consumer) -> Row {
    let rotate = c.n("rotate_mb", 100) * MB;
    let keep = c.n("keep", 5).max(1);
    let (mut size, mut notes) = (0u64, Vec::new());
    for f in c.list("files") {
        let p = Path::new(&f);
        let len = match fs::metadata(p) { Ok(m) => m.len(), Err(_) => continue };
        size += len;
        if len > rotate {
            notes.push(format!("{}: {}", p.file_name().unwrap().to_string_lossy(), rotate_log(p, keep, r.cfg.live() && c.enabled())));
        }
    }
    let action = if notes.is_empty() { "ok".to_string() } else { notes.join("; ") };
    Row { name: c.name.clone(), kind: "logs".into(), enabled: c.enabled(), size, budget: rotate, action }
}

/// Is `d` the top of git's own data or of a checkout: a `.git` dir, a dir holding a `.git` entry (a dir, or the
/// file a linked worktree or submodule has; a dangling symlink counts), or a bare repo (HEAD, objects/, refs/)?
fn git_top(d: &Path) -> bool {
    d.file_name().map_or(false, |n| n == ".git")
        || fs::symlink_metadata(d.join(".git")).is_ok()
        || (d.join("HEAD").is_file() && d.join("objects").is_dir() && d.join("refs").is_dir())
}

/// Why an age-files `path` must not be swept at all, if it must not: it cannot be resolved, or it resolves to a
/// place at or inside a git checkout, a `.git` dir or a bare repo. Looks at the real path, so a symlink into a
/// checkout is caught, and at every ancestor, so a subdir of a checkout is too.
fn age_path_refusal(path: &str) -> Option<String> {
    let real = match fs::canonicalize(path) { Ok(p) => p, Err(e) => return Some(format!("path cannot be resolved ({})", e)) };
    real.ancestors().find(|a| git_top(a)).map(|a| format!("path is in a git repo ({})", a.display()))
}

fn sweep_age(r: &Run, c: &Consumer) -> Row {
    let max_age = Duration::from_secs(c.n("max_age_days", 7) * 86400);
    let live = r.cfg.live() && c.enabled();
    let (mut size, mut old, mut oldb, mut gone) = (0u64, 0u64, 0u64, 0u64);
    let path = c.s("path").unwrap_or("");
    // Refuse the whole consumer, live or not, when the path itself sits in a repo: nothing under it is safe to age out.
    if let Some(why) = age_path_refusal(path) {
        return Row { name: c.name.clone(), kind: "age-files".into(), enabled: c.enabled(), size: 0, budget: c.n("budget_gb", 0) * GB, action: format!("refused, nothing deleted: {}", why) };
    }
    let mut stack = vec![PathBuf::from(path)];
    while let Some(d) = stack.pop() {
        // Never walk into a git checkout, a .git dir or a bare repo: deleting old objects corrupts the repo.
        if git_top(&d) { continue; }
        let rd = match fs::read_dir(&d) { Ok(r) => r, Err(_) => continue };
        for e in rd.flatten() {
            let md = match fs::symlink_metadata(e.path()) { Ok(m) => m, Err(_) => continue };
            if md.is_dir() { stack.push(e.path()); continue; }
            let b = md.blocks() * 512;
            size += b;
            let age = md.modified().ok().and_then(|t| r.now.duration_since(t).ok()).unwrap_or(Duration::ZERO);
            if age > max_age {
                old += 1;
                oldb += b;
                if live && fs::remove_file(e.path()).is_ok() { gone += 1; }
            }
        }
    }
    let verb = if live { format!("deleted {}", gone) } else { "would delete".to_string() };
    Row { name: c.name.clone(), kind: "age-files".into(), enabled: c.enabled(), size, budget: c.n("budget_gb", 0) * GB, action: format!("{} files over {}d ({} GB): {}", old, max_age.as_secs() / 86400, gb(oldb), verb) }
}

fn watch(c: &Consumer) -> Row {
    let (size, _) = tree_stats(Path::new(c.s("path").unwrap_or("")));
    let budget = c.n("budget_gb", 0) * GB;
    let action = if budget > 0 && size > budget { "OVER BUDGET (report only, never deleted)" } else { "report only" };
    Row { name: c.name.clone(), kind: "watch".into(), enabled: false, size, budget, action: action.into() }
}

/// The `sec` of `sysctl -n kern.waketime` (`{ sec = 1796834702, usec = 164626 } Wed Dec  9 ...`), epoch seconds.
fn parse_waketime(text: &str) -> Option<u64> {
    text.split("sec = ").nth(1)?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// How long ago the machine last woke from sleep. None where that cannot be read (not macOS) or it has not slept
/// since boot (the kernel then reports 0).
fn since_wake() -> Option<Duration> {
    let out = Command::new("/usr/sbin/sysctl").args(["-n", "kern.waketime"]).output().ok()?;
    wake_age(parse_waketime(&String::from_utf8_lossy(&out.stdout))?, SystemTime::now())
}

/// A wake at 0 is no wake. A wake after `now` (a clock that moved) is not waited on either: the gc runs.
fn wake_age(woke: u64, now: SystemTime) -> Option<Duration> {
    if woke == 0 { return None; }
    now.duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(woke)).ok()
}

/// Whether this run's gc waits for the machine to settle. The first run that waits writes `<state_dir>/gc-held` with
/// its time; a machine that only ever wakes for less than an interval would otherwise never gc, so once the gc has
/// waited `max_hold_secs` it runs, settled or not.
fn held(r: &Run, c: &Consumer, woke: Option<Duration>) -> Option<String> {
    let settle = c.n("settle_secs", 600);
    let stamp = PathBuf::from(r.cfg.g("state_dir").unwrap_or(".")).join("gc-held");
    let Some(w) = woke.filter(|w| w.as_secs() < settle) else { let _ = fs::remove_file(&stamp); return None; };
    let now = r.now.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let since = fs::read_to_string(&stamp).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or_else(|| {
        if let Some(d) = stamp.parent() { let _ = fs::create_dir_all(d); }
        let _ = fs::write(&stamp, now.to_string());
        now
    });
    if now.saturating_sub(since) >= c.n("max_hold_secs", 6 * 3600) { let _ = fs::remove_file(&stamp); return None; }
    Some(format!("woke {}s ago, settling for {}s, not run", w.as_secs(), settle))
}

/// launchd fires a missed interval the moment the machine wakes, which is when the person is waiting on it: a gc
/// then competes with everything else coming back. So a gc waits `settle_secs` (default 600, 0 = no wait) after a
/// wake; the next interval run does it.
fn nix_gc(r: &Run, c: &Consumer, free_now: Option<u64>, woke: Option<Duration>) -> Row {
    let days = c.n("keep_days", 14);
    let live = r.cfg.live() && c.enabled();
    let need = free_now.map_or(false, |f| f < r.floor);
    let action = if free_now.is_none() { "free space unknown, not run".to_string() } else if !need { "free space above floor, not run".to_string() } else if let Some(why) = held(r, c, woke) {
        why
    } else if !live { format!("would run nix-collect-garbage --delete-older-than {}d", days) } else {
        let bin = c.s("bin").unwrap_or("nix-collect-garbage");
        match Command::new(bin).arg("--delete-older-than").arg(format!("{}d", days)).output() {
            Ok(o) if o.status.success() => format!("ran nix-collect-garbage --delete-older-than {}d", days),
            Ok(o) => format!("nix-collect-garbage exit {:?}", o.status.code()),
            Err(e) => format!("nix-collect-garbage not run: {}", e),
        }
    };
    Row { name: c.name.clone(), kind: "nix-gc".into(), enabled: c.enabled(), size: 0, budget: 0, action }
}

/// Big top-level dirs under `scan_roots` that no declared consumer covers: reported, never touched.
fn undeclared(cfg: &Config, threshold: u64) -> Vec<(String, u64)> {
    let mut declared: Vec<String> = Vec::new();
    for c in &cfg.consumers {
        declared.extend(c.list("roots"));
        declared.extend(c.list("files"));
        if let Some(p) = c.s("path") { declared.push(p.to_string()); }
    }
    let mut out = Vec::new();
    for root in cfg.g("scan_roots").unwrap_or("").split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        if let Ok(rd) = fs::read_dir(root) {
            for e in rd.flatten() {
                let p = e.path();
                if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) { continue; }
                if declared.iter().any(|d| Path::new(d).starts_with(&p) || p.starts_with(d)) { continue; }
                let (b, _) = tree_stats(&p);
                if b >= threshold { out.push((p.to_string_lossy().to_string(), b)); }
            }
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

fn table(free: Option<u64>, floor: u64, live: bool, rows: &[Row], und: &[(String, u64)]) -> String {
    let free = free.map_or("unknown".to_string(), |f| format!("{} GB", gb(f)));
    let mut t = format!("disk-steward {} free {} floor {} GB\n", if live { "LIVE" } else { "DRY-RUN" }, free, gb(floor));
    t.push_str("consumer | kind | enabled | size GB | budget GB | action\n");
    for r in rows {
        t.push_str(&format!("{} | {} | {} | {} | {} | {}\n", r.name, r.kind, r.enabled, gb(r.size), gb(r.budget), r.action));
    }
    for (p, b) in und {
        t.push_str(&format!("UNDECLARED (report only) | {} | {} GB\n", p, gb(*b)));
    }
    t
}

fn json_esc(s: &str) -> String {
    s.chars().map(|c| match c { '"' => "\\\"".to_string(), '\\' => "\\\\".to_string(), c if (c as u32) < 32 => " ".to_string(), c => c.to_string() }).collect()
}

fn json(free: Option<u64>, floor: u64, live: bool, rows: &[Row], und: &[(String, u64)], now: u64) -> String {
    let r: Vec<String> = rows.iter().map(|r| format!("{{\"name\":\"{}\",\"kind\":\"{}\",\"enabled\":{},\"size_bytes\":{},\"budget_bytes\":{},\"action\":\"{}\"}}", json_esc(&r.name), json_esc(&r.kind), r.enabled, r.size, r.budget, json_esc(&r.action))).collect();
    let u: Vec<String> = und.iter().map(|(p, b)| format!("{{\"path\":\"{}\",\"size_bytes\":{}}}", json_esc(p), b)).collect();
    format!("{{\"at\":{},\"mode\":\"{}\",\"free_bytes\":{},\"floor_bytes\":{},\"below_floor\":{},\"consumers\":[{}],\"undeclared\":[{}]}}\n", now, if live { "live" } else { "dry-run" }, free.map_or("null".to_string(), |f| f.to_string()), floor, free.map_or("null".to_string(), |f| (f < floor).to_string()), r.join(","), u.join(","))
}

fn run_cfg(cfg: &Config) -> (String, bool) {
    let now = SystemTime::now();
    let vol = cfg.g("volume").unwrap_or("/System/Volumes/Data");
    let floor = cfg.gn("floor_gb", 150) * GB;
    let free0 = free_bytes(vol);
    let r = Run { cfg, free: free0, floor, now };
    let order = ["logs", "rust-target", "age-files", "watch", "nix-gc"];
    let mut rows = Vec::new();
    // Refused consumers are set aside before anything is swept: they get a row, and nothing below ever sees them.
    let mut sound: Vec<&Consumer> = Vec::new();
    for c in &cfg.consumers {
        match refusal(cfg, c) {
            Some(why) => rows.push(Row { name: c.name.clone(), kind: c.s("kind").unwrap_or("").into(), enabled: c.enabled(), size: 0, budget: 0, action: format!("refused, nothing deleted: {}", why) }),
            None => sound.push(c),
        }
    }
    for kind in order {
        if kind == "rust-target" {
            // All rust-target consumers are reclaimed as one group: a per-consumer budget trim first, then,
            // only if still below the floor, one oldest-first pass across every consumer together.
            let group: Vec<&Consumer> = sound.iter().copied().filter(|c| c.s("kind") == Some(kind)).collect();
            rows.extend(sweep_rust_target_group(&r, &group));
            continue;
        }
        for c in sound.iter().copied().filter(|c| c.s("kind") == Some(kind)) {
            rows.push(match kind {
                "logs" => sweep_logs(&r, c),
                "age-files" => sweep_age(&r, c),
                "watch" => watch(c),
                _ => { let f = free_bytes(vol).or(free0); nix_gc(&r, c, f, since_wake()) }
            });
        }
    }
    let und = undeclared(cfg, cfg.gn("undeclared_gb", 5) * GB);
    let free = free_bytes(vol).or(free0);
    let below = free.map_or(false, |f| f < floor);
    let epoch = now.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let sd = PathBuf::from(cfg.g("state_dir").unwrap_or("."));
    let _ = fs::create_dir_all(&sd);
    let t = table(free, floor, cfg.live(), &rows, &und);
    let _ = fs::write(sd.join("report.txt"), &t);
    let _ = fs::write(sd.join("report.json"), json(free, floor, cfg.live(), &rows, &und, epoch));
    // One contentless pointer per incident: sent on the first run below the floor, re-armed when free space recovers.
    // Unknown free space neither raises nor clears an incident.
    let flag = sd.join("incident");
    if below {
        if !flag.exists() {
            if let Some(n) = cfg.g("ntfy") {
                let ok = Command::new(n).args(["push", "-t", "DATA home stalled", "host disk below the floor, see the fleet map"]).output().map(|o| o.status.success()).unwrap_or(false);
                if ok { let _ = fs::write(&flag, ""); }
            }
        }
    } else if free.is_some() {
        let _ = fs::remove_file(&flag);
    }
    // Report to chitin (best effort: the topic schema is the router's, a refusal is logged not fatal).
    if let (Some(ch), Some(who)) = (cfg.g("chitin"), cfg.g("chitin_as")) {
        let subj = format!("free {} floor {} GB {}", free.map_or("unknown".to_string(), |f| format!("{} GB", gb(f))), gb(floor), if cfg.live() { "live" } else { "dry-run" });
        let _ = Command::new(ch).args(["publish", "--as", who, "disk.report", "report", &subj]).output();
    }
    (t, below)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = match a.get(1) {
        Some(p) => p.clone(),
        None => { eprintln!("usage: disk-steward CONFIG"); std::process::exit(64); }
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => { eprintln!("disk-steward: cannot read {}: {}", path, e); std::process::exit(66); }
    };
    let cfg = parse_config(&text);
    let (t, _) = run_cfg(&cfg);
    print!("{}", t);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ds-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn mk_target(d: &Path, name: &str, kb: usize) -> PathBuf {
        let t = d.join(name);
        fs::create_dir_all(t.join("debug")).unwrap();
        fs::write(t.join(".rustc_info.json"), "{}").unwrap();
        fs::write(t.join("debug/blob"), vec![1u8; kb * 1024]).unwrap();
        t
    }
    fn age(p: &Path, hours: u64) {
        let t = SystemTime::now() - Duration::from_secs(hours * 3600);
        let f = fs::File::options().write(true).open(p).unwrap();
        f.set_modified(t).unwrap();
    }
    fn ageall(p: &Path, hours: u64) {
        let mut st = vec![p.to_path_buf()];
        while let Some(d) = st.pop() {
            if d.is_dir() { for e in fs::read_dir(&d).unwrap().flatten() { st.push(e.path()); } let f = fs::File::open(&d).unwrap(); let _ = f.set_modified(SystemTime::now() - Duration::from_secs(hours * 3600)); } else { age(&d, hours); }
        }
    }
    #[test]
    fn waketime_is_read_from_the_sysctl_text() {
        assert_eq!(parse_waketime("{ sec = 1796834702, usec = 164626 } Wed Dec  9 11:45:02 2026\n"), Some(1796834702));
        assert_eq!(parse_waketime("{ sec = 0, usec = 0 } Thu Jan  1 00:00:00 1970\n"), Some(0));
        assert_eq!(parse_waketime("sysctl: unknown oid 'kern.waketime'\n"), None);
    }

    #[test]
    fn a_gc_waits_for_the_machine_to_settle_after_a_wake() {
        // dry-run below the floor: "would run" is the gc's turn, so the row says whether the wake held it back.
        let d = tmp("gc-settle");
        let conf = |mode: &str, extra: &str| parse_config(&format!("mode={}\nstate_dir={}\n[consumer store]\nkind=nix-gc\nenabled=true\n{}", mode, d.display(), extra));
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + secs);
        let gc = |extra: &str, woke: Option<u64>| {
            let _ = fs::remove_file(d.join("gc-held"));
            let cfg = conf("dry-run", extra);
            let r = Run { cfg: &cfg, free: Some(0), floor: GB, now: at(0) };
            nix_gc(&r, &cfg.consumers[0], Some(0), woke.map(Duration::from_secs)).action
        };
        assert_eq!(gc("", Some(30)), "woke 30s ago, settling for 600s, not run");
        assert!(gc("", Some(600)).starts_with("would run"), "settled");
        assert!(gc("", None).starts_with("would run"), "no wake known: nothing to wait for");
        assert!(gc("settle_secs=0\n", Some(1)).starts_with("would run"), "0 turns the wait off");
        assert_eq!(gc("settle_secs=3600\n", Some(900)), "woke 900s ago, settling for 3600s, not run");
        // above the floor nothing was going to run: the report says that, not the wake
        let cfg = conf("dry-run", "");
        let r = Run { cfg: &cfg, free: Some(2 * GB), floor: GB, now: at(0) };
        assert_eq!(nix_gc(&r, &cfg.consumers[0], Some(2 * GB), Some(Duration::from_secs(5))).action, "free space above floor, not run");

        // live: while settling the gc is not started (this bin would say "not run: No such file" if it were)
        let _ = fs::remove_file(d.join("gc-held"));
        let live = conf("live", "bin=/nonexistent/nix-collect-garbage\n");
        let run = |secs: u64, woke: u64| nix_gc(&Run { cfg: &live, free: Some(0), floor: GB, now: at(secs) }, &live.consumers[0], Some(0), Some(Duration::from_secs(woke))).action;
        assert_eq!(run(0, 5), "woke 5s ago, settling for 600s, not run");
        // a machine that only ever wakes briefly: every run lands inside the settle, and the gc still gets its turn
        // once it has waited max_hold_secs (6 h) since the first run that held it
        assert!(d.join("gc-held").exists());
        assert_eq!(run(6 * 3600 - 1, 5), "woke 5s ago, settling for 600s, not run");
        assert!(run(6 * 3600, 5).starts_with("nix-collect-garbage not run: "), "held long enough: it runs");
        assert!(!d.join("gc-held").exists(), "and the wait starts over");
        // a settled run clears the wait too
        assert_eq!(run(7 * 3600, 5), "woke 5s ago, settling for 600s, not run");
        assert!(run(7 * 3600 + 60, 900).starts_with("nix-collect-garbage not run: "));
        assert!(!d.join("gc-held").exists());
    }

    #[test]
    fn a_wake_at_zero_or_after_now_is_not_waited_on() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        assert_eq!(wake_age(940, now), Some(Duration::from_secs(60)));
        assert_eq!(wake_age(0, now), None, "never slept since boot");
        assert_eq!(wake_age(1001, now), None, "the clock moved: run rather than wait");
    }

    fn cfg_for(mode: &str, enabled: &str, root: &Path, budget_gb: u64, floor_gb: u64) -> Config {
        parse_config(&format!("mode={}\nfloor_gb={}\nlsof=true\nstate_dir={}/state\n[consumer rt]\nkind=rust-target\nenabled={}\nroots={}\nbudget_gb={}\nmin_age_hours=24\n", mode, floor_gb, root.display(), enabled, root.display(), budget_gb))
    }

    #[test]
    fn parses_global_and_consumers() {
        let c = parse_config("# c\nmode=live\nfloor_gb=150\n[consumer a]\nkind=logs\nfiles=/x, /y\n[consumer b]\nkind=watch\n");
        assert!(c.live());
        assert_eq!(c.gn("floor_gb", 0), 150);
        assert_eq!(c.consumers.len(), 2);
        assert_eq!(c.consumers[0].list("files"), vec!["/x", "/y"]);
    }

    #[test]
    fn dry_run_deletes_nothing_even_when_enabled() {
        let d = tmp("dry");
        let t = mk_target(&d, "old", 64);
        ageall(&t, 100);
        let c = cfg_for("dry-run", "true", &d, 0, 0);
        let (out, _) = run_cfg(&c);
        assert!(t.exists(), "dry run must not delete");
        assert!(out.contains("would delete 1"), "{}", out);
    }

    #[test]
    fn live_but_consumer_not_enabled_deletes_nothing() {
        let d = tmp("noen");
        let t = mk_target(&d, "old", 64);
        ageall(&t, 100);
        let c = cfg_for("live", "false", &d, 0, 0);
        let _ = run_cfg(&c);
        assert!(t.exists());
    }

    #[test]
    fn live_enabled_deletes_old_but_skips_recent_and_git_checkouts() {
        let d = tmp("live");
        let old = mk_target(&d, "old", 64);
        ageall(&old, 100);
        let fresh = mk_target(&d, "fresh", 64); // mtime now: < 24h
        let git = mk_target(&d, "gitty", 64);
        fs::create_dir_all(git.join(".git")).unwrap();
        ageall(&git, 100);
        let c = cfg_for("live", "true", &d, 0, 0);
        let _ = run_cfg(&c);
        assert!(!old.exists(), "old target should go");
        assert!(fresh.exists(), "recent target must stay");
        assert!(git.exists(), "a dir holding .git must stay");
    }

    #[test]
    fn an_idle_bazel_output_base_goes_even_when_read_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("bazel");
        let ob = d.join("a24884e263bf295471442b2a5fee53f0");
        let ext = ob.join("execroot/_main/external/repo");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ob.join("DO_NOT_BUILD_HERE"), "/w").unwrap();
        fs::write(ext.join("blob"), vec![1u8; 64 * 1024]).unwrap();
        ageall(&ob, 100);
        fs::set_permissions(&ext, fs::Permissions::from_mode(0o555)).unwrap();
        let install = d.join("install"); // Bazel's own install base: no DO_NOT_BUILD_HERE, never matched
        fs::create_dir_all(&install).unwrap();
        ageall(&install, 100);
        let c = cfg_for("live", "true", &d, 0, 0);
        let _ = run_cfg(&c);
        assert!(!ob.exists(), "an idle output base should go, read-only dirs and all");
        assert!(install.exists(), "a dir that is not an output base must stay");
    }

    fn mk_base(d: &Path, hash: &str, workspace: &str) -> PathBuf {
        let ob = d.join(hash);
        fs::create_dir_all(ob.join("execroot/_main")).unwrap();
        fs::write(ob.join("DO_NOT_BUILD_HERE"), workspace).unwrap();
        fs::write(ob.join("execroot/_main/blob"), vec![1u8; 64 * 1024]).unwrap();
        ageall(&ob, 100);
        ob
    }

    #[test]
    fn an_orphaned_bazel_output_base_goes_under_budget_and_above_the_floor() {
        let d = tmp("orphan");
        let ws = d.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let gone = mk_base(&d, "0123456789abcdef0123456789abcdef", &format!("{}\n", d.join("no-such-workspace").display()));
        let kept = mk_base(&d, "fedcba9876543210fedcba9876543210", &ws.display().to_string());
        let unknown = mk_base(&d, "00000000000000000000000000000000", "");
        let relative = mk_base(&d, "11111111111111111111111111111111", "no-such-workspace");
        let cargo = mk_target(&d, "old-cargo", 64);
        ageall(&cargo, 100);
        let mut c = cfg_for("live", "true", &d, 1000, 0);
        c.consumers[0].kv.insert("orphans".into(), "reclaim".into());
        let (report, _) = run_cfg(&c);
        assert!(!gone.exists(), "a base whose workspace is gone should go even under budget");
        assert!(kept.exists(), "a base whose workspace still exists stays while under budget");
        assert!(unknown.exists(), "an empty marker names no workspace: not an orphan");
        assert!(relative.exists(), "a relative marker cannot be checked: not an orphan");
        assert!(cargo.exists(), "a cargo target is never an orphan");
        assert!(report.contains("deleted 1 ") && report.contains("1 of them Bazel output bases whose workspace is gone"), "{}", report);
    }

    #[test]
    fn an_orphaned_bazel_output_base_is_kept_unless_asked_for_and_every_guard_passes() {
        let d = tmp("orphan-kept");
        let missing = d.join("no-such-workspace").display().to_string();
        let ob = mk_base(&d, "0123456789abcdef0123456789abcdef", &missing);
        let with = |mode: &str, enabled: &str| { let mut c = cfg_for(mode, enabled, &d, 1000, 0); c.consumers[0].kv.insert("orphans".into(), "reclaim".into()); c };
        let _ = run_cfg(&cfg_for("live", "true", &d, 1000, 0));
        assert!(ob.exists(), "without orphans = reclaim it is left to the budget");
        let (report, _) = run_cfg(&with("dry-run", "true"));
        assert!(ob.exists() && report.contains("would delete 1 "), "{}", report);
        let _ = run_cfg(&with("live", "false"));
        assert!(ob.exists(), "a consumer that is not enabled deletes nothing");
        let mut open = with("live", "true");
        open.global.insert("lsof".into(), "echo".into());
        let _ = run_cfg(&open);
        assert!(ob.exists(), "open files still block it");
        ageall(&ob, 1);
        let _ = run_cfg(&with("live", "true"));
        assert!(ob.exists(), "younger than min_age_hours still blocks it");
    }

    #[test]
    fn only_a_hash_named_base_with_a_one_line_marker_is_an_orphan() {
        let d = tmp("orphan-shape");
        let missing = d.join("no-such-workspace").display().to_string();
        assert!(is_orphaned_bazel_base(&mk_base(&d, "0123456789abcdef0123456789abcdef", &missing)));
        assert!(is_orphaned_bazel_base(&mk_base(&d, "1123456789abcdef0123456789abcdef", &format!("{}\n", missing))));
        assert!(!is_orphaned_bazel_base(&mk_base(&d, "not-a-hash", &missing)), "not named as Bazel names an output base");
        assert!(!is_orphaned_bazel_base(&mk_base(&d, "0123456789ABCDEF0123456789ABCDEF", &missing)), "Bazel writes lowercase");
        assert!(!is_orphaned_bazel_base(&mk_base(&d, "2123456789abcdef0123456789abcdef", &format!("{}\n{}\n", missing, missing))), "two lines");
        assert!(!is_orphaned_bazel_base(&mk_base(&d, "3123456789abcdef0123456789abcdef", "\n")), "an empty path");
        assert!(!is_orphaned_bazel_base(&mk_target(&d, "4123456789abcdef0123456789abcdef", 1)), "a cargo target");
    }

    #[test]
    fn an_orphan_goes_while_an_older_base_with_a_workspace_stays_under_budget() {
        let d = tmp("orphan-order");
        let ws = d.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let older = mk_base(&d, "0123456789abcdef0123456789abcdef", &ws.display().to_string());
        ageall(&older, 500);
        let orphan = mk_base(&d, "fedcba9876543210fedcba9876543210", &d.join("no-such-workspace").display().to_string());
        let in_checkout = mk_base(&d, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &d.join("no-such-workspace").display().to_string());
        fs::create_dir_all(in_checkout.join(".git")).unwrap();
        ageall(&in_checkout, 100);
        let mut c = cfg_for("live", "true", &d, 1000, 0);
        c.consumers[0].kv.insert("orphans".into(), "reclaim".into());
        let _ = run_cfg(&c);
        assert!(!orphan.exists() && older.exists(), "the orphan goes; the older base with a workspace is under budget and stays");
        assert!(in_checkout.exists(), "a dir holding .git is never a candidate, orphan or not");
    }

    #[test]
    fn a_workspace_that_cannot_be_reached_is_not_gone() {
        let d = tmp("gone");
        fs::write(d.join("sibling"), "x").unwrap();
        assert!(workspace_is_gone(&d.join("deleted")), "missing, in a dir that still holds something");
        assert!(!workspace_is_gone(&d), "it exists");
        assert!(!workspace_is_gone(Path::new("relative/path")));
        assert!(!workspace_is_gone(Path::new("")));
        assert!(!workspace_is_gone(&d.join("unplugged/ws")), "its parent is missing too: a drive that is not mounted");
        let empty = d.join("mountpoint");
        fs::create_dir_all(&empty).unwrap();
        assert!(!workspace_is_gone(&empty.join("ws")), "an empty parent is an absent mount");
        for p in ["/no-such-top-level-dir", "/Volumes/no-such-drive", "/mnt/no-such-drive", "/media/no-such-drive", "/net/no-such-host", "/run/media/no-such-user", "/run/media/someone/no-such-drive", "/Volumes/left-behind-folder/ws", "/net/host/share/ws", "/mnt/a/b/c"] {
            assert!(!workspace_is_gone(Path::new(p)), "{} is under a directory of mount points, or directly under /", p);
        }
        assert!(!workspace_is_gone(&d.join("sibling/ws")), "a parent that is a file answers 'not a directory', which is not 'not found'");
    }

    #[test]
    fn open_files_block_deletion() {
        let d = tmp("open");
        let t = mk_target(&d, "old", 64);
        ageall(&t, 100);
        let mut c = cfg_for("live", "true", &d, 0, 0);
        c.global.insert("lsof".into(), "echo".into()); // prints args, non-empty stdout = "open"
        let _ = run_cfg(&c);
        assert!(t.exists());
    }

    /// Builds a Config with N rust-target consumers (name, root, enabled) under one live/lsof-true global
    /// section, and a Run with a pinned `free` instead of the real volume's df (which moves while other
    /// work runs on this machine) so the floor math is deterministic.
    fn group_cfg(d: &Path, consumers: &[(&str, &Path, bool)]) -> Config {
        let mut text = format!("mode=live\nlsof=true\nstate_dir={}/state\n", d.display());
        for (name, root, enabled) in consumers {
            text.push_str(&format!(
                "[consumer {}]\nkind=rust-target\nenabled={}\nroots={}\nbudget_gb=1000\nmin_age_hours=24\n",
                name, enabled, root.display()
            ));
        }
        parse_config(&text)
    }

    #[test]
    fn phase2_pool_excludes_disabled_consumers() {
        // Reproduces the real failure: a disabled (report-only) consumer holding the OLDER item must
        // never let an enabled sibling's phase-2 reclaim stop early. Only the enabled consumer's item
        // may be deleted; the disabled consumer's item must survive untouched either way.
        let d = tmp("mixpool");
        let en_root = d.join("en");
        let dis_root = d.join("dis");
        fs::create_dir_all(&en_root).unwrap();
        fs::create_dir_all(&dis_root).unwrap();
        let newer = mk_target(&en_root, "newer", 64);
        ageall(&newer, 48);
        let older = mk_target(&dis_root, "older", 500 * 3); // bigger so the floor check is unambiguous
        ageall(&older, 500);
        let (newer_bytes, _) = tree_stats(&newer);

        let cfg = group_cfg(&d, &[("en", &en_root, true), ("dis", &dis_root, false)]);
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        // free=0, floor=newer_bytes: satisfiable only by deleting the enabled consumer's own item.
        let r = Run { cfg: &cfg, free: Some(0), floor: newer_bytes, now: SystemTime::now() };
        let _ = sweep_rust_target_group(&r, &consumers);

        assert!(!newer.exists(), "enabled consumer's item must be deleted to actually relieve the floor");
        assert!(older.exists(), "disabled consumer's item must never be touched, old or not");
    }

    #[test]
    fn phase2_reclaims_oldest_across_consumers_not_by_declaration_order() {
        // Two enabled consumers; the OLDER item sits in the consumer declared (and iterated) second.
        // Only it should go: that proves the pool orders by age globally, not by consumer order.
        let d = tmp("globalorder");
        let a_root = d.join("a");
        let b_root = d.join("b");
        fs::create_dir_all(&a_root).unwrap();
        fs::create_dir_all(&b_root).unwrap();
        let a_newer = mk_target(&a_root, "a_newer", 64);
        ageall(&a_newer, 48);
        let b_older = mk_target(&b_root, "b_older", 64);
        ageall(&b_older, 500);
        let (b_older_bytes, _) = tree_stats(&b_older);

        let cfg = group_cfg(&d, &[("a", &a_root, true), ("b", &b_root, true)]);
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        let r = Run { cfg: &cfg, free: Some(0), floor: b_older_bytes, now: SystemTime::now() };
        let _ = sweep_rust_target_group(&r, &consumers);

        assert!(!b_older.exists(), "the globally oldest item must go first, even from the 2nd consumer");
        assert!(a_newer.exists(), "the newer item in the 1st-declared consumer must be left alone");
    }

    #[test]
    fn unknown_free_space_runs_no_phase2_deletions() {
        let d = tmp("unknownfree");
        let root = d.join("rt");
        fs::create_dir_all(&root).unwrap();
        let old = mk_target(&root, "old", 64);
        ageall(&old, 500);
        let cfg = group_cfg(&d, &[("rt", &root, true)]);
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        // free unmeasurable: phase 2 must not run at all, regardless of how low the floor is.
        let r = Run { cfg: &cfg, free: None, floor: 0, now: SystemTime::now() };
        let _ = sweep_rust_target_group(&r, &consumers);
        assert!(old.exists(), "unknown free space must never trigger a phase-2 delete");
    }

    #[test]
    fn disabled_group_reports_eligible_under_floor_but_deletes_nothing() {
        let d = tmp("eligiblereport");
        let dis_root = d.join("dis");
        fs::create_dir_all(&dis_root).unwrap();
        let old = mk_target(&dis_root, "old", 64);
        ageall(&old, 500);
        let (old_bytes, _) = tree_stats(&old);

        let cfg = group_cfg(&d, &[("dis", &dis_root, false)]);
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        let r = Run { cfg: &cfg, free: Some(0), floor: old_bytes, now: SystemTime::now() };
        let rows = sweep_rust_target_group(&r, &consumers);

        assert!(old.exists(), "a disabled consumer's item is never deleted, floor or no floor");
        assert!(
            rows[0].action.contains("eligible under floor"),
            "the report must say what enabling it would free, action was: {}",
            rows[0].action
        );
    }

    #[test]
    fn under_budget_and_above_floor_touches_nothing() {
        let d = tmp("budget");
        let t = mk_target(&d, "old", 64);
        ageall(&t, 100);
        let c = cfg_for("live", "true", &d, 60, 0);
        let _ = run_cfg(&c);
        assert!(t.exists());
    }

    #[test]
    fn log_rotation_keeps_n_and_truncates() {
        let d = tmp("log");
        let f = d.join("out.log");
        fs::write(&f, vec![b'a'; 2 * 1024]).unwrap();
        for _ in 0..4 {
            let n = rotate_log(&f, 3, true);
            assert!(n.starts_with("rotated"), "{}", n);
            fs::write(&f, vec![b'b'; 2 * 1024]).unwrap();
        }
        assert!(d.join("out.log.1").exists() && d.join("out.log.2").exists() && d.join("out.log.3").exists());
        assert!(!d.join("out.log.4").exists(), "keep=3 means no .4");
    }

    /// `out.log` with three older logs beside it, which say "1", "2" and "3".
    fn log_with_older(name: &str) -> (PathBuf, PathBuf) {
        let d = tmp(name);
        let f = d.join("out.log");
        fs::write(&f, "now").unwrap();
        for i in ["1", "2", "3"] {
            fs::write(d.join(format!("out.log.{}", i)), i).unwrap();
        }
        (d, f)
    }
    fn mode(p: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }
    fn older_logs(d: &Path) -> Vec<String> {
        ["1", "2", "3"].iter().map(|i| fs::read_to_string(d.join(format!("out.log.{}", i))).unwrap_or_else(|_| "lost".into())).collect()
    }
    fn names(d: &Path) -> usize {
        fs::read_dir(d).unwrap().count()
    }

    #[test]
    fn a_log_that_cannot_be_copied_costs_no_older_log() {
        let (d, f) = log_with_older("logcopy");
        mode(&f, 0o200); // may be written, not read: the copy fails
        let n = rotate_log(&f, 3, true);
        mode(&f, 0o600);
        assert_eq!(older_logs(&d), ["1", "2", "3"], "{}", n);
        assert_eq!(fs::read_to_string(&f).unwrap(), "now");
        assert!(n.contains("not truncated"), "{}", n);
        assert_eq!(names(&d), 4, "no half copy is left behind");
    }

    #[test]
    fn a_log_that_cannot_be_truncated_costs_no_older_log() {
        let (d, f) = log_with_older("logtrunc");
        mode(&f, 0o400); // each run would push one older log out and copy the same lines again
        let n = rotate_log(&f, 3, true);
        assert_eq!(older_logs(&d), ["1", "2", "3"], "{}", n);
        assert!(n.starts_with("truncate failed"), "{}", n);
        assert_eq!(names(&d), 4);
    }

    #[test]
    fn an_older_log_that_cannot_move_is_not_written_over() {
        let (d, f) = log_with_older("logstuck");
        fs::remove_file(d.join("out.log.3")).unwrap();
        fs::create_dir_all(d.join("out.log.3/in-the-way")).unwrap(); // .2 cannot take this name
        let n = rotate_log(&f, 3, true);
        assert_eq!(older_logs(&d)[..2], ["1", "2"], "{}", n);
        assert_eq!(fs::read_to_string(&f).unwrap(), "now");
        assert!(n.contains("not truncated"), "{}", n);
        assert_eq!(names(&d), 4);
    }

    #[test]
    fn a_log_too_big_to_copy_costs_no_older_log() {
        let (d, f) = log_with_older("logbig");
        fs::File::create(&f).unwrap().set_len(GB + 1).unwrap(); // sparse: it holds no blocks
        let n = rotate_log(&f, 3, true);
        assert!(n.starts_with("truncated"), "{}", n);
        assert_eq!(older_logs(&d), ["1", "2", "3"], "no copy is made, so no place is needed");
    }

    #[test]
    fn a_rotation_moves_each_older_log_along() {
        let (d, f) = log_with_older("logmove");
        let n = rotate_log(&f, 3, true);
        assert!(n.starts_with("rotated"), "{}", n);
        assert_eq!(older_logs(&d), ["now", "1", "2"]);
        assert_eq!(fs::read_to_string(&f).unwrap(), "");
        assert_eq!(names(&d), 4);
    }

    #[test]
    fn what_could_not_be_deleted_is_not_counted_as_freed() {
        let d = tmp("stuck");
        let (a_root, b_root) = (d.join("a"), d.join("b"));
        let stuck = mk_target(&a_root, "stuck", 64);
        ageall(&stuck, 500);
        let next = mk_target(&b_root, "next", 64);
        ageall(&next, 100);
        let before = tree_stats(&stuck).0;
        mode(&a_root, 0o555); // the target can be emptied, but its own dir cannot go
        let mut cfg = group_cfg(&d, &[("a", &a_root, true), ("b", &b_root, true)]);
        cfg.consumers[0].kv.insert("budget_gb".into(), "0".into());
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        // The floor is met only if all of `stuck` went.
        let r = Run { cfg: &cfg, free: Some(0), floor: before, now: SystemTime::now() };
        let rows = sweep_rust_target_group(&r, &consumers);
        mode(&a_root, 0o755);
        assert!(stuck.exists(), "this test needs a target that cannot be removed");
        assert!(rows[0].action.contains("deleted 0 ") && rows[0].action.contains("1 could not be deleted"), "{}", rows[0].action);
        // Where an empty dir holds no blocks, all of its size really went, and the floor is met.
        let left = tree_stats(&stuck).0;
        assert_eq!(next.exists(), left == 0, "{} bytes are left, so the next one is needed for the floor: {}", left, rows[1].action);
    }

    #[test]
    fn the_floor_pass_does_not_count_what_it_could_not_delete() {
        let d = tmp("stuckfloor");
        let root = d.join("a");
        let stuck = mk_target(&root, "stuck", 64);
        ageall(&stuck, 500);
        mode(&root, 0o555);
        let cfg = group_cfg(&d, &[("a", &root, true)]);
        let consumers: Vec<&Consumer> = cfg.consumers.iter().collect();
        let r = Run { cfg: &cfg, free: Some(0), floor: GB, now: SystemTime::now() };
        let rows = sweep_rust_target_group(&r, &consumers);
        mode(&root, 0o755);
        assert!(stuck.exists());
        assert!(rows[0].action.contains("deleted 0 ") && rows[0].action.contains("1 could not be deleted"), "{}", rows[0].action);
    }

    #[test]
    fn age_files_report_only_unless_enabled_and_live() {
        let d = tmp("age");
        let f = d.join("a.json");
        fs::write(&f, "x").unwrap();
        age(&f, 24 * 30);
        let c = parse_config(&format!("mode=live\nstate_dir={}/st\n[consumer cap]\nkind=age-files\nenabled=false\npath={}\nmax_age_days=7\n", d.display(), d.display()));
        let _ = run_cfg(&c);
        assert!(f.exists());
        let c = parse_config(&format!("mode=live\nstate_dir={}/st\n[consumer cap]\nkind=age-files\nenabled=true\npath={}\nmax_age_days=7\n", d.display(), d.display()));
        let _ = run_cfg(&c);
        assert!(!f.exists());
    }

    #[test]
    fn age_files_never_touch_git_checkouts() {
        let d = tmp("agegit");
        let repo = d.join("repo");
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        let obj = repo.join(".git/objects/pack");
        let tracked = repo.join("tracked.txt");
        let loose = d.join("old.json");
        for f in [&obj, &tracked, &loose] {
            fs::write(f, "x").unwrap();
            age(f, 24 * 30);
        }
        let c = parse_config(&format!("mode=live\nstate_dir={}/st\n[consumer cap]\nkind=age-files\nenabled=true\npath={}\nmax_age_days=7\n", d.display(), d.display()));
        let _ = run_cfg(&c);
        assert!(!loose.exists(), "an old file outside a checkout still goes");
        assert!(obj.exists() && tracked.exists(), "a dir holding .git must stay whole");
    }

    /// An enabled, live age-files consumer over `path`: the row it reports.
    fn age_live(d: &Path, path: &Path) -> String {
        let c = parse_config(&format!("mode=live\nstate_dir={}/st\n[consumer cap]\nkind=age-files\nenabled=true\npath={}\nmax_age_days=7\n", d.display(), path.display()));
        run_cfg(&c).0
    }
    fn old_file(p: &Path) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "x").unwrap();
        age(p, 24 * 30);
    }

    #[test]
    fn age_files_refuse_a_path_inside_a_checkout() {
        let d = tmp("agesub");
        let repo = d.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let tracked = repo.join("sub/deep/tracked.txt");
        old_file(&tracked);
        let t = age_live(&d, &repo.join("sub"));
        assert!(tracked.exists(), "an old tracked file under a subdir of a checkout must stay");
        assert!(t.contains("refused") && t.contains("nothing deleted"), "{}", t);
    }

    #[test]
    fn age_files_refuse_a_path_inside_a_git_dir() {
        let d = tmp("ageobj");
        let obj = d.join("repo/.git/objects/pack/p.pack");
        old_file(&obj);
        let t = age_live(&d, &d.join("repo/.git/objects"));
        assert!(obj.exists(), "an old object must stay when the path is inside .git");
        assert!(t.contains("refused"), "{}", t);
        // a symlink that resolves into the checkout is refused the same way
        let link = d.join("link");
        std::os::unix::fs::symlink(d.join("repo/.git/objects"), &link).unwrap();
        let t = age_live(&d, &link);
        assert!(obj.exists(), "an old object must stay when the path is a symlink into .git");
        assert!(t.contains("refused"), "{}", t);
    }

    #[test]
    fn age_files_never_touch_a_bare_repo() {
        let d = tmp("agebare");
        let bare = d.join("x.git");
        fs::create_dir_all(bare.join("refs/heads")).unwrap();
        let obj = bare.join("objects/pack/p.pack");
        let head = bare.join("HEAD");
        old_file(&obj);
        old_file(&head);
        let loose = d.join("old.json");
        old_file(&loose);
        let _ = age_live(&d, &d);
        assert!(!loose.exists(), "an old file outside the bare repo still goes");
        assert!(obj.exists() && head.exists(), "a bare repo under the path must stay whole");
        // the bare repo itself, or a dir inside it, as the path: refused
        let t = age_live(&d, &bare.join("objects"));
        assert!(obj.exists(), "an old object must stay when the path is inside a bare repo");
        assert!(t.contains("refused"), "{}", t);
    }

    #[test]
    fn age_files_never_touch_a_dir_holding_a_git_file() {
        // a linked worktree or a submodule: .git is a file pointing at the real git dir
        let d = tmp("agewt");
        let wt = d.join("worktree");
        let tracked = wt.join("src/tracked.txt");
        old_file(&tracked);
        fs::write(wt.join(".git"), "gitdir: /elsewhere/.git/worktrees/wt\n").unwrap();
        let loose = d.join("old.json");
        old_file(&loose);
        let _ = age_live(&d, &d);
        assert!(!loose.exists(), "an old file outside the worktree still goes");
        assert!(tracked.exists(), "a dir holding a .git file must stay whole");
        let t = age_live(&d, &wt.join("src"));
        assert!(tracked.exists(), "an old tracked file must stay when the path is inside a worktree");
        assert!(t.contains("refused"), "{}", t);
    }

    #[test]
    fn age_files_refuse_a_path_that_cannot_be_resolved() {
        let d = tmp("agenone");
        let t = age_live(&d, &d.join("no-such-dir"));
        assert!(t.contains("refused") && t.contains("cannot be resolved"), "{}", t);
    }

    #[test]
    fn unmeasurable_free_space_is_reported_unknown_not_infinite() {
        let d = tmp("nodf");
        let c = parse_config(&format!("mode=dry-run\nvolume={}/no-such-volume\nstate_dir={}/st\n", d.display(), d.display()));
        let (t, below) = run_cfg(&c);
        assert!(t.starts_with("disk-steward DRY-RUN free unknown floor"), "{}", t);
        assert!(!below);
        let j = fs::read_to_string(d.join("st/report.json")).unwrap();
        assert!(j.contains("\"free_bytes\":null"), "{}", j);
        assert!(j.contains("\"below_floor\":null"), "{}", j);
    }

    #[test]
    fn undeclared_dirs_reported_not_deleted() {
        let d = tmp("und");
        let big = d.join("big");
        fs::create_dir_all(&big).unwrap();
        fs::write(big.join("f"), vec![1u8; 8192]).unwrap();
        let c = parse_config(&format!("mode=live\nstate_dir={}/st\nscan_roots={}\nundeclared_gb=0\n", d.display(), d.display()));
        let (t, _) = run_cfg(&c);
        assert!(t.contains("UNDECLARED"), "{}", t);
        assert!(big.join("f").exists());
    }

    /// The report row of the consumer called `name`.
    fn row(report: &str, name: &str) -> String {
        report.lines().find(|l| l.starts_with(&format!("{} | ", name))).unwrap_or_else(|| panic!("no row for {}: {}", name, report)).to_string()
    }
    fn assert_refused(report: &str, name: &str, why: &str) {
        let r = row(report, name);
        assert!(r.contains("refused, nothing deleted: ") && r.contains(why), "wanted {:?} in: {}", why, r);
    }
    /// A live run of one enabled age-files consumer with these settings over a dir holding a file of ten days: is the file still there, and the report.
    fn ten_day_file(name: &str, globals: &str, settings: &str) -> (bool, String) {
        let d = tmp(name);
        let f = d.join("in/a.json");
        old_file(&f);
        age(&f, 24 * 10);
        let mode = if globals.contains("mode=") { "" } else { "mode=live\n" };
        let c = parse_config(&format!("{}{}state_dir={}/st\n[consumer cap]\nkind=age-files\nenabled=true\npath={}/in\n{}", mode, globals, d.display(), d.display(), settings));
        let report = run_cfg(&c).0;
        (f.exists(), report)
    }

    #[test]
    fn a_limit_that_cannot_be_read_refuses_the_consumer() {
        // The last one is a whole number, but not once it is counted in seconds.
        for v in ["30d", "", "-30", "30.5", "30 days", "30 # a month", "213503982334602"] {
            let (there, t) = ten_day_file("badlimit", "", &format!("max_age_days={}\n", v));
            assert!(there, "max_age_days={:?} must not become the default of 7", v);
            assert_refused(&t, "cap", "max_age_days");
        }
        let (there, _) = ten_day_file("goodlimit", "", "max_age_days=30\n");
        assert!(there, "ten days is younger than 30");
        let (there, _) = ten_day_file("goodlimit", "", "max_age_days=7\n");
        assert!(!there, "a limit that can be read still works");
    }

    #[test]
    fn a_name_the_kind_does_not_read_refuses_the_consumer() {
        // The second is another kind's setting: it would not protect anything here.
        for s in ["max_age_day=30", "min_age_hours=720", "MAX_AGE_DAYS=30"] {
            let (there, t) = ten_day_file("badname", "", &format!("{}\n", s));
            assert!(there, "{} must not leave the default of 7 in charge", s);
            assert_refused(&t, "cap", s.split('=').next().unwrap());
        }
    }

    #[test]
    fn a_refused_consumer_does_not_stop_the_others() {
        let d = tmp("sibling");
        let (bad, good) = (d.join("bad"), d.join("good"));
        let (kept, gone) = (mk_target(&bad, "old", 64), mk_target(&good, "old", 64));
        ageall(&kept, 100);
        ageall(&gone, 100);
        let c = parse_config(&format!(
            "mode=live\nfloor_gb=0\nlsof=true\nstate_dir={}/st\n[consumer bad]\nkind=rust-target\nenabled=true\nroots={}\nbudget_gb=0\nmin_age_hours=2w\n[consumer good]\nkind=rust-target\nenabled=true\nroots={}\nbudget_gb=0\n",
            d.display(), bad.display(), good.display()
        ));
        let (t, _) = run_cfg(&c);
        assert!(kept.exists(), "min_age_hours=2w must not become 24");
        assert_refused(&t, "bad", "min_age_hours");
        assert!(!gone.exists(), "the consumer beside it is swept as declared");
    }

    #[test]
    fn every_kind_is_refused_and_says_so() {
        let d = tmp("kinds");
        let log = d.join("out.log");
        fs::write(&log, "a line").unwrap();
        let c = parse_config(&format!(
            "mode=live\nstate_dir={}/st\n[consumer l]\nkind=logs\nenabled=true\nfiles={}\nrotate_mb=0\nkeep=ten\n[consumer g]\nkind=nix-gc\nkeep_days=30d\n[consumer w]\nkind=watch\npath=/w\nbudget=50\n[consumer o]\nkind=rust-target\norphans=Reclaim\n[consumer e]\nkind=logs\nenabled=yes\n[consumer k]\nkind=log\n[consumer n]\nenabled=true\n",
            d.display(), log.display()
        ));
        let (t, _) = run_cfg(&c);
        assert_eq!(fs::read_to_string(&log).unwrap(), "a line", "keep=ten must not become 5");
        for (name, why) in [("l", "keep"), ("g", "keep_days"), ("w", "budget"), ("o", "orphans"), ("e", "enabled"), ("k", "kind"), ("n", "kind")] {
            assert_refused(&t, name, why);
        }
    }

    #[test]
    fn a_global_setting_that_cannot_be_read_refuses_every_consumer() {
        for g in ["floor_gb=150GB", "floor_gb=-1", "floor=50", "undeclared_gb=five", "mode=Live", "mode=live\nmode=dry-run", "mode=live\nfloor_gb 50"] {
            let (there, t) = ten_day_file("badglobal", &format!("{}\n", g), "max_age_days=7\n");
            assert!(there, "{:?}: nothing may be deleted", g);
            assert_refused(&t, "cap", "global");
        }
    }

    #[test]
    fn a_line_that_is_no_setting_and_a_setting_given_twice_refuse_the_consumer() {
        for s in ["max_age_days 30", "max_age_days=30\nmax_age_days=7", "max_age_days=7\n[consumer next"] {
            let (there, t) = ten_day_file("badline", "", &format!("{}\n", s));
            assert!(there, "{:?}: nothing may be deleted", s);
            assert_refused(&t, "cap", "");
        }
        let (there, _) = ten_day_file("sameline", "", "max_age_days=7\nmax_age_days=7\n");
        assert!(!there, "the same value twice leaves no doubt");
    }

    #[test]
    fn every_setting_that_is_read_is_accepted() {
        let d = tmp("accepted");
        let c = parse_config(&format!(
            "mode=dry-run\nvolume=/\nfloor_gb=150\nstate_dir={}/st\nlsof=true\nntfy=/nonexistent/ntfy\nchitin=/nonexistent/chitin\nchitin_as=t\nscan_roots=\nundeclared_gb=5\n\
             [consumer l]\nkind=logs\nenabled=false\nfiles=/nonexistent/l\nrotate_mb=100\nkeep=5\n\
             [consumer r]\nkind=rust-target\nenabled=true\nroots=/nonexistent/r\nexclude=/nonexistent/x\nbudget_gb=60\nmin_age_hours=24\ndepth=5\norphans=reclaim\n\
             [consumer a]\nkind=age-files\nenabled=false\npath={}\nmax_age_days=7\nbudget_gb=1\n\
             [consumer w]\nkind=watch\npath=/nonexistent/w\nbudget_gb=50\n\
             [consumer g]\nkind=nix-gc\nenabled=false\nkeep_days=14\nbin=/nonexistent/gc\nsettle_secs=600\nmax_hold_secs=21600\n",
            d.display(), d.display()
        ));
        let (t, _) = run_cfg(&c);
        assert!(!t.contains("refused"), "{}", t);
        for n in ["l", "r", "a", "w", "g"] {
            row(&t, n);
        }
    }
}
