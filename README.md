# ikigai-fs

A capability-gated **file/store module** for [ikigai](https://github.com/ikigai-rs) —
a standalone module crate (like `ikigai-fn` / `ikigai-personal`) that a host links
in and mounts with [`space`], rather than the engine shipping file behavior itself.
It depends only on the published `ikigai-core` kernel and compiles for both native
and `wasm32` hosts.

Files are the most dangerous endpoint in the system — arbitrary filesystem read
*and* write — so access is confined by **two independent layers, both required on
every request**, and both judge **the file actually opened**:

1. **The jail (structural, mount-time).** `FileEndpoint::new(root)` will never
   serve a file outside `root`. The request path is walked one name at a time from
   an open handle on the root (`openat`, `O_NOFOLLOW`), and the read or write
   uses the checked file handle or publishes through the checked parent directory
   handle. A root that cannot be opened serves nothing: the jail
   fails closed, and the endpoint never creates its own root. Even a `root`
   capability cannot escape it.
2. **The capability path-ACL (dynamic, per request).** The invocation's
   `Capability` must grant the request's action for that path.

> **Scope of protection.** This model governs the **resource-oriented** surface
> only: what is reachable by *resolving* `urn:file:` resources through the ikigai
> kernel (`Source`/`Sink`/`Exists`/`Delete`). It is a resource-model protection,
> not yet a hardened OS or process sandbox — code that bypasses resolution (a
> loaded module making direct syscalls, or native code touching the filesystem
> outside this endpoint) is not constrained by these layers. A more formal
> **capabilities-based sandbox is coming**: ikigai capabilities will drive a
> platform sandbox (WASI / `wasmtime`), so the resource model controls what the
> platform allows the code running on it. The jail here is precisely a native
> preview of a WASI preopen.

## One file, one name

A file is served under exactly one spelling: its path **as it is on disk**,
relative to the root. Every other way of naming it is refused with
`InvalidArgument` (a refusal no retry changes):

| refused | why |
|---------|-----|
| a symbolic link anywhere in the path (leaf or directory, in the jail or out) | the file opened would differ from the path authorized |
| `./notes.txt`, `a//b`, `dir/` | a second IRI for one file; the error names the canonical spelling |
| `..`, an absolute path | outside the jail |
| `NOTES.txt` for `notes.txt` on a case-insensitive volume (macOS's default), or a different Unicode normalization of the name | the volume folds it onto another name |
| a name with another meaning on Windows, **on every platform**: a `\`, a `:` (`C:x`, `notes.txt::$DATA`), a trailing `.` or space (`notes.txt.`), or a device name in any case and with any extension (`CON`, `aux.c`, `COM1`, `nul.txt`) | on Windows a drive prefix makes `Path::join` replace the jail's root, `\` is a separator, a `:` names a data stream, a trailing `.` or space is stripped (so `secret.txt.` opens `secret.txt`, past a deny on it), and a device name opens a device; a `urn:file:` name means one file wherever it is served |

Two consequences follow. The ACL judges exactly the path that is opened. And the
request IRI **is** the file's identity, so in the cacheable mode the golden thread a
read hangs from is the one every write to that file cuts. Hard links remain
distinct names for one file, as they are to the filesystem.

## Read-only mounts

A host can bind `FileEndpoint::new(root).read_only()` with its chosen grammar.
The endpoint refuses `Sink` and `Delete` even for a root capability, and its
advertised verbs and action contracts omit them. `Source` and `Exists` still
require read authority. The default endpoint remains writable.

## Capability scopes

Carried as `urn:cap:fs:<action>:<path>` scopes, where `<action>` is `read` /
`write` / `delete` and `<path>` is a directory or file. A leading `-` marks a
**deny**:

| scope | effect |
|-------|--------|
| `urn:cap:fs:read:/ws` | read anything under `/ws` |
| `urn:cap:fs:read:/ws/public` (only) | allowlist — read just that subtree |
| `urn:cap:fs:read:/ws` + `urn:cap:fs:read:-/ws/secret` | read `/ws` except `secret` |
| `urn:cap:fs:read:.` + `urn:cap:fs:read:-secret` | read the whole jail except its `secret` |
| `urn:cap:fs:read:docs` | read the jail's `docs/` |

To name a path containing a space, use the tagged, percent-encoded spelling:
`urn:cap:fs:read::encoded:reports/my%20notes.txt`. The tag follows the action's
colon; a deny places `-` before the tag, as in
`urn:cap:fs:read:-:encoded:reports/my%20notes.txt`. This also works for write,
delete, and absolute paths. Encode UTF-8 bytes with `%HH`; encode a literal percent
as `%25`. A grant with a malformed escape or a non-UTF-8 path grants nothing. A deny
with one refuses its action on every path, because the file it was written to hide
cannot be known. The old,
untagged spelling remains literal: `urn:cap:fs:read:my%20notes.txt` still names
the file containing the literal characters `%20`. Both spellings use the same
path matching and deny precedence.

A **relative** scope path names a path **inside the jail**: `docs` is the jail's
`docs/` and `.` is the jail itself, whatever spelling the host mounted the root
under and whatever the process's working directory. (Before 0.5.0 a relative scope
was matched against the root's spelling as mounted, so `ws` meant a root mounted
literally as `ws`; write `.` for that now.) An allow with `..` is ignored; a deny
whose `..` climbs out of the jail is dropped.

An **absolute** scope is placed into the jail before it is matched. Its path is normalized (`.`,
repeated and trailing `/` dropped), then placed against the root under **either of
the root's spellings** — as mounted, or canonical, so `/private/var/…` and `/var/…`
name one jail on macOS — and the part inside the jail is resolved to its on-disk
names. A scope naming the root or an ancestor of it covers the whole jail. A deny is
placed a second time with the existing part of its path resolved through the host's
links, so a deny spelled through a link — to the jail, or inside it
(`-/ws/current/secret` where `current` links to `releases/v2`) — also binds the file
the link leads to; an allow is never widened that way. A relative deny is resolved
the same way from the jail's canonical root (`-current/secret` binds
`releases/v2/secret`), never from the process's working directory.

Matching is **most specific wins, by path depth; deny breaks ties**; no matching
rule is **default-deny**; a `root` capability allows everything *within the jail*.
A deny that names something not yet on disk is compared without regard to case
or Unicode normalization (`café` composed or decomposed: one name to macOS's APFS)
(the volume's rule for a name that does not exist cannot be read off the volume),
which can only over-deny; an allow is never widened that way. These are
owner-minted rule sets — the flat-scope `Capability` is untouched and this module
does the path-aware matching.

> **A `-path` deny survives attenuation and a transport clamp** (since ikigai-core 0.1.86,
> ledger #858). A deny is a deny-shaped scope (`ikigai_core::is_deny_scope`), and core's
> `attenuate` and `clamp` keep every deny either side holds, so a delegate attenuated to
> `{read:/ws}` from `{read:/ws, read:-/ws/secret}` still cannot read `secret`.
> `tests/audit_regressions.rs` pins it (`b3_a_deny_survives_attenuation_and_clamp`).

## Verbs

- `Source` — read; yields a **string by default** (known text type, or
  `text/plain` when the bytes are valid UTF-8), or raw bytes with
  `as=application/octet-stream`. **Any other `as` is refused** — the endpoint
  does not convert, so it will not relabel. Uncacheable (a file is a live fact).
  A `Source` of a **directory** answers its listing (below).
- `Sink` — write `content`, creating missing directories. The optional `encoding`
  input is one of `utf-8` (the default) and `base64`. Content stays `xsd:string`:
  use UTF-8 text directly, or standard padded base64 for arbitrary bytes. For
  example, `content="AP/+gA==", encoding="base64"` writes `[0, 255, 254, 128]`.
  Malformed base64, non-UTF-8 text, and unsupported encodings are `InvalidArgument`.
  On Unix, writes stage in the opened parent directory, sync the complete file,
  then atomically replace the target. A new target is published exclusively.
  Readers see complete old or new content; failed staging leaves the old target
  intact. Replacement preserves ordinary permission bits, but creates a new inode
  (ownership, extended attributes, and hard-link identity are not preserved) and
  requires a writable parent directory. A killed process may leave an unpublished
  staging file. Power-loss durability of the directory entry is not guaranteed.
  With `if-match` it is a [conditional write](#conditional-writes-ledger-3054), and
  with `if-none-match=*` a [create-only write](#create-only-writes-ledger-3297).
- `Exists` / `Delete` — existence check (a read) and removal (a delete).

### Directory listings (ledger #2524)

`source urn:file:searches`, where `searches` is a directory, still answers bare
child names: sorted, one per line, no trailing newline (`text/plain;charset=utf-8`,
or the same bytes under `as=application/octet-stream`).

Use `as=text/uri-list` to get full child URIs, one per line, for a map that sources
each member. For example, with saved SPARQL queries in `searches`:

```
source urn:file:searches as=text/uri-list .. ( urn:iki:fn:compose | urn:sparql:select graph=urn:example:graph )
```

For a host binding `FileEndpoint` under another prefix, URI lists use the request's
own prefix. Bind a template ending in `{path}` (for example `urn:host:files:{path}`);
a URI-list request whose path binding is not a suffix of its target is refused, and
so is one for the root at a name that does not end with `:` or `/`.

`compose` sources each URI as query text, which the next stage runs. A listing of
`caching.rq` and `rss.rq` becomes `urn:file:searches/caching.rq` and
`urn:file:searches/rss.rq`. The face uses newline separators with no trailing
newline, so a map has no empty final member. A child directory is included too;
source its URI to list its members. Empty directories answer an empty list.
On Unix, `source urn:file:` lists the jail root itself. Its empty path needs
`read` on the root, and child URIs have no leading slash. Both standard mounts
accept this root URI. A missing jail root or file returns `Error::NotFound`;
other failures to open the root remain endpoint errors.
`text/uri-list` is accepted only for directories; files refuse it rather than
relabel their content. Both the face and its `as` choice are declared on Source.

File URI paths use UTF-8 percent-encoding with uppercase hex: only ASCII
letters, digits, `-._~` and the `/` separators stay literal. For example,
`saved searches/café.rq` is `urn:file:saved%20searches/caf%C3%A9.rq`.
`%`, `#`, `?` and newlines in names are escaped too. Decoding happens before
the jail and path-ACL checks; alternate encodings (including escaped `/` or
unreserved bytes) are refused, preserving one URI per file and its cache thread.
Hosts can call `ikigai_fs::encode_file_path` with a decoded, jail-relative UTF-8
path and prepend `urn:file:` to obtain that same URI for watcher cache cuts.
To skip the temporary files that directory listings omit, watchers can first
call `ikigai_fs::is_staging_name` on the file name alone. A path that includes
a directory returns `false`.

The jail's rules hold for the listing as for a read. The directory is walked like any
path (no link, its on-disk spelling, `searches/` refused as not canonical) and needs
`read` on it; a `read` granted only on a child does not grant its directory. A child is
named only when a `Source` of it could be served: a regular file or a directory (never
a link, a device, a socket or a FIFO), a UTF-8 name that is one canonical segment (none
with a Windows meaning, see above), not a `Sink`'s staging file, and one the capability
grants `read` on, so a deny on `searches/secret.rq` keeps its name out of the listing.

**A listing is never cached, on any mount**, so neither is a line composed over it. A
`Sink` through the kernel cuts only its own target's thread (an endpoint cannot cut
another), and a workspace watcher cuts the thread of the path that changed, the new
file's and not its directory's. A listing cached under the directory's thread would
therefore leave a new file out until something else cut it. Each listing reads the
directory afresh instead. `Exists` on a directory answers `true`; `Sink` and `Delete`
on one are still refused. The browser `localStorage` backend has no directories.

Native file `Source` reads have a **16 MiB (16,777,216 byte)** payload limit
(`MAX_FILE_SOURCE_BYTES`). The opened file's metadata is checked before reading;
the read is also bounded to catch growth. A file above the limit returns typed
`OverBudget`, never a truncated representation, for both text and raw reads.
The limit applies per read, including cacheable mounts; it does not bound total
cache memory or concurrent reads. Browser localStorage retains its storage quota.

### Bodies (since 0.2.1)

On the native backend the endpoint also answers and accepts **streamed bodies**
(`ikigai-core` 0.2.0's `Body`), so a 2 GB file is neither read into memory nor
written from one:

- **`Source` answers a seekable `Body::Replay`** (`Endpoint::invoke_body`, which
  the kernel calls). Every reader (`open`, `open_at(offset)`) opens a fresh
  descriptor through the same jailed, no-follow walk, yields chunks of at most
  64 KiB, and knows the length (`len_hint`, the size at open). The 16 MiB limit
  above is the **bytes path's** (`invoke`); the body path is not bound by it, and
  a caller that collects the body (the kernel's bytes API) is bounded by its
  run's byte budget instead (64 MiB by default; refused, never truncated).
- **Torn bytes are refused.** The file's size, inode, mtime and ctime are
  recorded at open and checked again when each reader opens and ends; a file
  changed while read ends the stream with `Conflict` ("changed while read"), never
  a short or mixed body. A reader already open when a `Sink` replaces the file
  keeps the old inode and reads the old bytes whole.
- **A strong validator** (`Replay::validator`, ledger #2474): the content id of
  the file's bytes, so the web door sends a large file with an `ETag` and answers
  `304`, `If-Range` and `206` over it. The digest costs one full read, the first
  time it is asked for, and is remembered process-wide against the file's version
  (device, inode, size, nanosecond mtime and ctime), so later bodies over the
  unchanged file state it without reading. A file changed less than
  `VALIDATOR_SETTLE` (2 s) ago states none yet: a second same-length write in the
  same timestamp tick would not move its version, so a digest taken between the
  two could go stale unseen.
- **`Sink` streams** its `content` (`Invocation::content_body`: inline, a
  reference, or a content id) chunk by chunk into the staging file, then
  publishes it as above. `encoding=base64` and the UTF-8 check are decoded
  **incrementally**, never collected. A stream that fails part-way, or content
  that does not decode, leaves the target untouched and no staging file behind.
- **`content` is read as a body** (since 0.2.3): the `Sink` action declares
  `ArgSpec::reads_body` on it, so a body a host attaches
  (`BodyIssue::attach`, what `| sink urn:file:x` runs through) streams into the
  staging file while its producer is still producing, rather than being collected
  by the kernel under the run's byte budget first. Such a write is therefore not
  bounded by that budget; a producer that refuses part-way (`OverBudget` past
  its own budget, or any other error) leaves nothing behind, as above.
- **A root's write ceiling** (since 0.2.3, ledger #2493): the root bounds every
  `Sink` instead. `FileEndpoint::max_write(bytes)` sets it, and a root that sets
  none gets `DEFAULT_MAX_WRITE`, 64 MiB (the wire's upload bound). It counts the
  bytes written, after decoding, the same for inline content, a content id and a
  streamed body. Past it the write is refused with `OverBudget` at the chunk that
  crosses it (the body is not drained), never truncated, and leaves nothing
  behind.
- The `Source` and `Sink` actions state their failure classes (`permanent`, which
  covers `Conflict`; `over-budget`; `unknown`), so conformance's FAILURES check
  compares them.

Where the media type needs the bytes (no `as`, an extension with no known type),
a file within 16 MiB is checked for UTF-8 by one bounded-chunk pass; a larger one
is served as `application/octet-stream`. The `wasm32` localStorage backend keeps
its behavior: `Source` answers a buffer, and `Sink` collects its content under
the run's byte budget (refused past it, never truncated) and stores it with one
`set_item`.

A missing file is the typed `NotFound` (for `Source` and `Delete`; `Exists`
answers `false`). Errors name the request's IRI, never the host path behind it.
A failed check is an error, never a `false`.

Every input is typed (`xsd:string`) and `path` is declared as the `{path}`
binding of the grammar on every action, so the whole `urn:file:*` grammar is
selectable from the action manifold and projects as one well-typed MCP tool.

The browser backend stores new writes as base64 under `ikigai:fs-bytes:<root>/<path>`
in localStorage, and falls back to existing `ikigai:fs:<root>/<path>` text entries.
New writes take precedence; deletion removes both entries. Older module versions
cannot read the new namespace.

### Conditional writes (ledger #3054)

A `Sink` with `if-match` compares and replaces as one operation. The token is the
content id of the `Source` representation read before editing
(`Representation::content_id`: media type and bytes, under either `Source` face),
as `b3:<hex>`. It is the binding `ikigai-name` asks of a writable
`urn:name:registry-source`.

- **Still current:** the file is replaced as any `Sink` replaces it.
- **Stale:** `Conflict` naming the current content id; the file is untouched and no
  staging file remains. Read again and reconsider the edit: `Conflict` is permanent
  for that token, and the endpoint never retries.
- **No such file:** `Conflict`, and nothing is created, directories included.
- **Not a content id:** `InvalidArgument` naming `if-match`. A `Delete` with
  `if-match` is refused the same way rather than deleting unconditionally.
- **A file past 16 MiB:** `OverBudget`. The comparison reads the bytes, under the
  `Source` bytes path's bound, and refuses rather than guess.

**What makes it atomic.** The content is staged and synced first, unlocked. The
comparison and the `renameat` then run under an exclusive `flock` on the parent
directory, on a handle of the request's own, so a writer in another thread, another
mount or another process waits for them. An unconditional `Sink` and a `Delete` take
the lock too, since either landing between the comparison and the rename would be
erased unseen. No lock file is added to the jail.

**What it does not cover.**

- A writer outside this crate (an editor, `mv`) takes no lock. It can land between
  the comparison and the rename, and is then lost, as it would be to any `Sink`.
- Anyone who can open the directory can hold its lock. A write waits at most
  `LOCK_WAIT` (5 s), blocking its polling thread, then is refused with the transient
  `Unavailable`, whether conditional or not.
- A file system with no `flock` for a directory (some NFS setups) refuses `if-match`
  with `Unsupported`, as it cannot keep the promise there; other writes go on unlocked.
- The `wasm32` backend also refuses `if-match` with `Unsupported`: `localStorage` has
  no compare across tabs.
- A file replaced by one with the token's content but a new inode since the walk
  answers the existing `Endpoint` error saying `retry`, not `Conflict`: the token still
  holds, and the retry goes through.
- A `Source` overlapping a replacement can answer `Conflict` (`changed while read`) or
  the `retry` error, as before: read again.
- On a `cacheable` mount a read cached across an out-of-band change states an old token,
  and is refused as stale until the thread is cut.
- A rename's durability across a power loss is as for any `Sink`: not guaranteed.

### Create-only writes (ledger #3297)

A `Sink` with `if-none-match=*` writes the file only if it does not exist yet, so a
writer creating a file cannot overwrite one another writer created a moment earlier.

- **No such file:** it is created as any `Sink` creates it, missing directories
  included.
- **The file exists, even empty:** `Conflict` saying it already exists; the file is
  untouched and no staging file remains. Read it and reconsider: the endpoint never
  retries.
- **A directory at the name:** the `InvalidArgument` any `Sink` gets for one.
- **Any value but `*`:** `InvalidArgument` naming `if-none-match`, and so is sending
  `if-match` too, since no file satisfies both. A `Delete` with `if-none-match` is
  refused the same way rather than deleting unconditionally.

**A lost create is a `Conflict`, with or without the condition.** Publishing a new
file uses `linkat`, which cannot overwrite a name, so of any number of writers that
found the name free exactly one creates it. Every other is refused with `Conflict`
saying another writer created it, and its content is not written. An unconditional
`Sink` that tries again replaces the file, as it always would. The refusal does not
depend on the directory's lock: `linkat` refuses a name however it appeared, an
editor's included, and on a file system with no `flock`.

**What it does not cover.**

- The `wasm32` backend refuses `if-none-match` with `Unsupported`: `localStorage` has
  no check-and-create across tabs.
- Only a create is covered. A file replaced or removed since the walk found it
  answers the existing `Endpoint` error saying `retry`.

## Mounting

```rust
let kernel = Kernel::new(Arc::new(ikigai_fs::space("/Users/me/workspace")));
// resolve `urn:file:notes.txt` under a capability scoped within the root
```

`cacheable_space` is the opt-in alternative: `Source` reads **and** `Exists`
answers are cached under a golden thread named after the resource, and a
`Sink`/`Delete` through the kernel cuts it. Out-of-band changes are not seen
until something cuts the thread, so use it for a root written through ikigai.

## Spilling (since 0.2.2)

`FileSpill` is the file-backed **spill facility** (ledger #2241, the seam is
`ikigai_core::Spill`, core 0.2.1): installed on a kernel, it lets the sealed
builtin `urn:stream:spill` write a one-shot body to a file and answer it as a
body that can be read again. Unix only; the `wasm32` backend installs none, and
`urn:stream:spill` there answers `Unsupported`.

```rust
use std::sync::Arc;
use ikigai_fs::FileSpill;

// A directory of the host's own, under its config home; it must already exist.
let spill = FileSpill::new(config_home.join("spill"))?;
let kernel = Kernel::new(Arc::new(root_space)).with_spill(Arc::new(spill));
// A caller now needs a `urn:cap:stream:spill:<bytes>` grant (`cap_stream_spill`)
// to spill, and may write at most that many bytes.
```

- **The host supplies the directory.** ikigai-fs never reads an environment
  variable (no `TMPDIR`) and never picks one itself. The directory is opened once
  and every spill file is created relative to that handle: exclusively
  (`O_EXCL | O_NOFOLLOW | O_CLOEXEC`), mode `0600`, named
  `.ikigai-spill-<32 hex digits>`.
- **A spill** reads the body chunk by chunk, writing and hashing each chunk.
  Past `max_bytes` it stops, removes the file and answers `OverBudget`, never a
  shorter body; a body that ends in an error removes the file and answers that
  error.
- **The answer** is a seekable `Replay`: `open` and `open_at` each give a fresh
  reader of chunks of at most 64 KiB on its own descriptor, `len_hint` is the
  byte count and `validator` is the bytes' content id. The file is never written
  again, and is **deleted when the last holder drops the answer**; a reader still
  open then finishes (the unlinked file lives while it is open).
- **Orphans.** A killed process leaves its spill files behind; `FileSpill::new`
  removes the regular files named `.ikigai-spill-*` in its directory, and nothing
  else. So **two processes must not share one spill directory**: each would
  remove the other's live files. Give each host process its own.

## Conformance

The module **passes
[`ikigai-conformance`](https://github.com/ikigai-rs/ikigai-conformance)** with
no opt-outs, on both mounts: `tests/conformance.rs` builds a jail over a fresh
temporary directory (the suite fires `Sink`, so the kernel under test is a
fixture) and runs every check — ArgSpec completeness, template drivability,
declared = enforced via the path-ACL floor, cacheability, pipeline citizenship,
naming. The cacheable mount is declared `cacheable` there and held to it; the
endpoint is deliberately **not** declared `pure` — its results depend on the
file — so a cached read with an empty golden-thread set would fail the test.

`tests/audit_regressions.rs` holds every reproduction from audit round 3 (ledger
#856); each failed on 0.1.7 because of the defect it names.

## Platforms

One crate, a `cfg`-gated backend.

- **Unix (Linux, macOS)** — the handle-relative, no-follow walk above, through
  [`rustix`](https://crates.io/crates/rustix) (safe wrappers over `openat`,
  `statat`, `mkdirat`, `unlinkat`; no `unsafe` here). Confirming a name's on-disk
  spelling reads its directory, so a directory the host lets the process search
  but not list cannot be served through.
- **`wasm32`** — the browser's `localStorage`, using base64 byte entries and
  legacy text fallback as described above. Same `file:` contract and `urn:cap:fs`
  scopes; there are no links or case folding there, so the spelling rules are
  the whole jail. Supports UTF-8 text and base64 binary writes.
- **Any other native platform** (Windows) has no confined backend yet and
  **refuses every request** rather than serve one unconfined. A name with another
  meaning on Windows is refused before that, as a path, on every platform, so a
  Windows backend inherits the rule rather than having to remember it; ci.yml's
  `windows-jail` job builds the crate on `windows-latest` and observes both.

## 0.7.1 (unreleased)

- Expose `ikigai_fs::is_staging_name` so hosts can recognize the temporary
  names a Unix `Sink` uses during a write. Existing callers need no changes.

## 0.7.0 (unreleased)

- Upgrade to `ikigai-core` 0.5.0 and `ikigai-conformance` 0.16.0. This is a
  minor release because public APIs carry core types; hosts must upgrade to core
  0.5 with this crate. There are no persisted state changes and no migration is
  needed.
- The five older integration dependencies remain test-only and use the core 0.2
  bridge. This crate has no `time_left` callers, so core's operational-time
  change needs no call-site adjustments.

## 0.6.0 (unreleased)

- Move to `ikigai-core` 0.4.0 and `ikigai-conformance` 0.15.0 (the core 0.4.0
  cascade, epic #3893). **Minor version**: the public API speaks core 0.4 types,
  so a host moves with core. A refusal is now core's structured `Denial`; its
  message is unchanged. No other behavior change.
- Test-only: the `ikigai-web`, `ikigai-json`, `ikigai-engine`, `ikigai-fn` and
  `ikigai-sparql` tests still reach this crate through the bridge from a core 0.2
  kernel, now to a core 0.4 endpoint. A library build has core 0.4 alone.
  Prepared only; do not publish.

## 0.5.0 (unreleased)

- **A relative `urn:cap:fs:` scope is jail-relative** (ledger #230): `docs` names the
  jail's `docs/` and `.` the jail itself, whatever spelling the host mounted the root
  under and whatever the process's working directory. **Breaking**: a relative scope
  used to be matched against the root's spelling as mounted, so `urn:cap:fs:read:ws`
  covered only a root mounted literally as `ws` (relative to the process's working
  directory). Such a grant now names a `ws/` inside the jail; write
  `urn:cap:fs:read:.` (and `.../<id>` for `.../ws/<id>`). Absolute scopes are
  unchanged. A relative deny is also mapped through the host's links, from the
  jail's canonical root, so one spelled through a link inside the jail binds the
  file the link leads to, as an absolute deny does; an allow never is.
  Prepared only; do not publish.

## 0.4.2 (unreleased)

- **Create-only writes** (ledger #3297): a `Sink` with `if-none-match=*` writes the
  file only if it does not exist yet, and otherwise refuses with `Conflict`. See
  "Create-only writes" above. Additive for a caller, but `if-none-match` is a new
  declared input, so **the Sink's contract IRI moves**.
- A create that loses the race to another writer now answers `Conflict` instead of
  the `Endpoint` error saying `retry`. A caller matching that message for a create
  must match the kind instead.
- A `Delete` carrying `if-none-match` is refused instead of ignoring it.
  Prepared only; do not publish.

## 0.4.1 (unreleased)

- **Conditional writes** (ledger #3054): a `Sink` with `if-match` compares the file's
  `Source` content id and replaces it as one operation, or refuses with `Conflict`
  naming the current one. See "Conditional writes" above. Additive for a caller, but
  `if-match` is a new declared input, so **the Sink's contract IRI moves**, and `Sink`
  now also declares the `transient` failure class.
- `Sink` and `Delete` now take an exclusive `flock` on the parent directory around
  publication, so a directory held locked past the new `LOCK_WAIT` (5 s) refuses them
  with `Unavailable`. `rustix` must offer `flock`, which it does not on Solaris.
- A `Delete` carrying `if-match` is now refused instead of ignoring it.
  Prepared only; do not publish.

## 0.4.0 (unreleased)

- Move to `ikigai-core` 0.3.0 and `ikigai-conformance` 0.14.0: held content is
  scoped to whoever delivered it (ledger #2965). **Minor version**: the public API
  speaks core 0.3 types, so a host moves with core. The endpoint makes no
  `ContentStore::put` call of its own: a `Sink` reads held content under the
  caller's capability, so another principal's id is `NotFound`.
- Test-only: `ikigai-web`, `ikigai-json`, `ikigai-engine`, `ikigai-fn` and
  `ikigai-sparql` have no core 0.3 release yet, so their tests reach this crate
  through a bridge from a core 0.2 kernel. A library build has core 0.3 alone.
  Prepared only; do not publish.

## 0.3.0 (unreleased)

- Add the opt-in directory `text/uri-list` face (ledger #2608), declared in the
  endpoint and Source action descriptions. Default bare names, raw listings,
  filtering and listing caching policy are unchanged. Chosen over `names=iri`
  because `as` already selects representations, and over changing the default
  because existing callers and listing tests depend on bare names.
- File URI paths now decode canonical UTF-8 percent escapes. **Minor version**:
  special-character paths must use the canonical URI spelling above, on every
  verb. Previously escapes were literal disk-name characters, so a file named
  `a%20b` now needs `urn:file:a%2520b`; a raw Unicode spelling such as
  `urn:file:café.rq` now needs `urn:file:caf%C3%A9.rq`. This avoids aliases that
  would invalidate file cache identity. Ordinary paths are unchanged.
- Engine/map and SPARQL regression coverage runs two saved queries through the
  actual pipeline. New dependencies are Unix-only test dependencies. Prepared
  only; do not publish.

## 0.2.4 (unreleased)

- File Sources now use `mime_guess`'s extension table, with explicit ikigai and
  RDF overrides. GeoJSON is `application/geo+json`, so `urn:json:query` can read
  `.geojson` files directly. XML, RSS, OPML, RDF/XML, XSL, SPARQL queries, SVG,
  CSV and other recognized extensions now carry specific media types.
  Callers that matched `application/octet-stream` or `text/plain` for these
  extensions now see the specific type. Unknown-extension and extensionless
  files keep their existing UTF-8/binary fallback and charset behavior.
- Add `mime_guess` 2 as a runtime dependency (without reverse mappings), and
  `ikigai-json` 0.3.1 as a Unix-only test dependency for the kernel query regression.
  Patch release prepared; not published.

## 0.2.3

- **The `Sink` action declares `content` read as a body** (ledger #2469, after
  core's #2402): an attached body streams to disk instead of the kernel
  collecting it first, so a piped write is no longer refused past the run's byte
  budget. **This moves the Sink's contract IRI**
  (`urn:ikigai:contract:file:sink:b3:…`): the digest now includes the set of
  inputs read as a body. Anything that pinned or cached the 0.2.2 Sink contract
  IRI sees a new one; the `Source`, `Exists` and `Delete` contracts are unchanged.
  Inline content, a `b3:` content id and an attached body write identical files.
- The `wasm32` `localStorage` Sink now reads `content` with `content_body` and
  collects it under the run's byte budget, which the kernel used to do for it, so
  both backends keep the one contract. It therefore also accepts content by
  reference or content id.
- `ikigai-core` pin raised to `0.2.3`, the first release with
  `ArgSpec::reads_body`. No other dependency moves.
- **A per-root write ceiling** (ledger #2493): `FileEndpoint::max_write` and
  `DEFAULT_MAX_WRITE` (64 MiB), so a streamed write, which the run's byte budget
  no longer bounds, cannot fill the disk. See "Bodies" above. A write past it is
  refused with `OverBudget`; a host whose roots took larger writes through the
  old memory budget raises the ceiling.
- A file `Source` body states a strong validator, the content id of its bytes,
  hashed once per file version and remembered (ledger #2474); `VALIDATOR_SETTLE`,
  how old a file's last change must be before it states one. See "Bodies" above.
  Additive.

## 0.2.2

- `FileSpill`, the file-backed spill facility for `urn:stream:spill` (ledger
  #2241, part of the streams arc #2228), and `SPILL_PREFIX`, the prefix of its
  files' names. Unix only; see "Spilling" above. Additive.
- `ikigai-core` pin raised to `0.2.1`, the true minimum: `Spill`,
  `ContentHasher` and `Kernel::with_spill` are new there.

## 0.2.1

- Bodies on the native backend (ledger #2245, part of the streams arc #2228):
  `Source` answers a seekable `Replay` backed by the file that refuses torn bytes
  with `Conflict`; `Sink` streams `content` through the staging file, decoding
  UTF-8 and base64 incrementally, and now also accepts content by reference or
  content id. See "Bodies" above. Additive: no public API changes.
- A kernel caller of the bytes API now reads a file past 16 MiB when its run's
  byte budget covers it (the kernel collects the body); `invoke` itself keeps the
  16 MiB bound.
- `Source` and `Sink` state their failure classes.

## 0.2.0 (2026-10-26)

- Move to `ikigai-core` 0.2.0, the streams release (ledger #2261). This is a
  breaking dependency upgrade because core types appear in the public API; the
  previous `0.1` caret excluded 0.2.0 under 0.x version rules.
- Upgrade `ikigai-conformance` to 0.11.0, including its default DATATYPES and
  FAILURES checks on both mounts, with no opt-outs.

## 0.1.9 (2026-10-11)

**Version call: 0.1.9 (a patch), like 0.1.8.** No public API changes, and the one
behavior change narrows what the jail serves, so it should reach every consumer through
its existing `0.1` caret.

- **A name with another meaning on Windows is refused on every platform** (ledger
  #1319): a path segment containing `\` or `:`, ending in `.` or a space, or whose stem is
  a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`,
  `CONIN$`, `CONOUT$`, any case, any extension: `aux.c`, `nul.txt`) is now
  `InvalidArgument` on `path`, before the capability. These are legal file names on
  Unix and were served there; nothing escaped on any platform (Windows refuses every
  request, and Unix opens one name at a time from a handle), but a Windows backend would
  have had to remember the rule. A `windows-latest` CI job now builds the crate for
  Windows and observes the `Path::join` premise there.
- **A `-path` deny survives attenuation and a transport clamp**, through ikigai-core
  0.1.86 (ledger #858); the floor is now `ikigai-core` 0.1.89.
- Conformance: `ikigai-conformance` 0.6 (dev-dependency), both spaces declared
  host-named.

## 0.1.8 (2026-10-07)

**Version call: 0.1.8 (a patch), not 0.2.0.** No public API changes (the same
`space`, `cacheable_space`, `FileEndpoint`, `FILE_TEMPLATE`), and these are security
fixes that should reach every consumer through its existing `0.1` caret; a 0.2.0
would leave each one on the vulnerable 0.1.7 until it moved its pin. But the
behavior changes, and a host that leaned on the old behavior will see refusals
where it saw answers:

- **Symbolic links are refused** anywhere in a request path (they were followed
  when they stayed inside the jail). Closes the dangling-link write out of the
  jail, the in-jail link around a deny, and the allowlisted subtree written outside
  itself through a link.
- **Non-canonical spellings are refused** (`./x`, `a//b`, `dir/`, and case or
  normalization variants on folding volumes), so no alias of a file can serve a
  stale cached read or existence answer after a write through another spelling.
- **A root that cannot be opened fails closed** (containment was skipped), and the
  endpoint no longer creates a missing root.
- **Reads use checked file handles; writes publish through checked directory
  handles**, so a directory swapped for a link cannot redirect the operation.
  Sink checks the existing leaf's inode both before staging and before publication.
- **Rule specificity is path depth**, not the scope string's length, so
  `/ws/secret/` and `/ws/secret` are one directory and a deny wins the tie.
- **Scopes match under the root's canonical spelling** as well as the mounted one
  (part of ledger #230).
- **`as` other than `application/octet-stream` is refused** on `Source` (any value
  used to relabel the bytes, CRLF included).
- **A missing file is `NotFound`** (was a generic `Endpoint` error), errors no
  longer carry host paths, and `Exists` reports a failed check instead of `false`.
- Windows refuses every request (it ran the path-checking jail these fixes replace).

## Accessibility

What this crate writes that people read (its refusals, acknowledgements and directory listings),
the rules it follows and its known limitations are in [ACCESSIBILITY.md](ACCESSIBILITY.md).
Report a barrier with an issue labeled `accessibility`.

## License

MIT OR Apache-2.0
