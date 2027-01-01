//! **A directory's listing** (ledger #2524): `source urn:file:<dir>` answers the newline
//! list of the directory's child names, so a folder of files is a set resource a map (`..`)
//! walks, and a file added to it is in the next listing with no edit to whatever maps it.
//! The jail's rules hold for the listing as for a read: a link is never listed nor followed,
//! a name the jail would refuse to serve is not listed, and a child the capability does not
//! grant `read` on is not named.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use futures::executor::block_on;
use ikigai_core::{
    ArgRef, AsyncFnEndpoint, Bindings, Capability, Endpoint, EndpointSpace, Error, Exact,
    Invocation, Iri, Kernel, ReprType, Representation, Request, UriTemplate, Verb,
};
use ikigai_core_for_old_modules as old;
use ikigai_fs::FileEndpoint;

mod old_core;

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "ikigai-fs-listing-{}-{name}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        Root(dir)
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn source(
    endpoint: &FileEndpoint,
    rel: &str,
    cap: &Capability,
) -> Result<(ReprType, String), Error> {
    source_face(endpoint, rel, cap, None)
}

fn source_face(
    endpoint: &FileEndpoint,
    rel: &str,
    cap: &Capability,
    face: Option<&str>,
) -> Result<(ReprType, String), Error> {
    let mut request = Request::new(Verb::Source, Iri::parse(format!("urn:file:{rel}")).unwrap());
    if let Some(face) = face {
        request = request.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
    }
    let mut bindings = Bindings::new();
    bindings.insert("path", rel);
    let inv = Invocation::detached(&request, &bindings, cap);
    let buffered = block_on(endpoint.invoke(&inv))?;
    // The body path answers the same listing.
    let body = block_on(endpoint.invoke_body(&inv))?;
    assert_eq!(body.repr_type, buffered.repr_type);
    let collected = block_on(body.collect(usize::MAX))?;
    assert_eq!(collected.bytes, buffered.bytes);
    Ok((
        buffered.repr_type,
        String::from_utf8(buffered.bytes).unwrap(),
    ))
}

fn listing(endpoint: &FileEndpoint, rel: &str) -> String {
    source(endpoint, rel, &Capability::root()).unwrap().1
}

#[test]
fn a_directory_sources_as_the_newline_list_of_its_child_names() {
    let root = Root::new("names");
    root.write("searches/caching.rq", b"SELECT 1");
    root.write("searches/actors.rq", b"SELECT 2");
    root.write("searches/nested/deep.rq", b"SELECT 3");
    let endpoint = FileEndpoint::new(&root.0);
    let (repr_type, text) = source(&endpoint, "searches", &Capability::root()).unwrap();
    assert_eq!(
        repr_type,
        ReprType::new("text/plain").with_param("charset", "utf-8")
    );
    // Sorted, one name per line, no trailing newline (a map splits on `\n`, so a trailing
    // one would be an empty item). A subdirectory is a child too: its listing is a resource.
    assert_eq!(text, "actors.rq\ncaching.rq\nnested");
    assert_eq!(listing(&endpoint, "searches/nested"), "deep.rq");
}

#[test]
fn an_empty_directory_lists_nothing() {
    let root = Root::new("empty");
    std::fs::create_dir(root.0.join("searches")).unwrap();
    let ep = FileEndpoint::new(&root.0);
    assert_eq!(listing(&ep, "searches"), "");
    assert_eq!(
        source_face(&ep, "searches", &Capability::root(), Some("text/uri-list"))
            .unwrap()
            .1,
        ""
    );
}

#[test]
fn a_file_added_or_removed_is_in_the_next_listing_even_on_a_cacheable_mount() {
    let root = Root::new("live");
    root.write("searches/a.rq", b"a");
    let space = ikigai_fs::cacheable_space(&root.0);
    let kernel = Kernel::new(Arc::new(space));
    let cap = Capability::root();
    let list = || {
        let request = Request::new(Verb::Source, Iri::parse("urn:file:searches").unwrap());
        String::from_utf8(block_on(kernel.issue(request, &cap)).unwrap().bytes).unwrap()
    };
    assert_eq!(list(), "a.rq");
    // Added out of band (no watcher here): the next listing names it.
    root.write("searches/b.rq", b"b");
    assert_eq!(list(), "a.rq\nb.rq");
    // Added through the kernel: its Sink cuts only `urn:file:searches/c.rq`.
    let sink = Request::new(Verb::Sink, Iri::parse("urn:file:searches/c.rq").unwrap())
        .with_arg("content", ArgRef::Inline(b"c".to_vec()));
    block_on(kernel.issue(sink, &cap)).unwrap();
    assert_eq!(list(), "a.rq\nb.rq\nc.rq");
    std::fs::remove_file(root.0.join("searches/a.rq")).unwrap();
    assert_eq!(list(), "b.rq\nc.rq");
}

#[test]
fn links_and_names_the_jail_refuses_are_not_listed() {
    let root = Root::new("jail");
    let outside = Root::new("outside");
    outside.write("secret.txt", b"secret");
    root.write("searches/kept.rq", b"kept");
    let dir = root.0.join("searches");
    std::os::unix::fs::symlink(outside.0.join("secret.txt"), dir.join("leaf-link")).unwrap();
    std::os::unix::fs::symlink(&outside.0, dir.join("dir-link")).unwrap();
    // Each a legal name on Unix that the jail refuses to serve.
    for name in ["CON", "aux.c", "trailing.", "a:b", "back\\slash"] {
        std::fs::write(dir.join(name), b"x").unwrap();
    }
    // A Sink's staging name (one a killed process can leave behind) is not a file of the set.
    std::fs::write(
        dir.join(".ikigai-fs-0123456789abcdef0123456789abcdef.tmp"),
        b"x",
    )
    .unwrap();
    assert_eq!(listing(&FileEndpoint::new(&root.0), "searches"), "kept.rq");
    assert_eq!(
        source_face(
            &FileEndpoint::new(&root.0),
            "searches",
            &Capability::root(),
            Some("text/uri-list")
        )
        .unwrap()
        .1,
        "urn:file:searches/kept.rq"
    );
}

#[test]
fn a_linked_or_misspelled_directory_is_refused_as_a_read_is() {
    let root = Root::new("refused");
    let outside = Root::new("refused-outside");
    outside.write("x.rq", b"x");
    std::os::unix::fs::symlink(&outside.0, root.0.join("linked")).unwrap();
    root.write("searches/a.rq", b"a");
    let endpoint = FileEndpoint::new(&root.0);
    let all = Capability::root();
    for rel in [
        ".",
        "./",
        "/",
        "linked",
        "searches/",
        "./searches",
        "searches//",
        "../x",
    ] {
        let err = source(&endpoint, rel, &all).unwrap_err();
        assert!(
            matches!(err, Error::InvalidArgument { .. }),
            "{rel}: {err:?}"
        );
    }
    assert!(matches!(
        source(&endpoint, "missing", &all),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn the_listing_is_a_read_of_the_directory_and_names_only_children_the_capability_grants() {
    let root = Root::new("acl");
    root.write("searches/public.rq", b"p");
    root.write("searches/secret.rq", b"s");
    root.write("searches/hidden/x.rq", b"x");
    let endpoint = FileEndpoint::new(&root.0);
    let base = root.0.display().to_string();
    let read = |path: &str| format!("urn:cap:fs:read:{path}");
    let granted = Capability::scoped([
        read(&format!("{base}/searches")),
        read(&format!("-{base}/searches/secret.rq")),
        read(&format!("-{base}/searches/hidden")),
    ]);
    assert_eq!(
        source(&endpoint, "searches", &granted).unwrap().1,
        "public.rq"
    );
    // A read granted only on a child is no grant on the directory's listing.
    let child_only = Capability::scoped([read(&format!("{base}/searches/public.rq"))]);
    assert!(matches!(
        source(&endpoint, "searches", &child_only),
        Err(Error::Denied(_))
    ));
    // A write grant is no read.
    let write_only = Capability::scoped([format!("urn:cap:fs:write:{base}")]);
    assert!(matches!(
        source(&endpoint, "searches", &write_only),
        Err(Error::Denied(_))
    ));
}

#[test]
fn a_directory_still_is_not_a_file_to_delete_or_sink() {
    let root = Root::new("verbs");
    root.write("searches/a.rq", b"a");
    let endpoint = FileEndpoint::new(&root.0);
    let all = Capability::root();
    for (verb, args) in [
        (Verb::Delete, vec![]),
        (Verb::Sink, vec![("content", b"x".as_slice())]),
    ] {
        let mut request = Request::new(verb, Iri::parse("urn:file:searches").unwrap());
        for (name, value) in &args {
            request = request.with_arg(*name, ArgRef::Inline(value.to_vec()));
        }
        let mut bindings = Bindings::new();
        bindings.insert("path", "searches");
        let inv = Invocation::detached(&request, &bindings, &all);
        let err = block_on(endpoint.invoke(&inv)).unwrap_err();
        assert!(
            matches!(err, Error::InvalidArgument { .. }),
            "{verb:?}: {err:?}"
        );
    }
    assert!(Path::new(&root.0.join("searches/a.rq")).is_file());
}

/// `ikigai-engine`, `ikigai-sparql` and `ikigai-fn` on core 0.2, in their own kernel (see
/// `old_core`). When all three have core 0.4 releases (wave 4 is the engine's), bind the file
/// module beside them in one kernel again.
fn saved_search_engine(root: &Root) -> ikigai_engine::Engine {
    let space =
        ikigai_sparql::space().bind(old::Exact::new("urn:iki:fn:compose"), ikigai_fn::compose());
    ikigai_engine::Engine::new(Arc::new(old::Kernel::with_meta_renderer(
        Arc::new(old_core::bind_file(space, &root.0)),
        Arc::new(JsonRenderer),
    )))
}

fn output(engine: &ikigai_engine::Engine, line: &str) -> Result<String, String> {
    match engine.eval(line) {
        ikigai_engine::Action::Output(entry) => entry.result,
        _ => panic!("expected output"),
    }
}

#[test]
fn a_uri_listing_map_runs_both_saved_searches() {
    let root = Root::new("saved-searches");
    root.write("searches/caching.rq", b"SELECT (1 AS ?answer) WHERE {}");
    root.write("searches/rss.rq", b"SELECT (2 AS ?answer) WHERE {}");
    let engine = saved_search_engine(&root);
    let bare = output(
        &engine,
        "source urn:file:searches .. ( urn:iki:fn:compose | urn:sparql:select as=text/csv )",
    )
    .unwrap_err();
    assert!(bare.contains("not an IRI"), "{bare}");
    let answer = output(
        &engine,
        "source urn:file:searches as=text/uri-list .. ( urn:iki:fn:compose | urn:sparql:select as=text/csv )",
    ).unwrap();
    assert_eq!(answer.replace("\r\n", "\n"), "answer\n1\n\nanswer\n2\n");
    assert_eq!(engine.last_fan_out().unwrap().nominal, 2);
}

struct JsonRenderer;
impl old::MetaRenderer for JsonRenderer {
    fn render(
        &self,
        description: &old::Description,
        _: &old::ReprType,
    ) -> old::Result<old::Representation> {
        Ok(old::Representation::new(
            old::ReprType::new("application/json"),
            serde_json::to_vec(description).unwrap(),
        ))
    }
}

#[test]
fn uri_members_encode_each_utf8_path_and_round_trip_through_the_kernel() {
    let root = Root::new("escaped");
    for name in [
        "two words.rq",
        "café.rq",
        "100%.rq",
        "hash#query?.rq",
        "line\nbreak.rq",
    ] {
        root.write(&format!("saved searches/{name}"), name.as_bytes());
    }
    root.write("saved searches/nested/file.rq", b"nested");
    let ep = FileEndpoint::new(&root.0);
    let (repr, text) = source_face(
        &ep,
        "saved%20searches",
        &Capability::root(),
        Some("text/uri-list"),
    )
    .unwrap();
    assert_eq!(repr, ReprType::new("text/uri-list"));
    assert_eq!(
        text,
        [
            "urn:file:saved%20searches/100%25.rq",
            "urn:file:saved%20searches/caf%C3%A9.rq",
            "urn:file:saved%20searches/hash%23query%3F.rq",
            "urn:file:saved%20searches/line%0Abreak.rq",
            "urn:file:saved%20searches/nested",
            "urn:file:saved%20searches/two%20words.rq",
        ]
        .join("\n")
    );
    let kernel = Kernel::new(Arc::new(ikigai_fs::space(&root.0)));
    for uri in text.lines() {
        let answer = block_on(kernel.issue(
            Request::new(Verb::Source, Iri::parse(uri).unwrap()),
            &Capability::root(),
        ))
        .unwrap();
        assert!(!answer.bytes.is_empty(), "{uri}");
    }
    assert_eq!(
        listing(&ep, "saved%20searches"),
        "100%.rq\ncafé.rq\nhash#query?.rq\nline\nbreak.rq\nnested\ntwo words.rq"
    );
    assert_eq!(
        source_face(
            &ep,
            "saved%20searches",
            &Capability::root(),
            Some("application/octet-stream")
        )
        .unwrap()
        .1,
        listing(&ep, "saved%20searches")
    );
}

#[test]
fn a_missing_uri_listing_is_not_found() {
    let root = Root::new("missing-uri-listing");
    let ep = FileEndpoint::new(&root.0);
    let cap = Capability::scoped([format!("urn:cap:fs:read:{}", root.0.display())]);
    let request = uri_listing_request("urn:file:missing");
    let mut bindings = Bindings::new();
    bindings.insert("path", "missing");
    let inv = Invocation::detached(&request, &bindings, &cap);
    for result in [
        block_on(ep.invoke(&inv)).map(|_| ()),
        block_on(ep.invoke_body(&inv)).map(|_| ()),
    ] {
        assert!(
            matches!(&result, Err(Error::NotFound(detail)) if detail == "`urn:file:missing` does not exist"),
            "{result:?}"
        );
    }
}

#[test]
fn a_cached_fallback_is_cut_when_the_missing_directory_appears() {
    let root = Root::new("missing-listing-thread");
    let directory = "urn:file:missing";
    let fallback = AsyncFnEndpoint::new("listing-fallback", move |inv| {
        Box::pin(async move {
            match inv.issue(uri_listing_request(directory)).await {
                Err(Error::NotFound(_)) => Ok(Representation::new(
                    ReprType::new("text/plain"),
                    b"fallback".to_vec(),
                )
                .cacheable()),
                other => other,
            }
        })
    });
    let kernel = Kernel::new(Arc::new(
        ikigai_fs::space(&root.0).bind(Exact::new("urn:test:listing-fallback"), fallback),
    ));
    let cap = Capability::root();
    let request = Request::new(
        Verb::Source,
        Iri::parse("urn:test:listing-fallback").unwrap(),
    );
    let read = || block_on(kernel.issue(request.clone(), &cap)).unwrap().bytes;

    assert_eq!(read(), b"fallback");
    assert!(kernel.is_cached(&request, &cap));

    let child = "urn:file:missing/child.txt";
    let sink = Request::new(Verb::Sink, Iri::parse(child).unwrap())
        .with_arg("content", ArgRef::Inline(b"new".to_vec()));
    block_on(kernel.issue(sink, &cap)).unwrap();
    // Sink auto-cuts only the child. A watcher observing the new directory cuts its name.
    assert!(kernel.is_cached(&request, &cap));
    kernel.cut(directory);
    assert!(!kernel.is_cached(&request, &cap));
    assert_eq!(read(), child.as_bytes());
}

fn uri_listing_request(uri: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(uri).unwrap())
        .with_arg("as", ArgRef::Inline(b"text/uri-list".to_vec()))
}

#[test]
fn uri_face_is_directory_only_and_declared_on_the_source_contract() {
    let root = Root::new("uri-contract");
    root.write("file.rq", b"SELECT 1");
    let ep = FileEndpoint::new(&root.0);
    let err = source_face(&ep, "file.rq", &Capability::root(), Some("text/uri-list")).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidArgument { name, detail }
            if name == "as"
                && detail.contains("`urn:file:file.rq` is not a directory")
                && detail.contains("Use text/uri-list only for directories.")
                && !detail.contains(&*root.0.to_string_lossy())),
        "{err:?}"
    );
    let description = ep.describe();
    description.validate().unwrap();
    let action = description
        .action_specs()
        .into_iter()
        .find(|a| a.verb == Verb::Source)
        .unwrap();
    let as_arg = action.inputs.iter().find(|a| a.name == "as").unwrap();
    assert!(as_arg.one_of.contains(&"text/uri-list".to_string()));
    assert!(action.outputs.iter().any(|o| o == "text/uri-list"));
}

#[test]
fn encoded_paths_cannot_bypass_canonical_spelling_or_the_acl() {
    let root = Root::new("encoded-jail");
    root.write("searches/two words.rq", b"private");
    let ep = FileEndpoint::new(&root.0);
    let cap = Capability::scoped([
        format!("urn:cap:fs:read:{}", root.0.display()),
        format!(
            "urn:cap:fs:read:-{}/searches/two words.rq",
            root.0.display()
        ),
    ]);
    assert_eq!(
        source_face(&ep, "searches", &cap, Some("text/uri-list"))
            .unwrap()
            .1,
        ""
    );
    assert!(matches!(
        source(&ep, "searches/two%20words.rq", &cap),
        Err(Error::Denied(_))
    ));
    for path in [
        "searches%2Ftwo%20words.rq",
        "searches/%2E%2E/secret",
        "searches/two%20words%2erq",
        "searches/%FF",
        "searches/%00",
    ] {
        assert!(
            matches!(
                source(&ep, path, &Capability::root()),
                Err(Error::InvalidArgument { .. })
            ),
            "{path}"
        );
    }
}

#[test]
fn uri_listings_stay_live_and_encoded_file_writes_cut_their_cache_thread() {
    let root = Root::new("uri-cache");
    root.write("searches/two words.rq", b"old");
    let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root.0)));
    let cap = Capability::root();
    let read = |uri: &str, face: Option<&str>| {
        let mut request = Request::new(Verb::Source, Iri::parse(uri).unwrap());
        if let Some(face) = face {
            request = request.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
        }
        block_on(kernel.issue(request, &cap)).unwrap().bytes
    };
    let uri = "urn:file:searches/two%20words.rq";
    assert_eq!(read(uri, None), b"old");
    root.write("searches/two words.rq", b"external");
    assert!(
        matches!(
            block_on(kernel.issue(Request::new(Verb::Source, Iri::parse(uri).unwrap()), &cap)),
            Err(Error::Conflict(_))
        ),
        "cached bodies still refuse external changes"
    );
    let sink = Request::new(Verb::Sink, Iri::parse(uri).unwrap())
        .with_arg("content", ArgRef::Inline(b"new".to_vec()));
    block_on(kernel.issue(sink, &cap)).unwrap();
    assert_eq!(read(uri, None), b"new");
    assert_eq!(
        read("urn:file:searches", Some("text/uri-list")),
        uri.as_bytes()
    );
    root.write("searches/café.rq", b"added");
    assert_eq!(
        read("urn:file:searches", Some("text/uri-list")),
        b"urn:file:searches/caf%C3%A9.rq\nurn:file:searches/two%20words.rq"
    );
    let exists = Request::new(Verb::Exists, Iri::parse(uri).unwrap());
    assert_eq!(
        block_on(kernel.issue(exists.clone(), &cap)).unwrap().bytes,
        b"true"
    );
    block_on(kernel.issue(Request::new(Verb::Delete, Iri::parse(uri).unwrap()), &cap)).unwrap();
    assert_eq!(
        block_on(kernel.issue(exists, &cap)).unwrap().bytes,
        b"false"
    );
    assert_eq!(
        read("urn:file:searches", Some("text/uri-list")),
        b"urn:file:searches/caf%C3%A9.rq"
    );
}

#[test]
fn the_jail_root_lists_through_the_kernel_with_canonical_child_uris() {
    let root = Root::new("root-listing");
    root.write("two words.rq", b"query");
    root.write("nested/file.rq", b"nested");
    let kernel = Kernel::new(Arc::new(ikigai_fs::space(&root.0)));
    for (face, expected) in [
        (None, "nested\ntwo words.rq"),
        (
            Some("text/uri-list"),
            "urn:file:nested\nurn:file:two%20words.rq",
        ),
    ] {
        let mut request = Request::new(Verb::Source, Iri::parse("urn:file:").unwrap());
        if let Some(face) = face {
            request = request.with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
        }
        let answer = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(answer.bytes, expected.as_bytes());
    }
}

#[test]
fn a_missing_jail_root_and_a_missing_file_are_not_found() {
    let root = Root::new("missing-root");
    let absent = root.0.join("absent");
    for endpoint in [FileEndpoint::new(&root.0), FileEndpoint::new(&absent)] {
        let err = source(&endpoint, "override.txt", &Capability::root()).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err:?}");
        assert!(!err.to_string().contains(&root.0.display().to_string()));
    }
    assert!(!absent.exists());
    root.write("file", b"not a directory");
    let err = source(
        &FileEndpoint::new(root.0.join("file")),
        "override.txt",
        &Capability::root(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Endpoint(_)), "{err:?}");
}

#[test]
fn hosts_can_encode_the_same_escaped_paths_the_endpoint_lists() {
    let root = Root::new("public-encoder");
    root.write("queries/two words café.rq", b"query");
    let encoded = ikigai_fs::encode_file_path("queries/two words café.rq");
    assert_eq!(encoded, "queries/two%20words%20caf%C3%A9.rq");
    let endpoint = FileEndpoint::new(&root.0);
    assert_eq!(
        source(&endpoint, &encoded, &Capability::root()).unwrap().1,
        "query"
    );
    assert_eq!(
        source_face(
            &endpoint,
            "queries",
            &Capability::root(),
            Some("text/uri-list")
        )
        .unwrap()
        .1,
        format!("urn:file:{encoded}")
    );
}

#[test]
fn root_listings_enforce_the_directory_grant_and_filter_children() {
    let root = Root::new("root-acl");
    root.write("public.txt", b"public");
    root.write("secret.txt", b"secret");
    std::os::unix::fs::symlink(root.0.join("secret.txt"), root.0.join("link")).unwrap();
    let endpoint = FileEndpoint::new(&root.0);
    let granted = Capability::scoped([
        format!("urn:cap:fs:read:{}", root.0.display()),
        format!("urn:cap:fs:read:-{}/secret.txt", root.0.display()),
    ]);
    assert_eq!(source(&endpoint, "", &granted).unwrap().1, "public.txt");
    let child_only =
        Capability::scoped([format!("urn:cap:fs:read:{}/public.txt", root.0.display())]);
    assert!(matches!(
        source(&endpoint, "", &child_only),
        Err(Error::Denied(_))
    ));
    for verb in [Verb::Sink, Verb::Delete] {
        let request = Request::new(verb, Iri::parse("urn:file:").unwrap())
            .with_arg("content", ArgRef::Inline(b"replacement".to_vec()));
        let mut bindings = Bindings::new();
        bindings.insert("path", "");
        let cap = Capability::root();
        let inv = Invocation::detached(&request, &bindings, &cap);
        assert!(matches!(
            block_on(endpoint.invoke(&inv)),
            Err(Error::InvalidArgument { .. })
        ));
    }
    assert_eq!(std::fs::read(root.0.join("public.txt")).unwrap(), b"public");
}

#[test]
fn alternate_mount_listing_uses_its_request_prefix() {
    let root = Root::new("alternate-prefix");
    root.write("dir/space name.txt", b"hello");
    let endpoint = FileEndpoint::new(&root.0);
    let request = Request::new(Verb::Source, Iri::parse("urn:other:dir").unwrap())
        .with_arg("as", ArgRef::Inline(b"text/uri-list".to_vec()));
    let mut bindings = Bindings::new();
    bindings.insert("path", "dir");
    let cap = Capability::root();
    let result =
        block_on(endpoint.invoke(&Invocation::detached(&request, &bindings, &cap))).unwrap();
    assert_eq!(result.bytes, b"urn:other:dir/space%20name.txt");
}

#[test]
fn encoded_scope_can_name_a_space_without_changing_literal_percent_scopes() {
    let root = Root::new("encoded-scope");
    root.write("space name.txt", b"space");
    root.write("space%20name.txt", b"percent");
    let endpoint = FileEndpoint::new(&root.0);
    let encoded = Capability::scoped(["urn:cap:fs:read::encoded:space%20name.txt"]);
    assert_eq!(
        source(&endpoint, "space%20name.txt", &encoded).unwrap().1,
        "space"
    );
    assert!(source(&endpoint, "space%2520name.txt", &encoded).is_err());
    let legacy = Capability::scoped(["urn:cap:fs:read:space%20name.txt"]);
    assert_eq!(
        source(&endpoint, "space%2520name.txt", &legacy).unwrap().1,
        "percent"
    );
    assert!(source(&endpoint, "space%20name.txt", &legacy).is_err());
}

#[test]
fn read_only_mount_refuses_mutations_and_describes_only_reads() {
    let root = Root::new("read-only");
    root.write("file.txt", b"original");
    let ep = FileEndpoint::new(&root.0).read_only();
    assert_eq!(
        source(&ep, "file.txt", &Capability::root()).unwrap().1,
        "original"
    );
    for verb in [Verb::Sink, Verb::Delete] {
        let request = Request::new(verb, Iri::parse("urn:file:file.txt").unwrap())
            .with_arg("content", ArgRef::Inline(b"changed".to_vec()));
        let mut bindings = Bindings::new();
        bindings.insert("path", "file.txt");
        let cap = Capability::root();
        assert!(matches!(
            block_on(ep.invoke(&Invocation::detached(&request, &bindings, &cap))),
            Err(Error::Denied(_))
        ));
    }
    assert_eq!(std::fs::read(root.0.join("file.txt")).unwrap(), b"original");
    let description = ep.describe();
    assert!(!description.verbs.contains(&Verb::Sink));
    assert!(!description.verbs.contains(&Verb::Delete));
    assert!(description
        .actions
        .iter()
        .all(|a| !matches!(a.verb, Verb::Sink | Verb::Delete)));
}

#[test]
fn encoded_deny_takes_precedence_and_malformed_encoding_grants_nothing() {
    let root = Root::new("encoded-deny");
    root.write("space name.txt", b"secret");
    let ep = FileEndpoint::new(&root.0);
    let cap = Capability::scoped([
        "urn:cap:fs:read:.",
        "urn:cap:fs:read:-:encoded:space%20name.txt",
    ]);
    assert!(matches!(
        source(&ep, "space%20name.txt", &cap),
        Err(Error::Denied(_))
    ));
    let bad = Capability::scoped(["urn:cap:fs:read::encoded:space%2Gname.txt"]);
    assert!(matches!(
        source(&ep, "space%20name.txt", &bad),
        Err(Error::Denied(_))
    ));
}

#[test]
fn a_malformed_encoded_deny_refuses_everything_it_could_have_named() {
    let root = Root::new("malformed-deny");
    root.write("space name.txt", b"secret");
    root.write("other.txt", b"other");
    let ep = FileEndpoint::new(&root.0);
    for deny in [
        "urn:cap:fs:read:-:encoded:space%2Gname.txt",
        "urn:cap:fs:read:-:encoded:space%FFname.txt",
        "urn:cap:fs:read:-:encoded:space%2",
    ] {
        let cap = Capability::scoped(["urn:cap:fs:read:.", deny]);
        for path in ["space%20name.txt", "other.txt"] {
            assert!(
                matches!(source(&ep, path, &cap), Err(Error::Denied(_))),
                "{deny} served {path}"
            );
        }
    }
    // A malformed deny of another action leaves reads as they were.
    let cap = Capability::scoped(["urn:cap:fs:read:.", "urn:cap:fs:write:-:encoded:a%2G"]);
    assert_eq!(source(&ep, "other.txt", &cap).unwrap().1, "other");
}

#[test]
fn a_root_uri_listing_needs_a_name_its_children_can_follow() {
    let root = Root::new("root-prefix");
    root.write("a b.txt", b"x");
    let endpoint = FileEndpoint::new(&root.0);
    let list = |target: &str| {
        let request = Request::new(Verb::Source, Iri::parse(target).unwrap())
            .with_arg("as", ArgRef::Inline(b"text/uri-list".to_vec()));
        let mut bindings = Bindings::new();
        bindings.insert("path", "");
        let cap = Capability::root();
        block_on(endpoint.invoke(&Invocation::detached(&request, &bindings, &cap)))
            .map(|answer| String::from_utf8(answer.bytes).unwrap())
    };
    assert_eq!(list("urn:notes:file:").unwrap(), "urn:notes:file:a%20b.txt");
    assert_eq!(list("urn:notes/").unwrap(), "urn:notes/a%20b.txt");
    assert!(list("urn:notes").is_err());
}

#[test]
fn alternate_mount_uris_round_trip_and_enforce_scopes_through_kernel() {
    let root = Root::new("alternate-kernel");
    root.write("dir/space name.txt", b"hello");
    root.write("dir/hidden.txt", b"hidden");
    let space = EndpointSpace::new().bind(
        UriTemplate::parse("urn:other:{path}").unwrap(),
        FileEndpoint::new(&root.0),
    );
    let kernel = Kernel::new(Arc::new(space));
    let cap = Capability::scoped(["urn:cap:fs:read:dir", "urn:cap:fs:read:-dir/hidden.txt"]);
    let list = Request::new(Verb::Source, Iri::parse("urn:other:dir").unwrap())
        .with_arg("as", ArgRef::Inline(b"text/uri-list".to_vec()));
    let result = block_on(kernel.issue(list, &cap)).unwrap();
    assert_eq!(result.bytes, b"urn:other:dir/space%20name.txt");
    let read = Request::new(
        Verb::Source,
        Iri::parse(String::from_utf8(result.bytes).unwrap()).unwrap(),
    );
    assert_eq!(block_on(kernel.issue(read, &cap)).unwrap().bytes, b"hello");
    let denied = Request::new(
        Verb::Source,
        Iri::parse("urn:other:dir/hidden.txt").unwrap(),
    );
    assert!(block_on(kernel.issue(denied, &cap)).is_err());
    let encoded = Capability::scoped(["urn:cap:fs:read::encoded:dir/space%20name.txt"]);
    let read = Request::new(
        Verb::Source,
        Iri::parse("urn:other:dir/space%20name.txt").unwrap(),
    );
    assert_eq!(
        block_on(kernel.issue(read, &encoded)).unwrap().bytes,
        b"hello"
    );
}

#[test]
fn uri_listing_refuses_a_binding_that_is_not_a_target_suffix() {
    let root = Root::new("suffix");
    root.write("dir/file.txt", b"content");
    let endpoint = FileEndpoint::new(&root.0);
    let request = Request::new(Verb::Source, Iri::parse("urn:other:dir:extra").unwrap())
        .with_arg("as", ArgRef::Inline(b"text/uri-list".to_vec()));
    let mut bindings = Bindings::new();
    bindings.insert("path", "dir");
    let cap = Capability::root();
    assert!(block_on(endpoint.invoke(&Invocation::detached(&request, &bindings, &cap))).is_err());
}

#[test]
fn encoded_scope_can_name_literal_percent_and_denies_survive_attenuation() {
    let root = Root::new("encoded-percent");
    root.write("space%20name.txt", b"percent");
    root.write("space name.txt", b"space");
    let endpoint = FileEndpoint::new(&root.0);
    let cap = Capability::scoped(["urn:cap:fs:read::encoded:space%2520name.txt"]);
    assert_eq!(
        source(&endpoint, "space%2520name.txt", &cap).unwrap().1,
        "percent"
    );
    assert!(source(&endpoint, "space%20name.txt", &cap).is_err());
    let owner = Capability::scoped([
        "urn:cap:fs:read:.",
        "urn:cap:fs:read:-:encoded:space%20name.txt",
    ]);
    let delegate = owner.attenuate(["urn:cap:fs:read:."]);
    assert!(source(&endpoint, "space%20name.txt", &delegate).is_err());
}
