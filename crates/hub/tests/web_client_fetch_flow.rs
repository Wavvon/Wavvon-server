//! The hosted web client's source (`WAVVON_WEB_CLIENT`): download once, keep,
//! serve a path, refuse the rest. A local axum server stands in for the archive
//! host, so no internet is needed.

use std::path::Path;

use axum::routing::get;
use axum::Router;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use wavvon_hub::web_client_fetch::resolve_in;

/// Serves `body` at `/c.tgz` and counts the requests it gets.
async fn serve(body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/c.tgz",
        get(move || {
            let body = body.clone();
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                body
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/c.tgz"), hits)
}

fn tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        // Written raw: `set_path` itself refuses `..`, and the point is to
        // hand the hub an archive that does not.
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        tar.append(&h, *data).unwrap();
    }
    let raw = tar.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &raw).unwrap();
    gz.finish().unwrap()
}

fn zipped(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut z, data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn cache() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn read(dir: &Path, f: &str) -> String {
    std::fs::read_to_string(dir.join(f)).unwrap()
}

#[tokio::test]
async fn an_address_is_downloaded_once_and_the_copy_serves_the_next_start() {
    let archive = tgz(&[("index.html", b"<html></html>"), ("app/a.js", b"1")]);
    let (url, hits) = serve(archive).await;
    let c = cache();
    let dir = resolve_in(Some(&url), c.path()).await.unwrap().unwrap();
    assert_eq!(read(&dir, "index.html"), "<html></html>");
    assert_eq!(read(&dir, "app/a.js"), "1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let again = resolve_in(Some(&url), c.path()).await.unwrap().unwrap();
    assert_eq!(again, dir);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the kept copy needs no request"
    );
}

#[tokio::test]
async fn a_changed_address_downloads_the_new_client_and_drops_the_old_copy() {
    let (first, _) = serve(tgz(&[("index.html", b"one")])).await;
    let (second, hits) = serve(tgz(&[("index.html", b"two")])).await;
    let c = cache();
    let a = resolve_in(Some(&first), c.path()).await.unwrap().unwrap();
    let b = resolve_in(Some(&second), c.path()).await.unwrap().unwrap();
    assert_eq!(read(&b, "index.html"), "two");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        !a.exists(),
        "the copy of an address no longer configured goes"
    );
}

#[tokio::test]
async fn a_zip_with_a_single_top_level_directory_works() {
    let (url, _) = serve(zipped(&[("dist/index.html", b"hi")])).await;
    let c = cache();
    let dir = resolve_in(Some(&url), c.path()).await.unwrap().unwrap();
    assert_eq!(read(&dir, "index.html"), "hi");
}

#[tokio::test]
async fn another_scheme_stops_the_start_and_names_what_is_supported() {
    let c = cache();
    let e = resolve_in(Some("ftp://nas/web.tar.gz"), c.path())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("ftp://") && e.contains("https://") && e.contains("path"),
        "{e}"
    );
}

#[tokio::test]
async fn unset_or_empty_hosts_nothing() {
    let c = cache();
    assert!(resolve_in(None, c.path()).await.unwrap().is_none());
    assert!(resolve_in(Some(""), c.path()).await.unwrap().is_none());
}

#[tokio::test]
async fn a_directory_path_is_served_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "x").unwrap();
    let c = cache();
    let got = resolve_in(Some(dir.path().to_str().unwrap()), c.path())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, dir.path());
}

#[tokio::test]
async fn a_tar_gz_path_is_unpacked_on_each_start() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("client.tar.gz");
    std::fs::write(&file, tgz(&[("index.html", b"v1")])).unwrap();
    let c = cache();
    let got = resolve_in(Some(file.to_str().unwrap()), c.path())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read(&got, "index.html"), "v1");

    std::fs::write(&file, tgz(&[("index.html", b"v2")])).unwrap();
    let got = resolve_in(Some(file.to_str().unwrap()), c.path())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read(&got, "index.html"), "v2");
}

#[tokio::test]
async fn a_missing_path_or_a_directory_without_index_html_is_an_error() {
    let c = cache();
    assert!(resolve_in(Some("/nonexistent/wavvon-client"), c.path())
        .await
        .is_err());
    let empty = tempfile::tempdir().unwrap();
    assert!(resolve_in(Some(empty.path().to_str().unwrap()), c.path())
        .await
        .is_err());
}

#[tokio::test]
async fn an_unreachable_address_is_an_error_not_a_fallback() {
    let c = cache();
    assert!(resolve_in(Some("http://127.0.0.1:1/c.tgz"), c.path())
        .await
        .is_err());
}

#[tokio::test]
async fn parent_dir_entries_are_refused() {
    let (url, _) = serve(tgz(&[("index.html", b"x"), ("../evil", b"y")])).await;
    let c = cache();
    let e = resolve_in(Some(&url), c.path()).await.unwrap_err();
    assert!(format!("{e:#}").contains("escapes"), "{e:#}");
    assert!(!c.path().join("evil").exists());
}

#[tokio::test]
async fn an_archive_without_index_html_is_refused() {
    let (url, _) = serve(tgz(&[("readme.txt", b"x")])).await;
    let c = cache();
    assert!(resolve_in(Some(&url), c.path()).await.is_err());
}
