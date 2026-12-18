//! Where the hosted web client comes from: `WAVVON_WEB_CLIENT`.
//!
//! One value, read by one rule. With a scheme (`<scheme>://`) it is a network
//! address: `https://` and `http://` are downloaded once and the copy is kept,
//! so a later start serves it without a request and only a changed value
//! downloads again. Any other scheme is refused. Without a scheme it is a path
//! on this machine: a directory holding `index.html`, or a `.tar.gz` of one,
//! served as it is on each start. Unset or empty means no hosted client.
//!
//! Nothing here falls back: a failed download, a missing path or an archive
//! without `index.html` is an error at start. The result is a directory handed
//! to `WebClientConfig::load`.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use sha2::{Digest, Sha256};

/// Directory (relative to the working dir) holding the downloaded copies, one
/// subdirectory per address, and the unpacked local archive.
pub const CACHE_DIR: &str = "web-client-cache";
const DOWNLOADS: &str = "downloads";
const LOCAL: &str = "local";
const MAX_DOWNLOAD: usize = 200 * 1024 * 1024;
const MAX_UNPACKED: u64 = 600 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(120);

/// Where the served client comes from.
#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    None,
    Path(String),
    Download(String),
}

/// The scheme of `value` when it has one: letters, digits, `+`, `-`, `.` up to
/// `://`. A Windows drive (`C:\...`) and a UNC path (`\\nas\...`) have none.
fn scheme_of(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once("://")?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        Some(scheme)
    } else {
        None
    }
}

/// Apply the one rule to the configured value.
pub fn classify(value: Option<&str>) -> anyhow::Result<Source> {
    let value = match value.map(str::trim) {
        None | Some("") => return Ok(Source::None),
        Some(v) => v,
    };
    match scheme_of(value) {
        None => Ok(Source::Path(value.to_string())),
        Some(s) if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http") => {
            Ok(Source::Download(value.to_string()))
        }
        Some(s) => bail!(
            "WAVVON_WEB_CLIENT '{value}' uses the {s}:// scheme, which is not supported: give an \
             https:// or http:// address to download from, or a path on this machine (a \
             directory with index.html, or a .tar.gz of one; mount a network share and give \
             its path)"
        ),
    }
}

/// The directory to serve for this value, downloading when it is an address
/// that has no copy yet. `None` = no hosted client.
pub async fn resolve(value: Option<&str>) -> anyhow::Result<Option<PathBuf>> {
    resolve_in(value, Path::new(CACHE_DIR)).await
}

pub async fn resolve_in(value: Option<&str>, cache_root: &Path) -> anyhow::Result<Option<PathBuf>> {
    match classify(value)? {
        Source::None => Ok(None),
        Source::Path(p) => from_path(Path::new(&p), cache_root).map(Some),
        Source::Download(url) => ensure(&url, cache_root).await.map(Some),
    }
}

fn from_path(path: &Path, cache_root: &Path) -> anyhow::Result<PathBuf> {
    if path.is_dir() {
        client_root(path).with_context(|| format!("WAVVON_WEB_CLIENT '{}'", path.display()))?;
        return Ok(path.to_path_buf());
    }
    if !path.is_file() {
        bail!(
            "WAVVON_WEB_CLIENT '{}' does not exist (expected a directory with index.html or a \
             .tar.gz of one)",
            path.display()
        );
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("WAVVON_WEB_CLIENT: cannot read '{}'", path.display()))?;
    let dest = cache_root.join(LOCAL);
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest)?;
    unpack(&bytes, &dest)
        .and_then(|()| client_root(&dest))
        .with_context(|| format!("unpacking WAVVON_WEB_CLIENT '{}'", path.display()))
}

/// Make sure the client at `url` is unpacked under `cache_root` and return the
/// directory holding its `index.html`. The copy is keyed by the address: a hit
/// makes no network request, a different address downloads its own copy and
/// drops the ones kept for addresses no longer configured.
pub async fn ensure(url: &str, cache_root: &Path) -> anyhow::Result<PathBuf> {
    let downloads = cache_root.join(DOWNLOADS);
    let key = hex::encode(Sha256::digest(url.as_bytes()));
    let final_dir = downloads.join(&key);
    if final_dir.is_dir() {
        return client_root(&final_dir);
    }
    let bytes = download(url)
        .await
        .with_context(|| format!("downloading web client from {url}"))?;

    std::fs::create_dir_all(&downloads)?;
    let tmp = downloads.join(format!(".tmp-{key}"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    if let Err(e) = unpack(&bytes, &tmp).and_then(|()| client_root(&tmp).map(|_| ())) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e.context(format!("unpacking web client from {url}")));
    }
    std::fs::rename(&tmp, &final_dir)?;
    if let Ok(entries) = std::fs::read_dir(&downloads) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy() != key {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    client_root(&final_dir)
}

async fn download(url: &str) -> anyhow::Result<Vec<u8>> {
    use futures_util::StreamExt;
    let resp = crate::routes::preview::fetch_checked(url, true, TIMEOUT)
        .await
        .map_err(|(_, m)| anyhow::anyhow!(m))?;
    if !resp.status().is_success() {
        bail!("server answered {}", resp.status());
    }
    let mut buf = Vec::new();
    let mut body = resp.bytes_stream();
    while let Some(chunk) = body.next().await {
        buf.extend_from_slice(&chunk?);
        if buf.len() > MAX_DOWNLOAD {
            bail!("archive is larger than {} MiB", MAX_DOWNLOAD >> 20);
        }
    }
    Ok(buf)
}

/// `index.html` at the root, or under the single top-level directory.
fn client_root(dir: &Path) -> anyhow::Result<PathBuf> {
    if dir.join("index.html").is_file() {
        return Ok(dir.to_path_buf());
    }
    let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    if entries.len() == 1 && entries[0].path().join("index.html").is_file() {
        return Ok(entries.remove(0).path());
    }
    bail!("archive has no index.html at its root (or under a single top-level directory)")
}

/// A relative path made of plain names only: no root, no `..`.
fn safe_rel(p: &Path) -> anyhow::Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => bail!("archive entry '{}' escapes the archive root", p.display()),
        }
    }
    Ok(out)
}

fn write_file(dest: &Path, rel: &Path, src: &mut impl Read, total: &mut u64) -> anyhow::Result<()> {
    let path = dest.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut out = std::fs::File::create(&path)?;
    let mut limited = src.take(MAX_UNPACKED + 1 - *total);
    *total += std::io::copy(&mut limited, &mut out)?;
    out.flush()?;
    if *total > MAX_UNPACKED {
        bail!("archive unpacks to more than {} MiB", MAX_UNPACKED >> 20);
    }
    Ok(())
}

fn unpack(bytes: &[u8], dest: &Path) -> anyhow::Result<()> {
    let mut total = 0u64;
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
        for entry in ar.entries()? {
            let mut entry = entry?;
            let kind = entry.header().entry_type();
            let rel = safe_rel(&entry.path()?)?;
            if kind.is_dir() {
                std::fs::create_dir_all(dest.join(rel))?;
            } else if kind.is_file() {
                write_file(dest, &rel, &mut entry, &mut total)?;
            } else if !(kind.is_pax_global_extensions() || kind.is_pax_local_extensions()) {
                bail!(
                    "archive entry '{}' is a link or special file",
                    rel.display()
                );
            }
        }
    } else if bytes.starts_with(b"PK") {
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
        for i in 0..ar.len() {
            let mut f = ar.by_index(i)?;
            let name = f.name().map_or_else(|_| "?".to_string(), |n| n.to_string());
            let rel = match f.enclosed_name() {
                Some(p) => safe_rel(&p)?,
                None => bail!("archive entry '{name}' escapes the archive root"),
            };
            if f.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
                bail!("archive entry '{name}' is a symlink");
            }
            if f.is_dir() {
                std::fs::create_dir_all(dest.join(rel))?;
            } else {
                write_file(dest, &rel, &mut f, &mut total)?;
            }
        }
    } else {
        bail!("archive is neither .tar.gz nor .zip");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_reads_the_value_by_its_scheme() {
        assert_eq!(classify(None).unwrap(), Source::None);
        assert_eq!(classify(Some("  ")).unwrap(), Source::None);
        assert_eq!(
            classify(Some("https://x/c.tar.gz")).unwrap(),
            Source::Download("https://x/c.tar.gz".into())
        );
        assert_eq!(
            classify(Some("HTTP://192.168.1.5/c.tar.gz")).unwrap(),
            Source::Download("HTTP://192.168.1.5/c.tar.gz".into())
        );
        for path in [
            "/srv/client",
            "./client.tar.gz",
            "C:\\clients\\web",
            "C:/clients/web",
            "\\\\nas\\share\\web",
            "Z:\\web.tar.gz",
        ] {
            assert_eq!(classify(Some(path)).unwrap(), Source::Path(path.into()));
        }
    }

    #[test]
    fn another_scheme_is_refused_with_what_is_supported() {
        for v in [
            "ftp://nas/web.tar.gz",
            "sftp://nas/web",
            "file:///srv/web",
            "smb://nas/x",
        ] {
            let e = classify(Some(v)).unwrap_err().to_string();
            assert!(
                e.contains(v) && e.contains("https://") && e.contains("path"),
                "{e}"
            );
        }
    }
}
