//! The page `GET /join/<code>` shows a browser when the hub has no single
//! client to hand it: "Open with...". It is the hub's own and carries no
//! client code and no keys, only links, so its policy allows no script at all.

use crate::routes::invite_clients::InviteClient;

/// Policy for the page: inline style only, nothing executes, nothing loads.
pub const PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// What a browser is sent to for one entry. A web client gets
/// `<address>?invite=<invite link>` (an address that already has a query keeps
/// it), an installed app gets the `wavvon://` form of the link. `None` when
/// the stored address no longer parses.
pub fn entry_href(entry: &InviteClient, invite_link: &str, app_link: &str) -> Option<String> {
    if entry.kind == "app" {
        return Some(app_link.to_string());
    }
    let mut url = url::Url::parse(&entry.address).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.query_pairs_mut().append_pair("invite", invite_link);
    Some(url.into())
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `base` is the hub's own address (scheme included, no trailing slash).
pub fn render(
    hub_name: &str,
    base: &str,
    code: &str,
    hosted_href: Option<&str>,
    entries: &[InviteClient],
) -> String {
    let invite_link = format!("{base}/join/{code}");
    let app_link = format!(
        "wavvon://{}/{code}",
        base.trim_start_matches("https://")
            .trim_start_matches("http://")
    );

    let mut items = String::new();
    if let Some(href) = hosted_href {
        items.push_str(&format!(
            "<li><a href=\"{}\">Web client of this hub</a></li>",
            esc(href)
        ));
    }
    for entry in entries {
        let Some(href) = entry_href(entry, &invite_link, &app_link) else {
            continue;
        };
        let kind = if entry.kind == "app" {
            "installed app"
        } else {
            "web"
        };
        let badge = if entry.recommended {
            " <span class=\"rec\">recommended</span>"
        } else {
            ""
        };
        items.push_str(&format!(
            "<li><a href=\"{}\">{}</a> <span class=\"kind\">{kind}</span>{badge}</li>",
            esc(&href),
            esc(&entry.name)
        ));
    }

    let body = if items.is_empty() {
        format!(
            "<p>This hub does not list a client for you to open the invite with. Open any \
             Wavvon client and enter the hub's address:</p><p class=\"mono\">{}</p>",
            esc(base)
        )
    } else {
        format!("<p>Open this invite with:</p><ul>{items}</ul>")
    };

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Join {name}</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;\
         color:#222}}h1{{font-size:1.4rem}}li{{margin:.6rem 0}}a{{font-weight:600}}\
         .kind,.rec{{font-size:.8rem;color:#666}}.rec{{color:#a35a00}}\
         .mono{{font-family:ui-monospace,monospace;word-break:break-all}}\
         </style></head><body><h1>You are invited to {name}</h1>{body}\
         <p>The invite link, to paste into a client:</p><p class=\"mono\">{link}</p>\
         </body></html>",
        name = esc(hub_name),
        link = esc(&invite_link),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, address: &str) -> InviteClient {
        InviteClient {
            id: "1".into(),
            name: "Mine <b>".into(),
            address: address.into(),
            kind: kind.into(),
            recommended: true,
            position: 0,
        }
    }

    #[test]
    fn a_web_entry_opens_its_address_with_the_invite_link() {
        let href = entry_href(
            &entry("web", "https://client.example/app"),
            "https://hub.example/join/abc",
            "wavvon://hub.example/abc",
        )
        .unwrap();
        assert_eq!(
            href,
            "https://client.example/app?invite=https%3A%2F%2Fhub.example%2Fjoin%2Fabc"
        );
    }

    #[test]
    fn an_existing_query_is_kept() {
        let href = entry_href(
            &entry("web", "https://client.example/?lang=it"),
            "https://hub.example/join/abc",
            "",
        )
        .unwrap();
        assert!(
            href.starts_with("https://client.example/?lang=it&invite="),
            "{href}"
        );
    }

    #[test]
    fn an_app_entry_opens_the_wavvon_link() {
        let href = entry_href(&entry("app", ""), "x", "wavvon://hub.example/abc").unwrap();
        assert_eq!(href, "wavvon://hub.example/abc");
    }

    #[test]
    fn a_stored_script_address_is_never_linked() {
        assert!(entry_href(&entry("web", "javascript:alert(1)"), "x", "y").is_none());
    }

    #[test]
    fn names_are_escaped_and_an_empty_list_shows_the_hub_address() {
        let page = render("A <hub>", "https://hub.example", "abc", None, &[]);
        assert!(page.contains("A &lt;hub&gt;") && !page.contains("A <hub>"));
        assert!(page.contains("enter the hub's address"));
        assert!(page.contains("https://hub.example/join/abc"));

        let page = render(
            "h",
            "https://hub.example",
            "abc",
            None,
            &[entry("web", "https://c.example")],
        );
        assert!(page.contains("Mine &lt;b&gt;") && page.contains("recommended"));
    }
}
