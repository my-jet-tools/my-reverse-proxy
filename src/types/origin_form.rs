use hyper::{http::uri::PathAndQuery, Uri};

/// The target of a request to an http/1.1 upstream: the path and the query of `uri`, without the
/// scheme and the host an h2 request has in it as well.
pub fn origin_form_of(uri: &Uri) -> Uri {
    match uri.path_and_query() {
        Some(path_and_query) => path_and_query.clone().into(),
        None => PathAndQuery::from_static("/").into(),
    }
}

/// Whether the path of `uri` is one a request may have: it starts with `/`, or is the `*` of an
/// `OPTIONS`. In h2 the path is a field of its own, and a client may put `?a=b` alone into it.
///
/// `true` for a uri with no path at all, the one of a `CONNECT`.
pub fn has_path_of_a_request(uri: &Uri) -> bool {
    uri.path_and_query()
        .is_none_or(|path_and_query| path_and_query.as_str().starts_with(['/', '*']))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h2_uri(path_and_query: &str) -> Uri {
        Uri::builder()
            .scheme("https")
            .authority("localhost")
            .path_and_query(path_and_query)
            .build()
            .unwrap()
    }

    #[test]
    fn an_http1_upstream_gets_the_path_and_the_query_alone() {
        for (path_and_query, target) in [
            ("/", "/"),
            ("/a/b?c=d", "/a/b?c=d"),
            ("*", "*"),
            ("?a=b", "/?a=b"),
        ] {
            assert_eq!(origin_form_of(&h2_uri(path_and_query)).to_string(), target);
        }

        let connect: Uri = "localhost:443".parse().unwrap();
        assert_eq!(origin_form_of(&connect).to_string(), "/");
    }

    #[test]
    fn a_query_alone_is_not_the_path_of_a_request() {
        for (path_and_query, expected) in
            [("/", true), ("/?a=b", true), ("*", true), ("?a=b", false)]
        {
            assert_eq!(has_path_of_a_request(&h2_uri(path_and_query)), expected);
        }

        assert!(has_path_of_a_request(&"localhost:443".parse().unwrap()));
    }
}
