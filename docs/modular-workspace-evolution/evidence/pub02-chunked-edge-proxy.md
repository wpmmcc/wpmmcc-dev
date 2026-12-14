# PUB-02 · Edge proxy early-reject for chunked / Expect:100-continue uploads

**Honesty:** cloud-api already refuses unpaid/unauth/over-quota publish uploads **before** full-body buffer when it can see auth + quota (including chunked with no `Content-Length`: handler/middleware never call `next` to buffer). That does **not** close the peer TCP stream at the app layer — the client may keep pushing until the connection dies. This snippet is **deploy-side defense** at nginx/Caddy so chunked / missing-`Content-Length` POSTs never reach the app.

Apply only to template **upload/publish** POSTs (not GET list/acquire/CDN).

Target paths (adjust prefix if you terminate TLS elsewhere):

- `POST /v1/templates`
- `POST /v1/templates/upload`
- `POST /v1/templates/*/versions`
- admin upload equivalents under `/v1/admin/templates*` if exposed publicly

Also refuse or short-circuit `Expect: 100-continue` for these routes when rejecting (do not send `100 Continue` then buffer).

## nginx

```nginx
# map once in http {}
map $request_uri $wpmmcc_tpl_upload {
    default 0;
    ~*^/v1/templates/?$ 1;
    ~*^/v1/templates/upload/?$ 1;
    ~*^/v1/templates/[^/]+/versions/?$ 1;
    ~*^/v1/admin/templates 1;
}

server {
    # ... TLS / upstream to cloud-api ...

    location /v1/ {
        # Edge: require Content-Length; refuse Transfer-Encoding: chunked on publish POSTs.
        if ($request_method = POST) {
            set $wpmmcc_chunk_gate $wpmmcc_tpl_upload;
        }
        if ($http_transfer_encoding ~* chunked) {
            set $wpmmcc_chunk_gate "${wpmmcc_chunk_gate}c";
        }
        if ($content_length = "") {
            set $wpmmcc_chunk_gate "${wpmmcc_chunk_gate}n";
        }
        # "1c" / "1n" / "1cn" => publish POST + chunked and/or missing CL
        if ($wpmmcc_chunk_gate ~ ^1) {
            return 411;
        }

        proxy_pass http://cloud_api_upstream;
        proxy_http_version 1.1;
        # Do not invent 100-continue for rejected bodies; upstream handles Expect when forwarded.
        proxy_set_header Expect "";
        # ... other proxy headers ...
    }
}
```

`411 Length Required` is intentional: clients must send a known `Content-Length`. Tune the status if your edge prefers `400`/`403`.

## Caddy

```caddy
# Path OR-group for publish POSTs (community + admin upload surfaces).
@tpl_publish_path {
	path /v1/templates /v1/templates/
	path /v1/templates/upload /v1/templates/upload/*
	path_regexp ^/v1/templates/[^/]+/versions/?$
	path /v1/admin/templates*
}

@tpl_publish_chunked {
	method POST
	header Transfer-Encoding *chunked*
	and @tpl_publish_path
}
respond @tpl_publish_chunked "Length Required" 411

@tpl_publish_no_cl {
	method POST
	not header Content-Length *
	and @tpl_publish_path
}
respond @tpl_publish_no_cl "Length Required" 411

# Optional: strip Expect so the edge never answers 100 Continue for these routes.
@tpl_publish_expect {
	method POST
	header Expect *100-continue*
	and @tpl_publish_path
}
request_header @tpl_publish_expect -Expect

reverse_proxy cloud_api:8787
```

## What this is not

- Not an axum/TCP half-close guarantee.
- Not a substitute for app pre-body auth/quota (`h05-publish-pre-body-quota.json` / `pub02_chunked_*`).
- Lab/single-process clouds without an edge can skip this; production reverse proxies should enable it.
