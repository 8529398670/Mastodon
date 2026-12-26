# Where this app departs from the webserver spec

The base is the `rust-webserver` template, whose own departures are listed with
that skill. These are the ones this app adds. Rule numbers are those of
`webserver-spec`.

## An address chooses an instance

- **Rule:** INST-6 (the instance comes from the caller's credential alone).
- **What we do:** WebFinger, actors, inboxes, app registration and the public
  pages have no credential. They act on the instance whose address the request
  came by (`Host`), which the owner sets on the Instances screen. At any other
  address they act on the *home* instance: the only one there is, or the one
  named in `social.home_instance`. This gives nobody an account: it only decides
  which instance a caller with no credential is talking to. An app's token works
  at its own instance's address or at one that is no instance's. An instance with
  neither an address nor the home setting has no phone apps and no federation.
- **Where:** `instance_at` and `prepare` in `src/http/wire.rs`, `src/social.rs`,
  `set_address` in `src/instances/`

## The owner's Federation routes act on one instance

- **Rule:** INST-6, and the owner's control session holding no instance data.
- **What we do:** `/api/owner/federation` reads and writes the server list and
  the locked name, which are kept in an instance's database: the one named in
  the request, else the home instance. Inside an instance it is always that one.
- **Where:** `src/routes/federation.rs`

## Routes in somebody else's format

- **Rule:** the JSON, error and method conventions of the API chapter.
- **What we do:** a route declared with `wire = "mastodon"`, `"oauth"` or
  `"activitypub"` answers in that protocol's shapes. It accepts forms and
  multipart bodies as well as JSON, uses `PUT`, `PATCH` and `DELETE`, sends CORS
  headers without cookies, and is not in the MCP tools or the API reference.
  Posts from other sites are accepted there only because no cookie is read on
  them.
- **Where:** `src/http/wire.rs`, `macros/src/route.rs`

## A token in a URL

- **Rule:** no secret in a URL.
- **What we do:** `/api/v1/streaming` also reads `access_token` from the query,
  because a browser's WebSocket cannot send a header and phone apps rely on it.
  The request log leaves the value out. No other route reads one.
- **Where:** `lift_stream_token` in `src/http/wire.rs`

## A session a key opened may let an app in

- **Rule:** KEY-17 (a session a key's login link opened makes no credentials).
- **What we do:** it may allow a phone app at `/oauth/authorize`. The app's token
  carries the key's id and works only while that key does, and ending the key
  deletes it, as KEY-22 has it for sessions. Making API keys, and changing the
  password or two-factor, still need a session of the person's own.
- **Where:** `grant` in `src/routes/social/oauth.rs`, `end_made_by_key` in
  `src/models/social/oauth.rs`

## Posts are not copied between accounts

- **Rule:** AUTH-57 (what an account keeps follows it).
- **What we do:** posts, the profile, followers and signing keys are listed as
  not copied. They are not exported or moved to another instance either: they are
  tied to a name other people follow.
- **Where:** `app_parts()` in `src/models/user_data.rs`

## A higher request limit

- `server.rate_limit_max` is 300 and not 120: a timeline with pictures is many
  requests.

## One larger request on the control socket

- **Rule:** CLI-20 (a request body is at most 64 KiB).
- **What we do:** `POST /v1/posts/import` takes up to 96 MiB, because posts
  arrive with their pictures. It has the time allowance of a backup.
- **Where:** `src/control/http.rs`
