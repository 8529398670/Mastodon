# Mastodon

A small social server that Mastodon phone apps can use. It stands alone, with
local accounts only, until its owner switches federation on. Written in Rust
from the public Mastodon API and ActivityPub documents; it contains no Mastodon
code.

## Running it

```bash
scripts/run.sh          # build and start here
scripts/login.sh        # print a login link
docker/run.sh           # build and start in Docker
./gitPushUpdate.sh      # commit and push; the live machine rebuilds itself
```

Nobody can sign up. The owner or an admin makes a login link or an invite link,
and each person chooses their name on the first visit. The name is permanent.

## Phone apps

Enter the server's address in the app and sign in with the page it opens. Apps
need https, so they cannot use a plain `http://` address. Signing in there takes a
password, set on the Account screen, or a pasted login link. An app let in from a
browser that an API key signed in (a link ProjectPortal made, for example) is
signed out when that key is revoked, deleted or runs out. Apps update while
they are open; there are no push notifications.

## Sharing from the browser

`/share?text=...` opens the post form with that text in it, as Mastodon's own
address does (`title` and `url` work too). Browser extensions such as
[Share to Mastodon](https://github.com/corbindavenport/share-to-mastodon) use
it: add this server's name, without `https://`, in the extension's settings.
Nothing is posted until **Post** is pressed. Someone who is signed out signs in
first and then finds the text waiting.

## Profile colors

Someone without a header or picture of their own gets a plain gray one. They
can pick another color on the **Profile settings** screen. The server draws
both pictures in it (`/img/header-3a6ea5.png`), so phone apps show it too.

## Base91 posts

Anyone can switch on a B91 icon on their new post form, on the
**Profile settings** screen. While it is on, the words of a post are encoded with Base91 and
then Base64 in the browser before they are sent, as `mastodon-post` in
Base91EncoderDecoder does. The character count is that of the encoded text.
Content warnings, polls and replies are not encoded.

## Federation

Off by default. While it is off every federation address answers 404, nothing is
sent or fetched, and the Federated timeline is hidden.

The owner's **Federation** screen has three choices:

| Mode | Who can talk to this server |
|---|---|
| Off | Nobody |
| Only servers I allow | The servers marked Allowed |
| Every server except those I block | Everyone else |

The first switch-on asks for this server's name, for example
`social.example.com`, and **that name can never be changed afterwards**. The server
has to answer at that name over https.

Settings, all in `config/config.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `federation.mode` | `off` | Set from the Federation screen |
| `federation.keep_remote_days` | `30` | How long unused posts from elsewhere are kept |
| `federation.allow_private_targets` | `false` | For tests only: allows private addresses and http |
| `social.public_pages` | `false` | Whether signed-out visitors can read public posts |
| `social.home_instance` | empty | Which instance answers at an address that is no instance's own, when there are several |

## Several instances, each with its own address

Phone apps and other servers know only an address, so each instance can have
one of its own: **Instances > Address**, or

```bash
server manage --instance <id> set-address --address family.example.com
```

(`--clear` takes it away.) An app given that address sees that instance alone,
as if it were a server of its own. The name must also lead to this server: with
a Cloudflare tunnel, add it as another public hostname with the same service.
Web pages work at every address, whichever instance someone is signed in to.

Each instance has its own choice on the Federation screen, and its address is
its name there. Once it has federated, that address cannot be changed.

## Searching

Someone signed in searches every post they may find: all of their own, and the
public ones of people who let their posts be found. A phrase in quotes is found
as it is. The Search screen can sort (by age, favourites, boosts or replies),
narrow by author, dates and media, and export what it found as CSV, JSON or
text. Someone who is not signed in gets the newest 20 results, without the options
or the export.

For apps, `GET /api/v2/search` also takes `sort`, `from`, `since`, `until` and
`only_media`, and answers with `statuses_total`.

## Import and export

The Import and export screen is for everyone, for their own account:

- **Export** is a `.tar.gz` in the layout of Mastodon's own archive:
  `actor.json`, `outbox.json` and `media_attachments/`. It holds every post of
  the account, private and direct ones included, and what those posts show.
- **Import** takes such a file, or the `.zip` a Mastodon server gives under
  Preferences, Import and export, Data export. The browser unpacks it and sends
  it in pieces, so no request limit (Cloudflare's is 100 MB) applies to the
  archive. A post that is already here, or was brought in before, is skipped,
  so the same file can be used again. Boosts and polls are left out, and
  pictures and videos count towards `files.quota_bytes_per_user`.

## Syncing posts from another Mastodon account

`scripts/import_mastodon.py` copies an account archived with `mastodon-archive`
or `mastodon-backup` into an account here, with its dates, pictures and who may
see each post:

```bash
scripts/import_mastodon.py <archive.json> --instance <id> --user-id <n> --ssh <host>
```

The account needs its name on the social server first. Run the script again
after each backup: only what is new or changed is sent. A post deleted here
stays deleted, and one deleted over there stays here. Nobody is notified and
nothing goes to other servers. Boosts, polls and changes to a post's pictures
are not brought in, and a mention becomes plain text.

`manage import-posts --user-id <n>` is the server's side of it. It reads one
post a line, as Mastodon's API gives it, with each file in base64 as `data`.

`manage open-posts --user-id <n>` counts the followers-only posts an account
brought in, and with `--yes` makes them public. Direct posts, and posts made
here, stay as they are.

## What it does not do

Push notifications, video conversion (videos are stored as sent, with their
metadata), moving an account to or from another server, relays, Mastodon's admin
API, and email.

## Tested with

Mastodon 4.5.3 (its official image), both ways: follows, posts with pictures,
replies, likes, boosts, edits, deletes, direct and followers-only posts, polls,
profile changes, unfollows and blocks. Other fediverse software is untested.

## Where things are

| Folder | What is in it |
|---|---|
| `src/models/social/` | Posts, follows, timelines, and who may see what |
| `src/routes/social/` | The Mastodon client API, OAuth, and our own screens' routes |
| `src/federation/` | Signatures, the inbox, delivery, and fetching |
| `src/routes/activitypub.rs` | The addresses other servers use |
| `static/js/` | The web screens; their text is in `config/language.yaml` |
| `config/api.md` | The reference for this app's own API |

`DEVIATIONS.md` lists where the app departs from the webserver spec. Back up the
data folder together with `config/secret.key`: neither is any use alone.
