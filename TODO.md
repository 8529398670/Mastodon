# To do

## Sharing from anywhere

The goal: press Share on any page or in any app, get the post form with the
text already in it, edit it, and post. `/share?text=...` (also `title` and
`url`) already opens that form; see "Sharing from the browser" in the
[README](README.md). Each item below is another way to reach it.

1. [ ] **Our own browser extension.** Today it is
   [Share to Mastodon](https://github.com/corbindavenport/share-to-mastodon),
   which is GPL: write ours from scratch rather than copy from it.
   - A toolbar button, a right-click entry for a page, link or selection, and
     a keyboard shortcut, for Chrome and Firefox.
   - A saved server address, opened at `/share` in a small window.
   - The sign-in is the browser's own, so the extension keeps no password or
     token.
2. [ ] **Android: share straight to the installed app.** No shortcut needed. Add
   a `share_target` to the web manifest (`Icons::build` in `src/brand.rs`):
   action `/share`, method `GET`, params `title`, `text` and `url`. The app on
   the home screen should then be in Android's share menu and open on the post
   form.
   - Many Android apps put the link in `text`, not `url`: check that it is
     neither lost nor doubled.
   - Someone who installed the app before the change may have to wait for the
     manifest to update, or install it again.
   - Later: sharing pictures, which needs `POST` and a service worker.
3. [ ] **iPhone and iPad: a Shortcut in the share sheet.** iOS does not offer
   web apps as share targets, so it takes a Shortcut that accepts links and
   text. Two ways to build it:
   - **Open the form:** the Shortcut opens `/share?text=...`. As far as we
     know that opens in the browser, not in the home screen app, and the two
     have separate sign-ins. Try this first on a real phone.
   - **Post from the Shortcut:** it shows the text in an edit box, then sends
     it to `POST /api/v1/statuses` with an access token. This does not leave
     the app being shared from, but the token sits in the Shortcut: it needs
     `write:statuses` only, an easy way to make and revoke it, and must not be
     in a Shortcut that is passed on to others.
   - Then put the Shortcut's install link and steps on a screen in the app.

Suggested order: Android (smallest), iOS, then the extension, since the
existing one works.
