# Sign-in for the page

`whitehat ui` serves its page to this computer only, and only to a browser
that was given the session's token. On top of that you can make the page ask
who you are. The first time it opens, it asks which you want:

- **A passkey.** The browser's WebAuthn: Windows Hello (PIN, fingerprint,
  face), Touch ID, or a USB security key that checks a PIN or a fingerprint.
  whitehat keeps a public key and nothing secret.
- **A passphrase.** Eight characters or more, kept as a salted hash
  (PBKDF2-HMAC-SHA256, 600,000 rounds). After five wrong tries the page makes
  you wait, longer each time, and a restart does not reset that.
- **No sign-in.** The page opens as it did before.

You can have several passkeys and a passphrase together. Change any of it
under **Settings** on the page.

## What it protects, and what it does not

It keeps someone else at your unlocked keyboard, or with the page's address,
out of the page and its buttons.

It does not lock the environment folder. Whoever can read and write those
files can run whitehat from a terminal without the page, and can remove the
sign-in. Protect the folder with the operating system's own permissions and
your account's lock screen.

## How it works

- Both ways are checked on this computer. There is no account anywhere and
  nothing is sent over the network.
- A sign-in lasts until the page stops, half an hour passes without a
  request, or twelve hours pass.
- A page left open goes to the sign-in page by itself just after that half
  hour, so what it showed does not stay on the screen. A button pressed on a
  page whose sign-in has ended does nothing and leads to the sign-in page too.
- The page is served by the `whitehat ui` window. If that window is closed,
  the browser can reach nothing, the sign-in page included: start whitehat
  again. The scheduled tasks do not need the window.
- The page is addressed as `http://localhost:<port>`. A passkey is bound to
  that name, to the page's own address and to a fresh random value each
  time, so an answer cannot be used twice or by another page.
- The page keeps its port from one start to the next, so the browser still
  offers the passphrase it saved. When another program has taken that port,
  the page starts on a new one, and the sign-in page says so and names the
  old address: whoever holds it now, which can be another account of this
  computer, would get what you type there.
- The welcome, sign-in and Settings pages load one small fixed script, which
  asks the browser for the passkey and nothing else. The overview page loads
  another, which keeps the bar of a running fix up to date and closes the
  page's drawers; its questions do not keep a sign-in alive unless a fix is
  at work. A fix that broke off without saying so counts as at work for an
  hour.
- Both cookies are marked `Secure`. Chrome, Edge and Firefox accept that for
  `http://localhost`. Safari may not; it is not tested.
- `signin.json` in the environment folder holds the hash and the public keys.
- Only Go's standard library is used; there is no added dependency.

## Locked out

```
whitehat signin -env <folder> -reset
```

removes the sign-in; the page asks you to choose again. `whitehat signin
-env <folder>` shows what is set.

## Not built, and why

- **Sign in with Google, Microsoft or another OpenID Connect provider.**
  Possible later. It would make opening a local security tool depend on the
  internet and on an account elsewhere, for a page only this computer reaches.
- **SAML.** Its signed XML is hard to check safely and has a long record of
  bypasses. A provider that speaks OpenID Connect can stand in front of it.
- **The operating system's own password in the page.** Typing a Windows or
  Linux password into a web page is a habit worth not having. Windows Hello
  through a passkey gives the same check without that.
