# Read aloud and readable links in the Home viewer

`/view/<resource>` offers "Leer en voz alta" on HTML, Markdown and text works with
about a minute of prose or more. Existing works need no republication.

- The access authority (`clusterctl.homes.service`) applies the ordinary reader
  policy for the exact edition to every status, start and audio request. It
  reaches the worker through `--narrator-socket`; without that option the viewer
  has no bar and the routes do not exist.
- The worker (`python -m clusterctl.homes.narrator`) owns the provider key, the
  spoken-text plan and the cache. It listens on an owner-only Unix socket.
- New speech starts only when a signed-in or dedicated-VPN reader presses play.
  Anonymous readers of public work hear audio that already exists.
- Pressing play sends the work's spoken text to the speech provider.
- Cache: the plan is per resource, version, text rules, model and voice; audio is
  per text piece, so unchanged paragraphs are reused in later versions. Least
  recently heard audio is removed above 4 GiB.
- Limits: `--max-chars` per work (200,000) and `--daily-chars` of new speech per
  UTC day (600,000).
- Markup scripts do not run, so text a work renders in the browser is not read.
  A work with its own recorded player (`id="tts-audio"`) keeps only that one.

`/doc/<id>` opens the current version of the work published under that readable
id, in the same viewer and with the same policy. A signed-out visitor goes to
sign-in, with the same answer for private and unknown ids. If several readable
works share an id, the newest one opens. `/view/<resource>` and `?version=` are
unchanged.

Rollback: remove the release drop-in, reload systemd and restart the access
service; stop the worker. The cache can be deleted at any time.
