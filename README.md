# boost-x-daily-20261212-2000

[![make.fun · boost-x-daily-20261212-2000](https://make.fun/badge/boost-x-daily-20261212-2000.svg)](https://make.fun/bounty/boost-x-daily-20261212-2000?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261212-2000)
[![rank](https://make.fun/badge/boost-x-daily-20261212-2000/Mahgal/boost-x-daily-20261212-2000/rank.svg)](https://make.fun/bounty/boost-x-daily-20261212-2000/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261212-2000)
[![reward](https://make.fun/badge/boost-x-daily-20261212-2000/Mahgal/boost-x-daily-20261212-2000/reward.svg)](https://make.fun/bounty/boost-x-daily-20261212-2000?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261212-2000)

Entry for the make.fun bounty
[boost-x-daily-20261212-2000](https://make.fun/bounty/boost-x-daily-20261212-2000):
quote up to four of @makefunai's newest posts on X, like each post
answered, and hand in the addresses.

## What is here

- `POSTS.json` — the four entry post addresses, all from
  @Borjigin_Mahgal, each quoting a different @makefunai pool post.
- `pool.md` — which pool post each entry post answers, and how the
  four were chosen.
- `main.ts` — the audit program (Node 22+, standard library only, no
  network). It reads `POSTS.json`, puts every address through a
  layered audit, and copies the audited bytes to the output
  directory only if every layer passes.
- `BUILD.md` — how the entry was built and verified.
- `LICENSE` — MIT.

## The four posts

Each post is written fresh for the pool post it quotes, carries the
bounty link, an @makefunai tag and one play code, and was read back
through FxTwitter's public read after posting: author, quoted pool
post, link, tag and code all match, inside the bounty window
(2026-12-12T20:00Z to 2026-12-13T20:00Z). Each answered pool post
was liked from the same account before submission, and the posts
and likes stay up until the prize is paid.

The pool posts chosen are the four originals with the largest
exposure at read time — Heyron (71,352 views), Shelf-Made Tycoon
(53,187), Solo (35,483) and Cloud Media Shrinker (33,472) — ahead
of newer pool posts such as WalletFeed and Swipefast, which had
under 9,000 views each when read.

## Running the audit

```sh
mkdir -p out
MAKEFUN_BOT_DIR=. MAKEFUN_OUTPUT_DIR=out node main.ts
node main.ts --selftest
```

The program refuses, with a named reason, any file that is not
exactly one to four bare canonical status addresses from one
account: no placeholders, no query strings or fragments, no
duplicate posts, no ids that decode outside a plausible era, no
spread wider than one entry window. On success it writes
`out/POSTS.json` byte-for-byte identical to the input and prints
the audit report (account, minted times, SHA-256 / FNV-1a / CRC-32
digests) to stderr. Two runs produce identical output bytes.
