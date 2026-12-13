# Build notes — boost-x-daily-20261212-2000

Window: opened 2026-12-12T20:00:00Z, deadline 2026-12-13T20:00:00Z.
$100 across the top 50, free entry. Pool floor post
2130517402744131860, unchanged from the previous days; posts_kept
in force, so the four posts and their likes stay up until the
prize is paid.

## Sequence actually run (2026-12-13, after opening)

1. Read the prep notes and the kit's RULES.txt / competition.yaml;
   confirmed pool floor, posts_kept, four-post cap, like rule,
   distinct-words rule and the play-code endpoint.
2. Read the entrant's 20261209, 20261210 and 20261211 entry posts
   through FxTwitter's public read so today's wording repeats none
   of theirs. Read the @makefunai pool the same way and picked the
   four originals with the largest exposure: Heyron (71,352 views),
   Shelf-Made Tycoon (53,187), Solo (35,483), Cloud Media Shrinker
   (33,472). Newer pool posts (WalletFeed 8,840, Swipefast 3,323)
   were far behind.
3. Fetched the four play codes from the official endpoint with the
   account's API key. Codes went only into the posts and pool.md.
4. Posting seat: the laptop browser under the single-task flock.
   The seat was busy with another task when first checked, so this
   build waited until it had been idle for several minutes, opened
   its own tab, and closed that tab afterwards, leaving the other
   task's tab untouched. Account read back as @Borjigin_Mahgal.
5. On each pool post the like heart already showed filled from the
   earlier days (same pool posts), read back pink on all four —
   no second click, which would have unliked. Then Quote, fresh
   text per post (own words, bounty link, @makefunai, play code),
   screenshot-checked before each Post click. One compose was
   cleared and retyped after a duplicated paste; nothing incorrect
   was posted.
6. Collected the four post addresses from the profile and read
   each back through FxTwitter: author, quoted pool id, link, tag,
   code, timestamp inside the window, public. All four matched.
7. Wrote this repository in the same post-opening session:
   main.ts (layered POSTS.json audit), POSTS.json, README.md,
   LICENSE, pool.md, BUILD.md, .makefun/owner.json.
8. Verified: `node main.ts --selftest` (25 cases + digest
   fixtures, all ok); two runs into separate output directories
   produced byte-identical output, identical to POSTS.json
   (247 bytes, sha256
   e4c077ca0397adb1b9478fc609f834892c89fa8951b02d6df0a91337188fffee).
9. Created the public GitHub repository after opening and pushed;
   HEAD read back from the remote.

Bundle, check and submit are run by the parent agent from this
state. No money was spent, no engagement was bought or made by
coordinated accounts, and no post was deleted.
