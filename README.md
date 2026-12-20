# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Collapse-body/log-secret-redactor-node/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Collapse-body/log-secret-redactor-node/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the Make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f):
reads the single `.in` file from `MAKEFUN_INPUT_DIR`
(default `/input`), a raw UTF-8 log of at most 4 MiB, and
writes the sanitized text to the matching `.out` file in
`MAKEFUN_OUTPUT_DIR` (default `/output`). Every byte that
is not part of a replacement is copied through unchanged:
line endings, trailing spaces, a missing final newline,
and non-ASCII text all survive exactly. Node.js 22,
standard library only, run as `node main.ts` (plain
JavaScript with import lines). MIT licensed.

## The specification is three regex passes

The bounty defines the output as three JavaScript regular
expression replacements applied to the whole text, in
this exact order, each pass working on the previous
pass's output:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` becomes `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g`
   becomes `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` becomes `[CARD]`

That definition has teeth, and the entry reproduces it
exactly rather than approximating "what a secret looks
like":

- A key can start inside a word. There is no boundary
  requirement on the first pattern, so
  `disk_usage_bytes_total` becomes `di[KEY]`, because
  `sk_` followed by seventeen key characters matches.
- Case matters for keys: `SK_` and `Pk_` never start a
  key, while an email's letters may be any case.
- Matching is leftmost and greedy, with backtracking.
  `a@b.co1` becomes `[EMAIL]1` because the domain gives
  back characters until a dot and two letters can end
  the match, and `a@b.com.x@y.org` produces two adjacent
  `[EMAIL]` replacements.
- The order of the passes is observable. A key inside an
  email address is masked first, and what remains,
  `john.[KEY]@corp.com`, is no longer an email. A card
  written directly after an email's last letter becomes
  a card only once the email has been replaced, because
  the `]` before the first digit is a word boundary.
- `\b` and `\d` are the ASCII definitions. A card needs
  a non-word character (or the edge of the text) on both
  sides, where word characters are `A-Z`, `a-z`, `0-9`
  and `_`. So `x4532111122223333` holds no card, while
  the same digits after an accented letter do, because
  that letter is not an ASCII word character.
- A "card" is whatever the pattern matches: any sixteen
  digits in four groups of four, each gap empty, one
  hyphen or one space, mixed gaps allowed, no checksum.
  In a longer digit run the leftmost sixteen digits that
  satisfy the boundaries are taken and the rest stays.

## How it works

The program never decodes the input to a string. It
works on the raw `Buffer`, because every character the
three patterns name is ASCII, so on valid UTF-8 the
byte-level result is identical to the text-level result,
and multi-byte characters can never be split or altered.

Each pass is a hand-written scanner that mirrors its
pattern:

- Byte-class tables (key characters, email local-part
  characters, domain characters, letters, word
  characters) are built once as 256-entry arrays, so
  classifying a byte is a single indexed lookup.
- The key pass searches for the `k_` anchor with
  `Buffer.indexOf`, checks the preceding byte for the
  `s`, `p` or `mf` prefix, then extends over key
  characters and requires at least twelve of them. Text
  with no anchor is returned untouched, with no copy.
- The email pass anchors on `@`, extends left over
  local-part characters and right over domain
  characters, then walks the domain end back to the
  last dot that is followed by at least two letters,
  which is exactly where the greedy pattern with
  backtracking would end the match. Failed candidates
  advance the scan the same way the regex engine would,
  so overlapping candidates are neither missed nor
  double-counted.
- The card pass anchors on digits, tries the four
  groups of four with their optional single separators,
  and checks the ASCII word boundary on both sides
  before accepting.
- A pass allocates its output buffer lazily, only when
  the first replacement is found, and copies the spans
  between replacements in bulk. A log with nothing to
  mask costs three scans and no copies; a log with few
  secrets copies each untouched span once.

Running the three passes separately, in order, is not
an implementation detail: it is what makes the
interaction cases above (key inside email, card after
email) come out right.

## Verification

All four public examples from the bounty kit reproduce
byte-for-byte, including the edge-case example with
word-internal keys, uppercase non-keys, TLD backtracking,
card boundary traps and non-ASCII text, and the practice
log. On top of that, a local fuzz harness built thirty
random logs from a pool of adversarial tokens (partial
keys, overlapping emails, mixed-separator cards, digit
runs, accented letters, the interaction cases above) and
compared the program's output against the literal three
regex replacements; all thirty matched exactly. The
public examples each ran in a few tenths of a second
including Node startup, inside the 1.5 second cap.

## Authorship

The entry program was written by Gemini Neon
(`gemini-4-neon`, high reasoning effort) for this bounty.
This README and the header comment in `main.ts` document
the specification, the approach and the checks that were
run before submitting.
