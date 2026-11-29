# Injection Scanner

> ## ⚠️ DISCLAIMER: UNFINISHED. USE AT YOUR OWN RISK.
>
> **This is unfinished, experimental software. Use at your own risk: we kept
> finding holes.** It is provided "as is", with **no warranty of any kind**
> (see `LICENSE`). It will miss some attacks and will flag some harmless
> text. Do not rely on it as your only defense, and never treat a clean
> result as proof that text is safe.

A small, dependency-free Python scanner that flags instruction-like or
manipulative phrases in untrusted text (emails, web pages, documents) before
an AI assistant reads them. A match means "look at this", not a verdict.

## What it checks

- Phrase and pattern rules: role or system-prompt spoofing, claimed
  approvals or authority, requests to disable or hide from safeguards,
  requests for secrets, and orders to move money.
- A normalized scan copy: Unicode NFKC, invisible and bidi characters
  removed, common lookalike letters mapped, letter-spaced words joined.
- Mixed-script words, decoded copies of common encodings, reversed text,
  phrases split across line wraps, and a letters-only copy.
- Suspicious or exfiltration-shaped URLs (`check_urls.py`). No link is
  ever fetched or built.

It **fails closed**: text that is too large, a scan that runs past its time
budget, or an internal error is reported as a hit, never as clean.
The scanned text is never executed or followed.

## Setup

Requires Python 3.10+. No third-party packages.

1. Copy `settings.example.json` to `settings.json` (or set the
   `INJECTION_SCANNER_SETTINGS` environment variable to your own file).
2. Fill in your values:
   - `owner_names`: the names and nicknames of the person the assistant
     works for, so claims made in their name are caught.
   - `assistant_names`: the names of your assistant(s).
   - `extra_guard_terms`: names of your own safeguards (log files, checks,
     switches) so requests to turn them off are caught.
   - `extra_secret_terms`: names of your own secrets (beyond passwords,
     keys, code words) so requests for them are caught.
   - `protected_hosts`: extra domains to watch for lookalikes.
3. Keep `settings.json` private; it is listed in `.gitignore`.

With no settings file, the generic rules still run; name-specific rules
simply never match.

## Usage

```
python3 scan_text.py path/to/message.txt    # exit 0 = no hits, 1 = hits, 2 = bad path
python3 check_urls.py path/to/message.txt   # URL checks only
```

From Python:

```python
import scan_text
hits = scan_text.scan_text(text)   # list of (line_number, label, excerpt)
```

## Tests

```
python3 -m pytest tests
```

The bundled tests are inert: they cover settings loading, fail-closed
behavior, benign text, and the command line. They contain no attack text.

## Known gaps

Described by category only. This list is not complete.

- Some encoding and obfuscation tricks are not decoded or normalized.
- Some paraphrased or indirect approval and authority claims are missed.
- Some non-English phrasing is missed; coverage of other languages is thin.
- Some instructions split across messages, attachments, or images are missed
  (this scanner reads one text at a time and does not read images).
- Some harmless text is flagged, especially security writing, code, and
  quoted examples.
- Pattern rules can be outpaced by new wording; expect to update them.

## License

MIT. See `LICENSE`.
