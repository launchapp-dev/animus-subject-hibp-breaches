# animus-subject-hibp-breaches

Have I Been Pwned breach catalogue subject backend for Animus.

## Install

```bash
animus plugin install launchapp-dev/animus-subject-hibp-breaches --require-signature
```

## Configuration

Optional environment:

- `HIBP_API_URL` defaults to `https://haveibeenpwned.com/api/v3`.
- `HIBP_WEB_URL` defaults to `https://haveibeenpwned.com`.
- `HIBP_DOMAIN` filters by affected breach domain.
- `HIBP_DATA_CLASS` filters by breached data class such as `Email addresses` or `Passwords`.
- `HIBP_QUERY` applies a local text query to breach metadata.
- `HIBP_INCLUDE_UNVERIFIED` excludes unverified breaches when set to `false`.
- `HIBP_LIMIT` caps each list page between 1 and 500 breaches. Defaults to `100`.

## Subject Kind

This plugin serves `hibp.breach` subjects. Subject ids are shaped as:

```text
hibp.breach:Adobe
```

The plugin maps public HIBP breach catalogue entries to Animus subjects. Breach
name, title, domain, dates, pwn count, data classes, verification flags, logo
path, and raw breach metadata are preserved in `custom`.

## Source

The default source is the public HIBP API v3 breach catalogue:

- `https://haveibeenpwned.com/API/v3`

Clear attribution to Have I Been Pwned is included in the repository and subject
metadata uses HIBP URLs for breach references.
