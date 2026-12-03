# pass-cli notes

Captured with `pass-cli` **2.8.0 (d71bd34)** via `scripts/capture-fixtures.sh`. The fixtures were sanitized afterwards: real
ids were replaced by `SYNTHETIC_*` values, keys and structure unchanged.

## Fixtures: real vs synthesized

Real (2.8.0 capture): `vault-list.json`, `item-list.json`, `item-list-trashed.json`, `item-view-1.json` (a Login),
`info.json`, `pass-cli-version.txt`, `pat-help.txt`.

Synthesized, UNVERIFIED guesses at Proton's field names (`item-view-synth-*.json`, `item-list-synth-all.json`):
login-extras, note, alias, credit-card, identity, ssh-key, wifi, custom, unknown, folder-login, trashed. Re-capture
these types from a real vault and correct `parse.go` when possible. The folder shape (`folders[]` with `folder_id`,
`name`, `parent_folder_id`; `folder_id` on list items) is also a guess: the real capture had `folders: []`.

## Commands and shapes (real)

- `vault list --output json` -> `{"vaults":[{"name","vault_id","share_id"}]}`.
- `item list --share-id S --filter-state active --output json` -> `{"items":[...],"folders":[]}` (the capture used
  `--vault-name N`, same output). `Read` lists by the vault's `share_id`, never by name: vault names are not unique, and
  a name lookup would read the first duplicate twice and skip the other. List items carry
  metadata only (`id, share_id, vault_id, state, flags, times, title, item_type` lowercase), no secrets, so `Read` calls
  `item view --share-id S --item-id I --output json` for every item. `--filter-state trashed` returns the same shape.
- `item view` -> `{"item":{id,share_id,vault_id,content:{title,note,item_uuid,content,extra_fields,...},state,...},"attachments":[...]}`.
  `item.content.content` is an externally tagged serde enum: `{"Login":{email,username,password,urls,totp_uri,passkeys,autofill_urls}}`.
  Attachments are ignored (non-goal).
- Login with no username leaves `username` empty and `email` set.

## Parser rules

- Tags handled: Login, Note, Alias, CreditCard, Identity, SshKey, Wifi, Custom. A unit variant may appear as a bare string.
- Nothing is dropped silently. For every tag, payload keys the mapping does not consume (unknown keys, or a known key
  holding a non-string value) become **hidden** extra fields (scalar as-is, array/object as compact JSON): we cannot
  know they are safe to show. `sections` / `extra_sections` are flattened on every type, keeping each field's kind;
  identity `extra_*` lists of extra fields are parsed the same way. Exceptions: Login `passkeys` (only a count field,
  key material never copied) and `autofill_urls` (duplicate of `urls`).
- A malformed content enum (not a string or single-key object, or a known tag whose body is not an object/null) fails
  `proton-read` with an error naming the item id, so items are never imported hollow.
- Unrecognized tag -> `Type: "unknown"`; the tag is kept as extra field `proton_type` and every payload value becomes a
  hidden extra field (a non-object body is kept as `proton_payload`), so a wrong guess degrades safely.
- Identity keys are snake_case in the CLI and converted to camelCase to match `convert.identityMap`
  (`organization` was added there, mapped to company).
- Extra fields: `{"field_name", "content": {"Text"|"Hidden"|"Totp": value}}` (guess). Only `Text` with a string value
  is shown; any other tag or shape is kept hidden.
- Folders: resolved from `folder_id` to a `/`-joined path through the `folders` list.
- Runner stdout is never logged.

## Token expiry

`pass-cli info` (2.8.0) has only `release_track`, `id`, `personal_access_token_name`, `session_has_lock`: no expiry.
`pat list` is refused inside a PAT session. `Client.TokenExpiry` therefore always reports unknown. Expiry warnings come
from the `PAT_EXPIRES_AT` config value (YYYY-MM-DD or RFC 3339) with `PAT_EXPIRY_WARN_DAYS`.

## `item list --help` (2.8.0)

Read in a throwaway `debian:bookworm-slim` container (no login):

```
Usage: pass-cli item list [OPTIONS] [VAULT_NAME]

Options:
      --share-id <SHARE_ID>          Share ID of the vault to list items from
      --vault-name <VAULT_NAME>      Name of the vault to list items from
      --filter-type <FILTER_TYPE>    Filter items by type (note, login, alias, credit-card, identity, ssh-key, wifi, custom)
      --filter-state <FILTER_STATE>  Filter items by state (active, trashed)
      --sort-by <SORT_BY>            Sort items (alphabetic-asc, alphabetic-desc, created-asc, created-desc)
      --output <OUTPUT>              [possible values: human, json]
      --show-secrets                 Include full item content in JSON output (requires --output json, not allowed with agent sessions)
```
