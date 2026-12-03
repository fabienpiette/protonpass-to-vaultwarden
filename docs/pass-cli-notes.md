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
- `item list --vault-name N --filter-state active --output json` -> `{"items":[...],"folders":[]}`. List items carry
  metadata only (`id, share_id, vault_id, state, flags, times, title, item_type` lowercase), no secrets, so `Read` calls
  `item view --share-id S --item-id I --output json` for every item. `--filter-state trashed` returns the same shape.
- `item view` -> `{"item":{id,share_id,vault_id,content:{title,note,item_uuid,content,extra_fields,...},state,...},"attachments":[...]}`.
  `item.content.content` is an externally tagged serde enum: `{"Login":{email,username,password,urls,totp_uri,passkeys,autofill_urls}}`.
  Attachments are ignored (non-goal).
- Login with no username leaves `username` empty and `email` set.

## Parser rules

- Tags handled: Login, Note, Alias, CreditCard, Identity, SshKey, Wifi, Custom. A unit variant may appear as a bare string.
- Unrecognized tag -> `Type: "unknown"`; the tag is kept as extra field `proton_type` and every scalar field of the
  payload becomes an extra field, so a wrong guess degrades safely.
- Identity keys are snake_case in the CLI and converted to camelCase to match `convert.identityMap`
  (`organization` was added there, mapped to company).
- Extra fields: `{"field_name", "content": {"Text"|"Hidden"|"Totp": value}}` (guess).
- Folders: resolved from `folder_id` to a `/`-joined path through the `folders` list.
- Runner stdout is never logged.

## Token expiry

`pass-cli info` (2.8.0) has only `release_track`, `id`, `personal_access_token_name`, `session_has_lock`: no expiry.
`pat list` is refused inside a PAT session. `Client.TokenExpiry` therefore always reports unknown. Expiry warnings need
a config value (for example `PROTON_TOKEN_EXPIRES`), not yet added.
