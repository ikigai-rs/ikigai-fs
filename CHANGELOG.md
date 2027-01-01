# Changelog

## Unreleased

- Add `FileEndpoint::read_only()` to refuse writes and deletes and omit their contracts.
- Emit directory URI lists under the request's mounted prefix.
- Support tagged percent-encoded capability paths while preserving literal legacy scopes.
  A malformed tagged deny refuses its action on every path. An older ikigai-fs reads the
  tag as a literal path, so a tagged deny hides nothing there: upgrade before using one.
