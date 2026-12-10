# Changelog

## Unreleased

- Seal metadata versions 1 and 2 load in place. A version 1 `state.enc.meta` is not rewritten, so the writer that produced it can still read the directory. Versions other than 1 and 2 are rejected. A Direct `state.json` with no `genesis` fails and is left unchanged.
