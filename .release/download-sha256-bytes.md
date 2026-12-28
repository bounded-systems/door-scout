---
bump: patch
---
`download` returns the SHA-256 of the file's bytes. It was wrong for any file with a byte above 127.
