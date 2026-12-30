---
'@modelcontextprotocol/core-internal': patch
'@modelcontextprotocol/client': patch
'@modelcontextprotocol/server': patch
---

Fix two edge cases in `Mcp-Param-*` and `Mcp-Name` header handling. The 10-character value `=?base64?=`, where the Base64 sentinel prefix and suffix overlap, is now treated as plain text instead of an empty Base64 sentinel, so it no longer decodes to `""` or matches an empty body value. Property lookup for `x-mcp-header` paths now reads only own properties of plain objects, so an omitted argument named like an `Object.prototype` member (`toString`, `constructor`) or an `Array` member (`length`) is treated as absent.
