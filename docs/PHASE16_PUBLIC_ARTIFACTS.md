# Phase 16 public compiled-artifact inventory

## Acquisition result

The bounded pipeline acquired five distinct Class A compiled artifacts from two
independent producers and four releases. It verified publisher hashes where
available, inspected APKiD wheels as ZIP files without installing or executing
package code, and stored all bytes content-addressably. The Mailstrix tag is a
rolling release; the inventory pins the downloaded bytes, API response,
manifest, timestamp, and hashes rather than treating the tag as immutable.

- APKiD 3.2.0 `rules.yarc`, 4,680,816 bytes,
  `fe0e4a98902da8db2bd0623e9aa2df5240265fa4b50642593fadf7f75dfd8e25`.
- APKiD 3.2.0 `trackers.yarc`, 17,475,909 bytes,
  `7b0dfd4d9d07ef0743824d429fb7061377525c94d037b76137efb12f2edb337f`.
- APKiD 3.1.0 `rules.yarc`, 4,602,656 bytes,
  `0bb7b41fbacbb6a32f6aa87aac59b3acfa6b5f7eb255b7e2ef152876cb74a585`.
- APKiD 3.0.0 `rules.yarc`, 4,269,208 bytes,
  `0b7f7e255a93981f86616ff4082251cefaeca5953b5d1149835ce00a9783e893`.
- Mailstrix `compiled.yac`, 53,811,513 bytes,
  `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`.

The APKiD files start with the classic `YARA` signature but do not contain the
YARA 4.5.8 version-21/12 header. They are therefore classified as unsupported
versions without cross-version interpretation. The exact historical layout was
not inferred from those two header bytes.

The Mailstrix header is version 21/12. Its publisher manifest reports libyara
4.5.2, 16,093 rules, 53,811,513 bytes, and generation at
`2026-11-27T23:04:01Z`; its checksum and size match the downloaded asset. The
production ceiling is 32 MiB. A separately bounded 64 MiB structural attempt
failed closed because 1,839,584 relocations exceed the current 1,000,000 limit.
This is a scale-limit result, not evidence of corruption.

The immutable first pass therefore records zero supported production
candidates, four unsupported-version candidates, one resource-limit candidate,
zero semantic recoveries, and zero native runtime validations. No downloaded
compiled artifact was loaded into host libyara.

## Licensing and broader discovery

APKiD is distributed under GPL-3.0 or a commercial license. Mailstrix aggregates
several sources with mixed terms, including Detection Rule License 1.1 and
other upstream restrictions. Phase 16 preserves research copies but does not
redistribute compiled or recovered rule content.

Broader discovery examined YARA Forge release archives, the optional
`compiled.yarc` path documented by Linux Malware Detect, maintained scanning
applications, and public repository/package results. The inspected YARA Forge
assets were source archives, and the investigated Linux Malware Detect path was
not present in the publisher repository. No additional artifact was promoted
based on filename or search-result text alone.

Machine-readable evidence is in `build/phase16/public-artifacts/inventory.json`
and the read-only `build/phase16/public-first-pass.json`.

