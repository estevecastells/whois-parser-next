# Changelog

This project uses [Semantic Versioning 2.0.0](http://semver.org/).

#### Unreleased

- SAFETY: About 80 host parsers no longer answer registered or available to an
  empty reply, a refusal, a rate limit, an error or a web page. They now need a
  response with the shape of a record, or the text of the registry for a missing
  domain. The status of any other text is `:unknown`.
- SAFETY: `.bj` no longer reads a missing domain as registered, and `whois.kr`
  reads a restricted name as reserved.
- SAFETY: `.tf`, `.rugby` and `.xn--80aswg` no longer report availability. On
  2026-12-23 a lookup said "not found" for registered domains of the three.
- ADDED: Every WHOIS host published by IANA on 2026-12-23 (740 hosts, 822 TLDs)
  has a parser. The 426 hosts without a file of their own use a shared parser of
  the ICANN record, which reports availability only on the 381 hosts that
  returned a real record in the audit.
- ADDED: When a registry moves to the ICANN record on the same host, the
  properties that the previous layout can't find are read from the record.
- ADDED: More properties (domain, dates, registrar or nameservers) in the parsers
  of about 60 ccTLD hosts, for the layouts that their servers use now.
- ADDED: The absence texts that 22 more hosts with their own parser sent on
  2026-12-23, the record of `.ye`, and more properties of `.ai`, `.il` and `.th`.
- CHANGED: Some properties that raised `Whois::AttributeNotSupported` in those
  parsers now return a value, or `nil` when the reply doesn't have it.
- FIXED: `whois.nic.bank` no longer overflows the stack with a reply that it
  doesn't recognize, and `whois.ati.tn` returns all the nameservers.
- FIXED: The current replies of `.tc`, and the ones for a missing domain of `.je`
  and `.tn`, no longer raise `Whois::ParserError`.
- TESTED: The specs run in UTC, whatever the time zone of the machine is.
- TESTED: New specs check every host with 15 kinds of replies without a record,
  read every fixture, and compare the list of hosts with the dated IANA data.
  `scripts/validate_live_whois.rb` compares real replies with a second source.
- EVIDENCE: The [2026-12-23 audit](docs/audits/iana-whois-coverage-2026-12-23.md)
  got a real record from 702 of the 822 TLDs. It lists what could not be observed.

#### Release 0.4.10 (2026-11-02)

- SAFETY: A response no longer keeps a scanner looping forever. A reply cut
  off right after a disclaimer or notice header, with no final newline (for
  example a Verisign body of just `TERMS OF USE:`, or the CIRA, `.ie`, ATI,
  SX, PIR and configured Afilias disclaimers), made the tokenizer report
  success without consuming input, so parsing never finished. The scanner now
  raises `Whois::ParserError` when tokens stop consuming input, while still
  allowing the short in-place state changes some scanners use to close a
  section.
- SAFETY: The `whois.iana.org` scanner matches repeated field keys literally.
  A key taken from the response was used as a regular expression, so a key
  such as `()|^` matched without consuming input and looped forever. Contact
  handles in the `.fr`-family, `.br` and `.ua` parsers are also matched
  literally instead of as patterns.
- TESTED: `spec/whois/scanners/progress_spec.rb` covers each truncated
  prefix and the regex-shaped IANA keys under a deadline.

#### Release 0.4.9 (2026-10-25)

- ADDED: Added `registrar`, `registrant_contacts` and `technical_contacts` to
  the `whois.aeda.net.ae` (`.ae`) parser. The registrar comes from the
  `Registrar ID` and `Registrar Name` lines. Each contact comes from the
  `<Role> Contact ID`, `Name` and `Organisation` lines. The registry publishes
  no contact email over port 43; the `Contact Email` line of the legacy layout
  only pointed to the web WHOIS, so it is not read. `admin_contacts` is not
  supported because responses carry no admin contact. No-data responses yield
  no registrar or contact, and blacklisted responses raise
  `Whois::ResponseIsThrottled`.
- EVIDENCE: On 2026-10-24 a single lookup of `google.ae` on
  `whois.aeda.net.ae` (TCP/43) returned the registrar, registrant and technical
  contact lines in the new `current_contacts_registered.txt` fixture
  (unmodified, CRLF preserved; it holds organisation and role data only, no
  personal data).
- FIXED: The `whois.registry.qa` (`.qa`, `.com.qa` and the other `.qa`
  second-level zones) parser raised `Whois::ParserError` on every current
  response. The registry now opens each reply with the instructions of its web
  lookup form and closes it with a copyright, terms of use and query limit
  notice; the parser skips both. Current records also renamed their lines:
  `Registrar` replaces `Registrar ID` and `Registrar Name`, `Domain Status`
  (an EPP code followed by its ICANN URL) replaces `Status`, and
  `Registrant Name` and `Tech Name` replace the `<Role> Contact ID/Name/Email`
  lines. The parser reads both layouts: `status` returns the EPP codes,
  `registered?` no longer requires the legacy `Status` line, and the registrar
  and contacts carry a name only, because current records publish no
  registrar ID, contact ID or email.
- EVIDENCE: On 2026-10-24 single lookups on `whois.registry.qa` (TCP/43)
  returned the registered `google.qa` and `ooredoo.com.qa` responses and the
  `No Data Found` responses for one generated unregistered name in each zone,
  stored unmodified (CRLF preserved) as the new `current_status_registered.txt`,
  `current_com_qa_status_registered.txt`, `current_status_available.txt` and
  `current_com_qa_status_available.txt` fixtures. The registered fixtures hold
  role and organisation names only, no personal data. The 2026-09-19 probes
  that received empty responses no longer reproduce.

#### Release 0.4.8 (2026-10-24)

- ADDED: Added `registrant_contacts` to the `whois.trabis.gov.tr` (`.tr`)
  parser. The `** Registrant:` block yields the name, and the email when one is
  published. Address, city, country, phone and fax are read only from the fully
  published eight-line layout, because hidden fields ("Hidden upon user
  request") shorten the block. Fully hidden blocks, no-match responses and
  throttled responses yield no contact.
- EVIDENCE: Bounded 2026-10-22 observations of `whois.trabis.gov.tr` returned a
  fully published registrant block, a block with only the name visible
  (`google.com.tr`), a fully hidden block, and the `No match found` response.
  The fully published and fully hidden fixtures are redacted: the registrant
  name, address and email, the domain name and the name servers are replaced
  with placeholders while the line layout and whitespace are preserved.
- FIXED: The `whois.aeda.net.ae` (`.ae`) parser no longer reports the
  registry's rate-limit reply ("BLACKLISTED: You have exceeded the query limit
  ...") as registered. `registered?` was the negation of `available?`, so any
  reply other than an explicit absence marker counted as a registration. The
  parser now includes `RegistryResponseSafety` and treats the `BLACKLISTED:`
  reply as throttled, so status, availability and registration raise
  `Whois::ResponseIsThrottled`. Empty and access-denied replies now raise
  `Whois::ResponseIsUnavailable` instead of counting as registered.
- EVIDENCE: On 2026-10-22, after a bounded series of lookups, `whois.aeda.net.ae`
  answered every query from the client network, including `google.ae` and
  generated unregistered names, with the single `BLACKLISTED:` line in the new
  `response_blacklisted.txt` fixture (unmodified). Earlier the same day,
  registered names and generated unregistered names returned the regular
  registered and `No Data Found` responses.

#### Release 0.4.7 (2026-10-19)

- ADDED: Added strict parsing for the official `.gt` and `.com.gt` web WHOIS
  response. Registration requires one result heading with a single valid domain
  and `ACTIVO`; absence requires one `alert alert-danger` result with the same
  domain and the registry's exact `no está registrado` marker. Duplicate,
  contradictory, malformed, mismatched, incomplete, denied, throttled, or
  challenge responses remain non-positive. The parser ignores scripts, styles,
  comments, and unrelated page content; contacts and dates are not parsed.
- EVIDENCE: The official UVG registry lookup is
  [`whois.php?dn=...`](https://www.gt/sitio/whois.php?dn={domain}). Bounded
  2026-10-19 observations returned registered results for `google.gt` and
  `google.com.gt`, and exact absence results for generated eight-letter names
  under both suffixes. The registry's
  [policy](https://www.gt/sitio/registration_policy.php?lang=en) limits lookup
  to individual names rather than lists of registered names. Regression
  examples use only minimal synthetic HTML. This is a web WHOIS source; no
  TCP/43 or RDAP service is claimed. See the
  [dated evidence report](docs/audits/guatemala-web-whois-2026-10-19.md).

#### Release 0.4.6 (2026-10-19)

- ADDED: Added `.ga` parsing for ANINF's current French WHOIS response, requiring
  one valid domain, `Statut: actif`, and a parseable creation date; absence
  requires the exact `%% NOT FOUND` marker. Added `.jo` parsing for a single
  valid domain with a creation date and `Domain Status: Active`; absence
  requires the exact quoted-name `No match for domain` response and matching
  echoed domain.
- UPDATED: `.sx` recognizes the current CIRA EPP statuses
  `clientDeleteProhibited` and `clientTransferProhibited`, plus the exact
  `Not found: <name>` absence response, while retaining its legacy format.
  Duplicate, contradictory, malformed, or incomplete evidence remains
  unknown; explicit denials and throttling remain blocked.
- SAFETY: `.il` no longer treats a missing status as absence. Production
  registered and absent queries returned the same 790-byte disclaimer-only
  reply without an absence marker. Absence now requires the exact
  `% No data was found to match the request criteria.` marker; registration
  requires one valid domain and one `Transfer Locked` or `Transfer Allowed`
  status. Empty, denied, throttled, duplicate, mixed, or incomplete replies
  remain unknown. This corrects false absence; `.il` coverage remains
  unverified.
- EVIDENCE: Bounded production-host and managed-proxy checks on 2026-10-19 UTC
  observed registered and absent replies for all three hosts. IANA lists
  `whois.nic.net.jo` for [`.jo`](https://www.iana.org/domains/root/db/jo.html)
  and `whois.sx` for [`.sx`](https://www.iana.org/domains/root/db/sx.html).
  IANA has no WHOIS listing for `.ga`; ANINF's current [official
  webWHOIS](https://whois.nic.ga/) and [registration
  policy](https://www.mon.ga/policy/registry_policies.pdf) establish its provenance.
  The `.ga` and `.sx` source terms restrict circulation or use of WHOIS data,
  so the repository fixtures are synthetic technical-shape controls, not
  copies of the captured replies. See the fixture README for details.

#### Release 0.4.5 (2026-10-18)

- ADDED: Added current CoCCA response parsing for `.bf`, `.td`, and `.mr`,
  requiring one valid domain identity and an exact `active` or `ok` EPP
  registration state. `.bf` accepts `Domain Status: No Object Found`; `.td`,
  `.mr`, and `.kn` require the exact absence line
  `The queried object does not exist: No Object Found`. `.kn` also recognizes
  its current CoCCA response while retaining the legacy format. Mixed or
  incomplete replies remain unknown.
- ADDED: Added strict `.mc` parsing: registration requires one valid domain,
  `Status: ACTIVE`, and a parseable `Created` value; absence requires the exact
  `>> No data found for domain : <name>` line. Malformed or mixed replies
  remain unknown.
- SAFETY: `.ws` recognizes the current `Domain Name` and `Creation Date` format
  while preserving the legacy `Domain Created` format and exact absence
  response. Invalid, inconsistent, or duplicate fields remain unknown.
- EVIDENCE: IANA lists the official hosts `whois.registre.bf`, `whois.nic.td`,
  `whois.nic.mr`, `whois.nic.kn`, `whois.nic.mc`, and `whois.website.ws` for
  [`.bf`](https://www.iana.org/domains/root/db/bf.html),
  [`.td`](https://www.iana.org/domains/root/db/td.html),
  [`.mr`](https://www.iana.org/domains/root/db/mr.html),
  [`.kn`](https://www.iana.org/domains/root/db/kn.html),
  [`.mc`](https://www.iana.org/domains/root/db/mc.html), and
  [`.ws`](https://www.iana.org/domains/root/db/ws.html). Production-host queries
  on 2026-10-18 observed registered and absent pairs for `.bf`, `.td`, `.mr`,
  `.kn`, and `.mc`. Local-network queries observed both `.ws` states; the
  production-proxy query confirmed a registered response only, so a production
  registered/absent pair remains unverified. Committed examples are minimal
  synthetic technical-shape controls without contact details.
- TESTED: The full suite passes 7,074 examples with 0 failures on Ruby 3.2.2
  and 3.4.5. Final package smoke and supported-Ruby CI remain release gates.

#### Release 0.4.4 (2026-10-18)

- ADDED: Added parsers for the current `.gh` and `.do` CoCCA WHOIS response
  shapes, including exact EPP registration states and `No Object Found`
  absence responses. Added `.vu` handling for registered records and the exact
  GoDaddy `No Data Found` response. Domain identity checks remain strict, and
  mixed or ambiguous replies remain unknown.
- FIXED: Scope JWhois `NO OBJECT FOUND!` blocks to the named object. Missing
  contact objects no longer make a domain with registered record data appear
  available; absence requires one exact domain-object response. Malformed or
  mixed domain absence remains unknown. Added two regression examples.
- EVIDENCE: IANA lists `whois.nic.gh`, `whois.nic.do`, and `whois.dnrs.vu`
  for [`.gh`](https://www.iana.org/domains/root/db/gh.html),
  [`.do`](https://www.iana.org/domains/root/db/do.html), and
  [`.vu`](https://www.iana.org/domains/root/db/vu.html). IANA lists
  `whois.mediaserv.net` for [`.mq`](https://www.iana.org/domains/root/db/mq.html).
  The `.gh`, `.do`, and `.vu` fixtures are minimal synthetic shape controls;
  the `.mq` regression uses an inline synthetic response. Live response
  originals and personal contact details are not included.
- TESTED: The full suite passes 7,054 examples with 0 failures on Ruby 3.2.2
  and 3.4.5. Package smoke passes on both versions. The supported-Ruby CI
  matrix is the release gate.

#### Release 0.4.3 (2026-10-18)

- ADDED: Add the official `.ls` WHOIS parser for the registered `domain`,
  `registered`, and `expire` fields and the registry's exact generated-name
  absence response. Mixed and incomplete replies remain unknown.
- UPDATED: Recognize the current `.ax` dotted-field registered format and
  exact `Domain not found` absence marker. For `.ki`, `.bi`, and `.ci`, accept
  current CoCCA EPP status and absence shapes only with a single valid domain
  identity; contradictory or malformed replies remain unknown.
- EVIDENCE: IANA lists the WHOIS hosts for [`.ki`](https://www.iana.org/domains/root/db/ki.html),
  [`.bi`](https://www.iana.org/domains/root/db/bi.html),
  [`.ci`](https://www.iana.org/domains/root/db/ci.html),
  [`.ax`](https://www.iana.org/domains/root/db/ax.html), and
  [`.ls`](https://www.iana.org/domains/root/db/ls.html). CoCCA fixtures are
  synthetic technical-shape controls because record redistribution is
  restricted; `.ax` and `.ls` fixtures contain reduced technical excerpts.
- TESTED: The focused suite passes 84 examples. The full suite passes 7,040
  examples with 0 failures on Ruby 3.2.2 and 3.4.5; package smoke passes on
  both and loads every packaged parser. The 633-file gem contains the CoCCA
  helper and `.ls` parser and has no native extensions. Supported-Ruby CI
  passed on Ruby 3.2, 3.3, 3.4, and 4.0.7 for implementation commit
  `7b32576500609aecd8f69b9ae7941bdd41213647` (run 39172234679).

#### Release 0.4.2 (2026-10-18)

- SAFETY: `.ma` accepts the observed `active https://icann.org/epp#active`
  status as registered only with exactly one valid `.ma` domain name and no
  contradictory absence marker. Incomplete, multiple-domain, or mixed replies
  remain unknown.
- SAFETY: `.sh` accepts the exact `Domain not found.` response as absence while
  retaining the legacy `NOT FOUND` marker. Partial text, repeated absence
  markers, record data mixed with absence, and error replies do not become
  available.
- EVIDENCE: The `.ma` active-state meaning is documented by
  [Registre.ma](https://www.registre.ma/language/en/domain-name/e-statuts);
  IANA lists `whois.registre.ma` for `.ma` and `whois.nic.sh` for `.sh`
  ([`.ma`](https://www.iana.org/domains/root/db/ma.html),
  [`.sh`](https://www.iana.org/domains/root/db/sh.html)). Only minimal public
  technical fields and synthetic ambiguity cases are used in tests; no
  personal response data is included.
- TESTED: The full suite passes 7,024 examples with 0 failures on Ruby 3.2.2
  and 3.4.5. The package smoke check passes on both versions.

#### Release 0.4.1 (2026-10-17)

- SAFETY: `.lu` records are registered only when the response contains a
  domain name and an exact `domaintype: ACTIVE` field. The exact existing
  absence marker is accepted only without a record; mixed, incomplete, or
  ambiguous replies remain unknown.
- SAFETY: `.lu` query-rate limits, including the registry's repeated-percent
  `%% Maximum query rate reached` response, raise a throttled-response error
  even when the reply also contains a domain record or absence marker.
- TESTED: The parser suite passes 7,016 examples with 0 failures and the
  package smoke check passes on Ruby 3.2 and 3.4.5.
- EVIDENCE: The [2026-10-17 DomScan audit](docs/audits/domscan-whois-usage-2026-10-17.md)
  documents the fixed false-availability path and explains why its fixture
  overlap and bounded replay do not establish 99% live accuracy.

#### Release 0.4.0 (2026-09-29)

- ADDED: Expanded and tightened first-class parsing for current official WHOIS
  hosts used by the pinned DomScan high-demand cohort. New parser examples
  include `.biz`, `.click`, `.gift`, `.help`, `.homes`, `.ie`, `.org`, and
  `.dk`; updated parser examples include `.mn`, `.cl`, `.eu`, `.giving`, `.id`,
  `.mx`, `.love`, `.link`, `.icu`, `.lat`, `.to`, and `.open`. The audit tracks
  all 153 suffixes with more than five observed endpoint requests (44,402
  request items), with 94 registered/absence regression pairs and no
  parser-pending rows. Restricted registry cases use minimal synthetic
  fixtures. The audit keeps RDAP-only, retired, unsupported, and restricted
  cases as separate outcomes; see the [full audit](docs/audits/domscan-whois-usage-2026-09-28.md)
  for per-suffix evidence and route limitations.
- SAFETY: Registration and absence require exact registry evidence. Denied,
  throttled, malformed, incomplete, or contradictory responses do not become
  positive registration or availability results. Unknown and unsupported
  responses remain distinct from authoritative absence.
- CLARIFIED: `.uk` remains a temporary WHOIS exception based on Nominet's
  guidance that `whois.nic.uk` continues through 2027-02-09, despite IANA's
  RDAP-only listing. The release tests current registered and absence response
  shapes; DomScan's audited 30-day snapshot contained no traditional `.uk`
  WHOIS calls.
- SAFETY: `.open` registration is restricted by the registry's
  [registration policy](https://web.aexp-static.com/content/dam/amex/us/staticassets/pdf/nic/Registry-Policies-OPEN.pdf).
  A synthetic complete-record test checks the exact `nic.open` registered
  shape. `No Data Found` remains unknown, and this release makes no
  public-availability claim for `.open`.
- TESTED: The integrated parser suite passes 7,001 examples with 0 failures;
  the pinned-cohort coverage audit passes 3 examples with 0 failures. The
  linked audit records the separate DomScan route checks and their local,
  unreleased status.

#### Release 0.3.2 (2026-09-25)

- ADDED: Added host-keyed parsers for the current IANA-listed WHOIS hosts for
  `.mu` (`whois.tld.mu`), `.africa` (`whois.nic.africa`), and `.sr`
  (`whois.sr`). These parsers recognize the documented current registered and
  authoritative-absence response shapes, while empty, denied, throttled, and
  ambiguous responses remain non-positive.
- LIMITATION: The pinned `whois` 6.0.3 client routes `.mu` and `.africa` to
  different hosts and has no `.sr` mapping. The new parsers are selected only
  for response parts keyed to their IANA-listed hosts; this release does not
  add default-client routing or claim effective application coverage for
  these TLDs.
- CORRECTION (2026-09-25): The corrected top-1,000 scorecard retracts the
  previously published 175-pair total. Its bounded rowwise crosswalk
  reproduces 130 directly traceable report-pair observations, with 31 package
  rows remaining detail-insufficient. The later `.top`, `.uz`, and `.sa`
  scorecard follow-ups, and the `.mu`, `.africa`, and `.sr` host-specific
  reports in this release, remain outside that pinned baseline. These are
  audit-evidence counts, not parser coverage or an effective-coverage rate.
- EVIDENCE: [`.mu` and `.africa` current-host report](docs/audits/top-201-250-current-host-followup-2026-09-25.md),
  [`.sr` current-host report](docs/audits/topdomains-251-275-sr-followup-2026-09-25.md),
  and [corrected scorecard](docs/audits/top-1000-effective-coverage-scorecard-2026-09-25.md).

#### Release 0.3.1 (2026-09-25)

- ADDED: Added paired registered and exact authoritative-absence parsing for
  `.ma` and `.hn`. Empty and denied replies remain unavailable, rate limits
  remain throttled, and conflicting or incomplete replies remain unknown.
- FIXED: Corrected `.pk` parsing for PKNIC's observed indented response
  fields. Registration and availability still require explicit markers;
  incomplete or conflicting replies remain unknown, and denied or throttled
  replies remain non-positive.
- EVIDENCE: [Current `.ma` and `.hn` responses](docs/audits/top-126-150-tlds-2026-09-19.md)
  and [production-shaped `.pk` responses](docs/audits/top1000-es-pk-shop-dev-app-2026-09-25.md).


#### Release 0.3.0 (2026-09-25)

- ADDED: Added evidence-backed `.top` registration and exact authoritative
  absence parsing. `.us` now recognizes registration evidence while keeping
  the registry's non-authoritative `No Data Found` response unknown.
- ADDED: Added conservative `.pk` parsing for exact PKNIC registered and
  explicitly available responses. The standard `whois` 6.0.3 mapping selects
  a legacy web adapter, and `Whois::Client.new(host: ...)` cannot override
  that adapter. DomScan needs a fixed-host port-43 route through its managed
  relay before `.pk` counts as effective coverage.
- ADDED: Tightened `.uz` and `.sa` parsing against current registered and
  exact authoritative-absence responses. `.uz` reserved names remain
  `:reserved`, not registered or available. Added a conservative `.ge` parser
  for exact registered and absence responses from IANA's `whois.nic.ge` host;
  `whois` 6.0.3 defaults `.ge` to `whois.registration.ge`, so a fixed-host
  route is still required before counting it as effective coverage.
- SAFETY: Kept blocked, empty, and ambiguous `.ch` responses unknown, and
  added unavailable-only handling for explicit unsupported responses from
  `.digital`, `.email`, `.live`, `.media`, `.network`, and `.services`.
- DOCS: Added a scorecard for 1,000 observed TLD strings from the ICANN DNS
  Magnitude snapshot dated 2026-09-12. The original scorecard stated 175
  paired rows and excluded the Top 100, whose summary labels do not expose
  row-level evidence pairs. See the dated correction below; the scorecard
  does not claim 1,000 effective WHOIS integrations or a single
  effective-coverage rate.
- CORRECTION (2026-09-25): A rowwise crosswalk could not reproduce the
  originally published 175-pair claim. The corrected scorecard and bounded
  evidence ledger identify 130 directly traceable snapshot pair observations
  and 31 package rows with insufficient row-level detail; later `.top`,
  `.uz`, and `.sa` pairs are recorded separately. These are report evidence
  counts, not effective parser coverage.
- SOURCES: The audit notes link to the [ICANN DNS Magnitude
  snapshot](https://magnitude.research.icann.org/historic/20260912.full.html),
  [IANA `.top`](https://www.iana.org/domains/root/db/top.html),
  [IANA `.us`](https://www.iana.org/domains/root/db/us.html),
  [IANA `.ch`](https://www.iana.org/domains/root/db/ch.html),
  [IANA `.pk`](https://www.iana.org/domains/root/db/pk.html), and the
  [official PKNIC site](https://www.pknic.net.pk/). The
  [rank 104-105 report](docs/audits/top-101-125-tlds-2026-09-19.md) cites
  [IANA `.uz`](https://www.iana.org/domains/root/db/uz.html),
  [UZINFOCOM](https://www.cctld.uz/),
  [IANA `.sa`](https://www.iana.org/domains/root/db/sa.html), and
  [IANA `.ge`](https://www.iana.org/domains/root/db/ge.html).
- EVIDENCE: [Top-1,000 scorecard](docs/audits/top-1000-effective-coverage-scorecard-2026-09-25.md),
  [current `.top`/`.us` observations](docs/audits/top-us-current-2026-09-25.md),
  [`.pk` routing and registry evidence](docs/audits/top1000-es-pk-shop-dev-app-2026-09-25.md),
  and [rank 101-125 follow-up evidence](docs/audits/top-101-125-tlds-2026-09-19.md).


#### Release 0.2.0 (2026-09-25)

- ADDED: Extended the usage-ranked audit and parser work through 1,000 ICANN
  DNS Magnitude TLD strings from the 2026-09-12 snapshot.
- CLARIFIED: The 1,000 rows are observed TLD strings, not 1,000 guaranteed
  working registries or domain-availability results. The audit keeps verified
  parser evidence, explicit unavailable or unsupported responses,
  unknown or unresolved endpoints, and classification-only rows distinct.
- ADDED: Preserved the source manifest, verification evidence, planning
  inventory, and five implementation-package reports for ranks 301-1000.
- TESTED: The combined parser and audit suite passes 6,768 examples with 0
  failures on Ruby 3.2.2 and 3.4.5.


#### Release 0.1.0 (2026-09-19)

- CHANGED: Continued the project as `whois-parser-next`, with the original MIT
  license, attribution, and Git history preserved.
- CHANGED: Established Ruby 3.2 as the minimum supported version and refreshed
  the maintained dependency range.
- TESTED: Verified CI support through Ruby 4.0.7; Ruby 3.2 remains the minimum
  supported version.
- ADDED: Audits and regression fixtures for current registry responses.
- ADDED: Documented the 2026-09-19 usage-ranked audit through rank 300, using the ICANN DNS
  Magnitude snapshot dated 2026-09-12 and generated 2026-09-18, retaining
  source daily-rank positions and classifying `.arpa` outside registrable-domain
  parser scope.
- TESTED: The combined audit suite passes 6,640 examples with 0 failures.
- PACKAGING: The published gem is runtime-only, containing the library and
  essential documentation while excluding tests, fixtures, and repository
  automation.


#### Release 2.0.0

- CHANGED: Minimum Ruby version 2.6

- FIXED: Addressed security issues with eval and YAML.load. Thanks Francis Beaudoin


#### Release 1.2.0

- CHANGED: Updated .ORG parser to the latest response (GH-98, GH-97). [Thanks @talarini]
- CHANGED: Updated .IO, .AC, .SH, .TM parsers to the latest response.
- CHANGED: Renamed WhoisDomainKg to WhoisKg (GH-48)


#### Release 1.1.0

- NEW: Added .FM parser (GH-74). [Thanks @thomas07vt]
- NEW: Added .BR parser contacts (GH-31). [Thanks @forain]

- CHANGED: Updated WhoisAi to WhoisNicAi.
- CHANGED: WhoizBiz to the new response (GH-73). [Thanks @thomas07vt]
- CHANGED: WhoizNicSt to the new response (GH-72). [Thanks @fturmel]
- CHANGED: WhoisRegistryNetZa to the new response (GH-43). [Thanks @sheldonh]

- FIXED: Bug where .EU domain property had double .eu suffix (GH-63).
- FIXED: Fix scanning issue with .ca when keys have no value (GH-36).


#### Release 1.0.1

- CHANGED: Updated GoDaddy parser to the new response (GH-60).
- CHANGED: Updated Donuts parser to the new response. It looks like Donuts is now more compliant with base ICANN parser.
- CHANGED: Updated Verisign parser to the new response (GH-57). [Thanks @phcyso]
- CHANGED: Updated .BR parser to the new response (GH-51). [Thanks @otaviojr]
- CHANGED: Add support for :expires_on to base_nic_fr (GH-54). [Thanks @yastupin]


#### Release 1.0

**1.0.0-beta2**

- NEW: Added whois.cdmon.com parser (GH-27). [Thanks @sfumanal]

- FIXED: Fix for Record#respond_to?(:available?) (GH-28, GH-29, GH-30). Thanks [@marcandre]

**1.0.0-beta1**

Initial import from the `whois` library.

- NEW: whois.dk-hostmaster.dk parser now recognizes throttled responses (whois/GH-382). [Thanks @troelskn]
- NEW: Safer time parsing (GH-18). [Thanks @davidcornu]
- NEW: Detect reserved .INFO domains (whois/GH-468).

- CHANGED: whois.audns.net.au removed the registrar ID field (GH-20, GH-21). Thanks [@afoster]
- CHANGED: Updated .JOBS from obswhois.verisign-grs.com to whois.nic.jobs (GH-23).
- CHANGED: Updated .PRO from whois.dotproregistry.net to whois.afilias.net (GH-24).
