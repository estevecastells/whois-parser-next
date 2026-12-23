# IANA WHOIS coverage and live validation, 2026-12-23

This audit compares the parsers with every TLD of the root zone, and with real
WHOIS replies obtained on 2026-12-23. It is a dated observation. It doesn't
change the pinned top-1,000 baseline of 2026-09-25, and it isn't a claim of
effective coverage or continuous uptime.

## Scope

| Root zone on 2026-12-23 | TLDs |
| --- | ---: |
| All TLDs | 1,435 |
| With a WHOIS host published by IANA | 822 |
| Without a WHOIS host, with RDAP | 542 |
| Without a WHOIS host or RDAP | 71 |

The 822 TLDs share 740 WHOIS hosts, and every one has a parser. The 613 TLDs
without a published host have no WHOIS reply to parse, so they are outside of
what this library can cover.

## Live result

Every TLD with a WHOIS host was tried with at least one name, in two passes on
the same day. The first one used a lookup API. The second one asked the servers
over port 43 for what the first one lacked: a record, an absence, or both. The
best outcome of each TLD was:

| Outcome | First pass | Both passes | Meaning |
| --- | ---: | ---: | --- |
| Record | 555 | 702 | The parser reports a registration, and no other source denies it |
| Absence | 12 | 20 | The parser reports that the name is available |
| Undecided | 53 | 31 | The reply doesn't tell the state: unsupported TLD, restricted or blocked name, or an unreliable absence |
| Refused | 17 | 9 | The server denied or limited the query |
| No reply | 185 | 60 | There was no WHOIS text |

Both a record and an absence were read for 617 TLDs, up from 4. With the parsers
of this version, no reply is read as the opposite of what the other source
reports, and no parser raises an unexpected exception. The port 43 replies did
find both kinds of failures, which are listed below.

Of the 707 records, 680 match the other source in every field that both have.
The fields are the domain, the three dates, the nameservers and the registrar.
The other 27 records differ in:

- The script of an internationalized name: one source uses Unicode and the
  other one punycode. This also affects the nameservers.
- The date of the last update, which isn't in the WHOIS reply of some
  registries, or isn't the same event in RDAP.
- Data that the WHOIS reply doesn't have: dates and registrar in `.gf` and
  `.mq`, the creation and expiration dates in `.ye`, nameserver names in `.no`, the registrar in `.samsung`, and the queried
  name in `.cl`.
- Data that is older in WHOIS than in RDAP, in `.ovh` and `.xn--55qw42g`.
- Empty nameserver places, which `.uz` fills with `not.defined`.

In 55 records there is some field that neither source gives. They are listed in
the `fields_empty` column, and were reviewed by hand.

### Port 43 pass

The collector asked 738 hosts for 1,072 names, with one query at a time and a
pause of 5 seconds for each host, and saved 850 replies. It stopped early in 142
hosts, and none of them was asked again:

| Reason | Hosts |
| --- | ---: |
| Connection reset | 96 |
| Timeout | 28 |
| Connection refused | 6 |
| The host name doesn't resolve | 6 |
| Reply with a refusal or a limit | 6 |

Of the 96 hosts that reset the connection, 94 resolve to only two addresses,
which had answered for other TLDs earlier in the pass. That looks like a limit
of a shared platform. In this pass the pause was for each host name, so it
didn't slow down the queries to hosts that share an address. The collector now
applies the pause, the limit and the stop to each address.

The replies showed these failures, which are fixed:

- `.bj` read a missing domain as registered, and `whois.kr` read a restricted
  name as registered.
- `.je`, `.tc` and `.tn` raised an exception.
- `.ai` didn't read the domain, the dates or the registrar. `.il` didn't read
  the dates or the registrar, and `.th` didn't read the registrar.
- `.ye` didn't recognize its record, which has no status.
- The absence text of 22 hosts with a parser of their own, and several texts
  of the shared parser, weren't recognized.

## Servers that deny registered domains

In the first pass, the lookup of these registered domains said that they don't
exist:

| Host | Registered domains denied |
| --- | --- |
| `whois.nic.tf` | `nic.tf`, `amazon.tf`, `facebook.tf`, `google.tf` |
| `whois.nic.rugby` | `nic.rugby`, `world.rugby`, `worldcup.rugby` |
| `whois.nic.xn--80aswg` | `nic.xn--80aswg`, `xn--80aswg.xn--80aswg` |

Over port 43, the same hosts returned the record of `amazon.tf`, `nic.rugby` and
`nic.xn--80aswg`, so the denials may come from the lookup API and not from the
servers. The other domains weren't asked again. Until they are, the three hosts
don't report availability.

An absence is therefore not evidence by itself. The shared parser of the hosts
without a file of their own reports `:available` only on the 381 hosts that
returned a real record in this audit and have no unresolved denial of a
registered domain. The status is `:unknown` in the other 45.

## Replies without a verdict

Before this audit, about 80 host parsers answered registered or available to
an empty reply, a refusal, a rate limit or a web page, because one state was
defined as the lack of the other one. They now need a response with the shape
of a record, or the text that the registry uses for a missing domain.

## Data and checks

- [`iana-whois-hosts-2026-12-23.csv`](data/iana-whois-hosts-2026-12-23.csv):
  the WHOIS host and the RDAP server of each TLD.
- [`live-whois-observations-2026-12-23.csv`](data/live-whois-observations-2026-12-23.csv):
  the outcome of each name in the first pass. It has no reply text and no
  personal data.
- [`live-whois-observations-2026-12-23-port43.csv`](data/live-whois-observations-2026-12-23-port43.csv):
  the same after the port 43 pass. A new reply replaces the previous outcome of
  the name. The list of hosts comes from this file.

`scripts/validate_live_whois.rb` writes the observations from saved replies,
and `scripts/build_icann_hosts.rb` writes the list of hosts from both files.
The specs check that the list is up to date, that every published host has a
parser, that every fixture is read without contradictory states, and that no
host has a verdict for 15 kinds of replies without a record.

## Limits

- One or a few names were tried for each TLD, on a single date.
- No absence was observed for 185 of the 822 TLDs, and no record for 120.
- The parsers of the 60 TLDs without a reply are checked only with fixtures or
  with the shared ICANN layout.
- For 190 of the 850 port 43 replies there was no second source: the TLD has no
  RDAP server, or it didn't tell the state.
