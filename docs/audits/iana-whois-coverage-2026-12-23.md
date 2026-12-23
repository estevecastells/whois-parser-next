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

Every TLD with a WHOIS host was tried with at least one name. The replies came
through a lookup API, because the audit environment had no access to port 43.
The best outcome of each TLD was:

| Outcome | TLDs | Meaning |
| --- | ---: | --- |
| Record | 555 | The parser reports a registration, as the other source does |
| Absence | 12 | The parser reports that the name is available |
| Undecided | 53 | The reply doesn't tell the state: unsupported TLD, restricted or blocked name, or an unreliable absence |
| Refused | 17 | The server denied or limited the query |
| No reply | 185 | The lookup returned RDAP data or an error, with no WHOIS text |

No reply was read as the opposite of what the other source reports, and no
parser raised an unexpected exception.

Of the 560 records, 534 match the other source in every field that both have.
The fields are the domain, the three dates, the nameservers and the registrar.
The other 26 records differ in:

- The script of an internationalized name: one source uses Unicode and the
  other one punycode. This also affects the nameservers.
- The date of the last update, which isn't in the WHOIS reply of some
  registries, or isn't the same event in RDAP.
- Data that the WHOIS reply doesn't have: dates and registrar in `.gf` and
  `.mq`, nameserver names in `.no`, the registrar in `.samsung`, and the queried
  name in `.cl`.
- Data that is older in WHOIS than in RDAP, in `.ovh` and `.xn--55qw42g`.
- Empty nameserver places, which `.uz` fills with `not.defined`.

In 51 records there is some field that neither source gives. They are listed in
the `fields_empty` column, and were reviewed by hand.

## Servers that deny registered domains

These servers answered that a registered domain doesn't exist:

| Host | Registered domains denied |
| --- | --- |
| `whois.nic.tf` | `nic.tf`, `amazon.tf`, `facebook.tf`, `google.tf` |
| `whois.nic.rugby` | `nic.rugby`, `world.rugby`, `worldcup.rugby` |
| `whois.nic.xn--80aswg` | `nic.xn--80aswg`, `xn--80aswg.xn--80aswg` |

An absence is therefore not evidence by itself. The shared parser of the hosts
without a file of their own reports `:available` only on the 270 hosts that
returned a real record in this audit and never denied a registered domain. The
status is `:unknown` in the other 157.

## Replies without a verdict

Before this audit, about 80 host parsers answered registered or available to
an empty reply, a refusal, a rate limit or a web page, because one state was
defined as the lack of the other one. They now need a response with the shape
of a record, or the text that the registry uses for a missing domain.

## Data and checks

- [`iana-whois-hosts-2026-12-23.csv`](data/iana-whois-hosts-2026-12-23.csv):
  the WHOIS host and the RDAP server of each TLD.
- [`live-whois-observations-2026-12-23.csv`](data/live-whois-observations-2026-12-23.csv):
  the outcome of each name. It has no reply text and no personal data.

`scripts/validate_live_whois.rb` writes the observations from saved replies,
and `scripts/build_icann_hosts.rb` writes the list of hosts from both files.
The specs check that the list is up to date, that every published host has a
parser, that every fixture is read without contradictory states, and that no
host has a verdict for 15 kinds of replies without a record.

## Limits

- One or a few names were tried for each TLD, on a single date.
- The lookup API returned no WHOIS text for most unregistered names of TLDs with
  RDAP, so the absences of those TLDs were not observed.
- The parsers of the 185 TLDs without a reply are checked only with fixtures or
  with the shared ICANN layout.
