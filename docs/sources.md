# Data sources

- [MaxMind](#maxmind)
- [Databases from other vendors](#databases-from-other-vendors)
- [Lists for `asn_file`](#lists-for-asn_file)
- [Without an Anonymous IP database](#without-an-anonymous-ip-database)

## MaxMind

The matchers are built for MaxMind's databases, tested against MaxMind's
test file for every edition below, and run in production on the free
GeoLite2 editions. The type check at load accepts the editions marked and
refuses the rest.

| Edition | Cost | `geoip_country` | `geoip_subdivision` | `geoip_asn` | `geoip_anonymous` | Notes |
|---|---|---|---|---|---|---|
| GeoLite2 Country | free | yes | - | - | - | |
| GeoIP2 Country | paid | yes | - | - | - | |
| GeoLite2 City | free | yes | yes | - | - | |
| GeoIP2 City | paid | yes | yes | - | - | |
| GeoLite2 ASN | free | - | - | yes | - | |
| GeoIP2 ISP | paid | - | - | yes | - | |
| GeoIP2 Enterprise | paid | yes | yes | yes | - | ASN under `traits` |
| GeoIP Country Shield | paid | yes | - | - | - | see 1 |
| GeoIP City Shield | paid | yes | yes | - | - | see 1 |
| GeoIP Enterprise Shield | paid | yes | yes | yes | - | see 1 |
| GeoIP2 Anonymous IP | paid | - | - | - | yes | |
| GeoIP Anonymous Plus | paid | - | - | - | yes | carries confidence |
| GeoIP2 IP Risk | paid | - | - | - | yes | carries confidence and risk |
| GeoIP Residential Proxy | paid | - | - | - | - | see 2 |
| GeoIP Regions | paid | - | - | - | - | see 2 |
| GeoIP2 Connection Type | paid | - | - | - | - | see 2 |

1. The Shield editions carry the same records as their plain
   counterparts plus the addresses MaxMind removes from those on privacy
   opt-out requests. MaxMind licenses them for fraud prevention,
   compliance, and security use only, by arrangement rather than
   download. They load the same way.
2. Nothing the matchers read today. Residential Proxy carries a
   confidence score and none of the anonymizer flags, Regions carries
   country and subdivisions with confidence scores, and Connection Type
   (cable, cellular, corporate, satellite) carries one field. These are
   tested just to check that each is refused by name.

## Databases from other vendors

Other vendors are not supported, and results here are provided for
convenience. Results may change with any update on their side.

The matchers read MaxMind's GeoIP2 record layout: `country.iso_code`,
`subdivisions[].iso_code`, `autonomous_system_number`, and the `is_*`
anonymizer flags. A file that uses that layout will work regardless of who
built it.

| File | License | Matcher | Seems to work | Notes |
|---|---|---|---|---|
| DB-IP Lite [Country][dbip-country] | CC BY 4.0 | `geoip_country` | yes | |
| DB-IP Lite City | CC BY 4.0 | `geoip_subdivision` | **no** | see 1 |
| DB-IP Lite [ASN][dbip-asn] | CC BY 4.0 | `geoip_asn` | yes | |
| IP2Location LITE [DB1][ip2l-db1] | CC BY-SA 4.0 | `geoip_country` | yes | |
| IP2Location LITE [DB11][ip2l-db11] | CC BY-SA 4.0 | `geoip_subdivision` | yes | MMDB only, see 2 |
| IP2Location LITE [ASN][ip2l-asn] | [proprietary][ip2l-terms] | `geoip_asn` | yes | |
| IP2Location [IP2Proxy LITE PX10][ip2proxy] | [proprietary][ip2l-terms] | `geoip_anonymous` | yes | public proxies only, see 3 |
| Geoacumen [Country][geoacumen] | Apache-2.0 | `geoip_country` | yes | as of Oct 26 2026 |
| sapics [user-country, server-country][sapics-country] | PDDL | `geoip_country` | yes | as of Oct 29 2026 |
| sapics [origin-asn][sapics-asn] | PDDL | `geoip_asn` | yes | |
| IPLocate.io free databases | CC BY-SA 4.0 | any | **no** | own schema, see 4 |
| [open-anonymous-ip][openanonip] | CC0, MIT | `geoip_anonymous` | yes | experimental, see 5 |

All MMDB format, checked with October 2026 files.

1. Subdivision names without ISO 3166-2 codes, so `geoip_subdivision`
   matches nothing and `{geoip.subdivision}` is always empty.
2. Carries ISO 3166-2 codes in their MMDB, not in their CSV, so don't
   convert it yourself.
3. The LITE edition lists public proxies only, so every address carries
   the same two flags, `anonymous` and `public_proxy`. `type vpn` or
   `type tor` match nothing. Use `type anonymous` as a block-all-known-
   proxies switch.
4. Own record layout (e.g. `country_code`). Unusable.
5. Built by the plugin author. Experimental, and may change or go away.

#### Checking a file yourself

Use MaxMind's [`mmdbinspect`](https://github.com/maxmind/mmdbinspect):
`mmdbinspect -db file.mmdb 216.160.83.56`. Other databases should work
if the record has `country` with `iso_code` inside for `geoip_country`,
`subdivisions` whose entries have `iso_code` for `geoip_subdivision`,
`autonomous_system_number` for `geoip_asn`, or `is_anonymous` and its
siblings for `geoip_anonymous`. YMMV.

## Lists for `asn_file`

Any list of autonomous system numbers loads as published. Several paths can
go on one `asn_file` line, or on separate lines. The plugin will accept UTF-8
text in the following forms:

- plain numbers (`14061`)
- numbers with names (`AS14061 DigitalOcean, LLC` or `14061 # DigitalOcean`)
- CSV with a header (`ASN,Entity`, `rank,asn,name`, or `#;ASN;...` on a ranked
  list)
- Spamhaus ASN-DROP's JSON lines (`{"asn":14061,...}`), or a JSON array
- Cloudflare expressions (`(ip.geoip.asnum in { 14061 16509 })`)

None of the forms is preferred, use whichever one you like.

A number is an ASN when something defines it: the JSON member, the expression,
the header's column, or an `AS` prefix. Otherwise a bare number at the start
of each line, or a one-line file with many numbers. `#` and `//` start a
comment anywhere, a line starting with `;` is a comment, and blank lines are
skipped.

The parser accepts these names for a JSON key or a CSV header column: `asn`,
`as_number`, `as_num`, `asnum`, and `autonomous_system_number`. Letter case,
`_`, and `-` are ignored, so `asNumber` and `AS-Number` work too. A CSV header
may also say `AS`. A JSON key named `as` is not read, because it often holds a
name rather than a number. A record with two of these keys will throw an error.

Anything not accepted is an error at load, naming the file and line, and the
config is refused. Some refusal examples: a line with two bare numbers and
nothing to say which is the ASN, a line with no number, a bare value in a JSON
list or between JSON lines (`[{"asn":14061}, 16509]`), a file over 8 MiB,
binary data, or an expression with `ne` or `not` (which would invert the list).
A ranked list needs its header, and inside a `;`-delimited table a `; note`
line is a row, not a comment.

| List | Format | ASNs | Stands in for |
|---|---|---|---|
| Spamhaus [ASN-DROP][asndrop] | JSON lines | 443 | nothing else, operators with a bad reputation |
| X4BNet [datacenter][x4b-dc] | `AS1234 # name` | 934 | `geoip_anonymous { type hosting }` |
| X4BNet [vpn][x4b-vpn] | `AS1234 # name` | 16 | `type vpn`, for VPNs that run their own network |
| brianhama [bad-asn-list][bah] | CSV, `ASN,Entity` | 723 | `type hosting`, with names |
| bountyyfi [bad-asn-list][bfi] | `AS1234 Name` | 2,213 | `type hosting`, larger fork of the above |

These were checked in October 2026, counts are distinct ASNs at that time.

## Without an Anonymous IP database

MaxMind's Anonymous IP database is paid. For serious work, use it.

If paid data is not an option, [open-anonymous-ip][openanonip] is a free one
by the plugin author, built from various free and open sources, carrying `tor`,
`hosting`, `vpn`, `public_proxy`, and `residential_proxy` in one MMDB, rebuilt
daily. It is experimental, and may change or go away.

If you would rather not depend on an experimental project, this is how
to roll your own for each `type` from other free sources:

| `type` | Free substitute | Where | Coverage |
|---|---|---|---|
| `hosting` | X4BNet [datacenter ASNs][x4b-dc], brianhama or bountyyfi [bad-asn-list][bah] | `geoip_asn` + `asn_file` | good, hosting is a property of the network, so ASN is the natural key |
| `vpn` | X4BNet [VPN ASNs][x4b-vpn] | `geoip_asn` + `asn_file` | thin, 16 providers that run their own network. Most VPN exits sit in hosting space, so the hosting list catches them, along with every other hosting customer |
| `public_proxy` | IP2Location [IP2Proxy LITE][ip2proxy], MMDB | `geoip_anonymous` with `type anonymous` | good, it is an open-proxy list in the same record layout |
| `tor` | Tor Project [exit list][torbulk] | a plain text list, so not this plugin unless you build it into an MMDB file yourself. Otherwise an IP source such as CrowdSec's Tor blocklist, or the firewall | good, the list is authoritative and hourly |
| `anonymous` | the rows above together | both matchers | partial, umbrella minus residential |
| `residential_proxy` | a proxy on an ISP network: IPLocate [free-proxy-list][iplocate] and stormsia [proxy-list][stormsia] (MIT) for the proxy, ipverse [as-metadata][ipverse-meta] `isp` ASNs (CC0) for the network, X4BNet datacenter ASNs excluded | plain lists, so not this plugin unless you build them into an MMDB file yourself. | partial, proxies and proxy exits on consumer networks. Poor for the commercial pools, misses their SDK and botnet exits |

[dbip-country]: https://db-ip.com/db/download/ip-to-country-lite
[dbip-asn]: https://db-ip.com/db/download/ip-to-asn-lite
[ip2l-db1]: https://lite.ip2location.com/database/db1-ip-country
[ip2l-db11]: https://lite.ip2location.com/database/db11-ip-country-region-city-latitude-longitude-zipcode-timezone
[ip2l-asn]: https://lite.ip2location.com/database-asn
[ip2l-terms]: https://lite.ip2location.com/terms-of-use
[ip2proxy]: https://lite.ip2location.com/ip2proxy-lite
[geoacumen]: https://github.com/geoacumen/geoacumen-country
[sapics-country]: https://github.com/sapics/ip-location-db#country
[sapics-asn]: https://github.com/sapics/ip-location-db#asn
[asndrop]: https://www.spamhaus.org/drop/
[x4b-dc]: https://github.com/X4BNet/lists_vpn/blob/main/input/datacenter/ASN.txt
[x4b-vpn]: https://github.com/X4BNet/lists_vpn/blob/main/input/vpn/ASN.txt
[bah]: https://github.com/brianhama/bad-asn-list
[bfi]: https://github.com/bountyyfi/bad-asn-list
[torbulk]: https://check.torproject.org/torbulkexitlist
[openanonip]: https://github.com/davidscarth/open-anonymous-ip
[iplocate]: https://github.com/iplocate/free-proxy-list
[stormsia]: https://github.com/stormsia/proxy-list
[ipverse-meta]: https://github.com/ipverse/as-metadata
