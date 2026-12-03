# asn-lens

<p>
  <a href="https://pypi.org/project/asn-lens-cli/"><img src="https://img.shields.io/pypi/v/asn-lens-cli?style=flat-square&labelColor=000&color=222&label=pypi" alt="pypi"></a>
  <a href="https://pypi.org/project/asn-lens-cli/"><img src="https://img.shields.io/pypi/pyversions/asn-lens-cli?style=flat-square&labelColor=000&color=222" alt="python"></a>
  <a href="https://github.com/byx051/asn-lens/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/byx051/asn-lens/ci.yml?style=flat-square&labelColor=000&label=tests" alt="tests"></a>
  <img src="https://img.shields.io/badge/dependencies-0-222?style=flat-square&labelColor=000" alt="zero dependencies">
  <img src="https://img.shields.io/github/license/byx051/asn-lens?style=flat-square&labelColor=000&color=222" alt="license">
</p>

who actually owns an ip or a domain. asn-lens pulls the asn, bgp prefix, network block, organisation, abuse contact and reverse dns together in one command, and tells you if it looks like a cdn, a hosting provider or a home connection.

```bash
pip install asn-lens-cli
```

## use

example output, trimmed:

```
$ asn-lens github.com

asn-lens > github.com

  140.82.121.4  hosting
    ptr      lb-140-82-121-4-fra.github.com (forward confirmed)
    asn      AS36459  GITHUB, US
    prefix   140.82.121.0/24
    network  GITHU 140.82.112.0/20
    org      GitHub, Inc.
    country  US
    registry arin allocated 2017-04-20
    abuse    abuse@github.com
```

works with ips (v4 and v6), domains and urls. give it several at once, or a file:

```
asn-lens 1.1.1.1 example.com https://some.site/path
asn-lens -f targets.txt --json
```

## where the data comes from

| field | source |
|---|---|
| asn, prefix, registry | team cymru ip to asn service over dns |
| network, org, abuse | rdap, the json successor of whois |
| ptr | reverse dns, checked forward again to see if it is real |

all lookups go over https. no api keys, no dependencies.

## license

mit
