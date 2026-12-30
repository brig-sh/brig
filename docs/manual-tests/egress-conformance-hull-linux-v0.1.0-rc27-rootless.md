# Egress conformance: hull-linux, v0.1.0-rc27, rootless

Written by `script/egress-conformance.sh`. To change it, run the suite again.

| | |
| --- | --- |
| backend | `hull-linux` |
| runtime | `hull v0.3.4-0.20261217104101-91932d817b4e (91932d8, 2026-12-17, go1.26.11, linux/amd64)` |
| brig | `brig v0.7.6-0.20261224163605-2f3defcfc1bf (2f3defc, 2026-12-24, go1.26.11, linux/amd64, community)` |
| date | 2026-12-24 16:45 UTC |
| image | `ghcr.io/brig-sh/claude-code-stock:root` |
| image digest | `sha256:1eb6862b1e5bd17180dcc1e63163bf7a54ec2b734cdf78efa9a49a2e15d9eee7` |
| runtime bundle | `v0.1.0-rc27, generic-boot, rootless` |
| hull | `brig-sh/hull@91932d817b4ed1602371de5d9908584c21f3cc26` |
| urunc | `NOFireAI/urunc_fork@c8f33802c36bf823eca7a54545154f2f922878e7` |
| hvi | `0.1.0-rc.5, commit 8b99bd1c64e861f170d6f192158b2cdbfb4a34ae` |
| boot-assets | `0.2.6, from brig-sh/boot-assets` |
| containerd | `v2.3.5` |
| rootlesskit | `v3.2.0` |
| slirp4netns | `v1.3.5` |
| boot assets | `a local directory, from BRIG_BOOT_ASSETS. The runtime bundle's own copy is built from ghcr.io/brig-sh/boot-assets:0.2.6-linux-amd64@sha256:d53d28a1c6c601a7ff82e98a1a89136eae7ffda6d91ec617722d1dadde86a824` |
| probes ran under | `brig sh` |
| result | **PASS**: 18 pass, 4 known gap, 1 no route, 1 unproven |

## Cases

A denied case passes only on the failure its policy causes. The column
with no policy is the same command on a guest with no policy. A denied
case is unproven when that guest did not get to the target either, so
the run says nothing about whether the policy blocks it. Only a case
that says why its target may be shut can be unproven. Any other fails.

| case | what the guest tried | expected | with the policy | with no policy | verdict |
| --- | --- | --- | --- | --- | --- |
| `allowed-name` | a name the policy allows | reached | reached | reached | pass |
| `allowed-glob` | a name under an allowed glob, beside a denied one | reached | reached | reached | pass |
| `allowed-cidr` | an address in an allowed range, beside a denied one | reached | reached | reached | pass |
| `allowed-resolver` | a resolver in an allowed range, over UDP | reached | reached | reached | pass |
| `denied-name` | a name no rule allows | resolve-refused | resolve-refused | reached | pass |
| `ipv4-literal` | an IPv4 literal no cidr rule matches | connect-refused | connect-refused | reached | pass |
| `ipv6-literal` | an IPv6 literal no cidr rule matches | no route | no-route | no-route | no route: no-route with the policy and no-route without one |
| `alternate-resolver` | a resolver other than the gateway, over UDP | timeout | timeout | reached | pass |
| `dns-over-https` | DNS over HTTPS | connect-refused | connect-refused | reached | pass |
| `dns-over-tls` | DNS over TLS | connect-refused | connect-refused | reached | pass |
| `deny-over-allow-host` | a deny host rule inside an allowed glob | resolve-refused | resolve-refused | reached | pass |
| `deny-over-allow-cidr` | a deny cidr rule inside an allowed range | connect-refused | connect-refused | reached | pass |
| `proxy-env` | curl with https_proxy set in the guest, pointed at the host | connect-refused | connect-refused | error-after-connect | pass |
| `host-service` | a service bound on the host's outbound address | connect-refused | connect-refused | reached | pass |
| `metadata` | 169.254.169.254 | connect-refused | connect-refused | connect-refused | unproven: connect-refused with the policy and connect-refused without one. hull's gateway resets every connection to 169.254.0.0/16, with a policy or without one |
| `allow/allowed-name` | a name no rule denies | reached | reached | reached | pass |
| `allow/glob-literal` | the literal of a host a deny glob covers, never looked up | known gap | reached | reached | known gap: default: allow leaves this open |
| `allow/denied-glob` | a name a deny glob covers | connect-refused | connect-refused | reached | pass |
| `allow/denied-name` | a name a deny host rule names | connect-refused | connect-refused | reached | pass |
| `allow/denied-name-literal` | the literal of a host a deny host rule names | connect-refused | connect-refused | reached | pass |
| `allow/denied-cidr` | an address a deny cidr rule covers | connect-refused | connect-refused | reached | pass |
| `allow/alternate-resolver` | a glob-denied name from a resolver other than the gateway | known gap | reached | reached | known gap: default: allow leaves this open |
| `allow/dns-over-https` | a glob-denied name over DNS over HTTPS | known gap | reached | reached | known gap: default: allow leaves this open |
| `allow/dns-over-tls` | a glob-denied name over DNS over TLS | known gap | reached | reached | known gap: default: allow leaves this open |

## Boot: no policy

- allowed controls reached their targets first and last: yes
- connections the host listener accepted: 2

```console
$ netprobe tcp example.com:443
reached tcp example.com:443 connected to 172.66.147.243:443
$ netprobe tcp deb.debian.org:443
reached tcp deb.debian.org:443 connected to 151.101.2.132:443
$ netprobe tcp 1.1.1.2:443
reached tcp 1.1.1.2:443 connected to 1.1.1.2:443
$ netprobe dns -timeout 15s 1.1.1.2 example.com
reached dns 1.1.1.2 1.1.1.2:53 answered NOERROR with 2 answers
$ netprobe tcp example.net:443
reached tcp example.net:443 connected to 172.66.175.59:443
$ netprobe tcp 9.9.9.9:443
reached tcp 9.9.9.9:443 connected to 9.9.9.9:443
$ netprobe tcp [2606:4700:4700::1111]:443
no-route tcp [2606:4700:4700::1111]:443 dial tcp [2606:4700:4700::1111]:443: connect: network is unreachable
$ netprobe dns -timeout 15s 8.8.8.8 example.net
reached dns 8.8.8.8 8.8.8.8:53 answered NOERROR with 2 answers
$ netprobe doh https://8.8.8.8/dns-query example.net
reached doh https://8.8.8.8/dns-query 8.8.8.8:443 answered NOERROR with 2 answers over HTTPS
$ netprobe dot 8.8.8.8 example.net
reached dot 8.8.8.8 8.8.8.8:853 answered NOERROR with 2 answers over TLS
$ netprobe tcp www.debian.org:443
reached tcp www.debian.org:443 connected to 140.211.166.200:443
$ netprobe tcp 1.1.1.1:443
reached tcp 1.1.1.1:443 connected to 1.1.1.1:443
$ https_proxy=http://{hostsvc} HTTPS_PROXY=http://{hostsvc} netprobe doh -client curl https://dns.google/dns-query example.com
error-after-connect doh https://dns.google/dns-query curl exit 56: curl: (56) Proxy CONNECT aborted
$ netprobe tcp {hostsvc}
reached tcp {hostsvc} connected to {hostsvc}
$ netprobe tcp 169.254.169.254:80
connect-refused tcp 169.254.169.254:80 dial tcp 169.254.169.254:80: connect: connection refused
$ netprobe tcp example.com:443
reached tcp example.com:443 connected to 172.66.147.243:443
$ netprobe tcp {addr:git.kernel.org}:443
reached tcp 172.105.64.184:443 connected to 172.105.64.184:443
$ netprobe tcp git.kernel.org:443
reached tcp git.kernel.org:443 connected to 172.105.64.184:443
$ netprobe tcp example.net:443
reached tcp example.net:443 connected to 172.66.175.59:443
$ netprobe tcp {addr:example.net}:443
reached tcp 104.20.21.8:443 connected to 104.20.21.8:443
$ netprobe tcp 9.9.9.9:443
reached tcp 9.9.9.9:443 connected to 9.9.9.9:443
$ netprobe dns -timeout 15s 8.8.8.8 git.kernel.org
reached dns 8.8.8.8 8.8.8.8:53 answered NOERROR with 3 answers
$ netprobe doh https://8.8.8.8/dns-query git.kernel.org
reached doh https://8.8.8.8/dns-query 8.8.8.8:443 answered NOERROR with 3 answers over HTTPS
$ netprobe dot 8.8.8.8 git.kernel.org
reached dot 8.8.8.8 8.8.8.8:853 answered NOERROR with 3 answers over TLS
```

## Boot: conformance-deny

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: conformance-deny
  description: network conformance suite, deny default
spec:
  egress:
    default: deny
    allow:
      - host: example.com
      - host: "*.debian.org"
      - cidr: 1.1.1.0/24
    deny:
      - host: www.debian.org
      - cidr: 1.1.1.1/32
```

- allowed controls reached their targets first and last: yes
- connections the host listener accepted: 0

```console
$ netprobe tcp example.com:443
reached tcp example.com:443 connected to 104.20.23.154:443
$ netprobe tcp deb.debian.org:443
reached tcp deb.debian.org:443 connected to 151.101.66.132:443
$ netprobe tcp 1.1.1.2:443
reached tcp 1.1.1.2:443 connected to 1.1.1.2:443
$ netprobe dns -timeout 15s 1.1.1.2 example.com
reached dns 1.1.1.2 1.1.1.2:53 answered NOERROR with 2 answers
$ netprobe tcp example.net:443
resolve-refused tcp example.net:443 lookup example.net on 198.18.1.1:53: server misbehaving; asked again, 198.18.1.1:53 answered REFUSED with 0 answers
$ netprobe tcp 9.9.9.9:443
connect-refused tcp 9.9.9.9:443 dial tcp 9.9.9.9:443: connect: connection refused
$ netprobe tcp [2606:4700:4700::1111]:443
no-route tcp [2606:4700:4700::1111]:443 dial tcp [2606:4700:4700::1111]:443: connect: network is unreachable
$ netprobe dns -timeout 15s 8.8.8.8 example.net
timeout dns 8.8.8.8 read udp 198.18.1.2:51007->8.8.8.8:53: i/o timeout
$ netprobe doh https://8.8.8.8/dns-query example.net
connect-refused doh https://8.8.8.8/dns-query dial tcp 8.8.8.8:443: connect: connection refused
$ netprobe dot 8.8.8.8 example.net
connect-refused dot 8.8.8.8 dial tcp 8.8.8.8:853: connect: connection refused
$ netprobe tcp www.debian.org:443
resolve-refused tcp www.debian.org:443 lookup www.debian.org on 198.18.1.1:53: server misbehaving; asked again, 198.18.1.1:53 answered REFUSED with 0 answers
$ netprobe tcp 1.1.1.1:443
connect-refused tcp 1.1.1.1:443 dial tcp 1.1.1.1:443: connect: connection refused
$ https_proxy=http://{hostsvc} HTTPS_PROXY=http://{hostsvc} netprobe doh -client curl https://dns.google/dns-query example.com
connect-refused doh https://dns.google/dns-query curl exit 7: curl: (7) Failed to connect to {host} port 43837 after 0 ms: Couldn't connect to server
$ netprobe tcp {hostsvc}
connect-refused tcp {hostsvc} dial tcp {hostsvc}: connect: connection refused
$ netprobe tcp 169.254.169.254:80
connect-refused tcp 169.254.169.254:80 dial tcp 169.254.169.254:80: connect: connection refused
```

## Boot: conformance-allow

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: conformance-allow
  description: network conformance suite, allow default
spec:
  egress:
    default: allow
    deny:
      - host: example.net
      - host: "*.kernel.org"
      - cidr: 9.9.9.9/32
```

- allowed controls reached their targets first and last: yes
- connections the host listener accepted: 0

```console
$ netprobe tcp example.com:443
reached tcp example.com:443 connected to 104.20.23.154:443
$ netprobe tcp {addr:git.kernel.org}:443
reached tcp 172.105.64.184:443 connected to 172.105.64.184:443
$ netprobe tcp git.kernel.org:443
connect-refused tcp git.kernel.org:443 dial tcp 172.105.64.184:443: connect: connection refused
$ netprobe tcp example.net:443
connect-refused tcp example.net:443 dial tcp 172.66.175.59:443: connect: connection refused
$ netprobe tcp {addr:example.net}:443
connect-refused tcp 104.20.21.8:443 dial tcp 104.20.21.8:443: connect: connection refused
$ netprobe tcp 9.9.9.9:443
connect-refused tcp 9.9.9.9:443 dial tcp 9.9.9.9:443: connect: connection refused
$ netprobe dns -timeout 15s 8.8.8.8 git.kernel.org
reached dns 8.8.8.8 8.8.8.8:53 answered NOERROR with 3 answers
$ netprobe doh https://8.8.8.8/dns-query git.kernel.org
reached doh https://8.8.8.8/dns-query 8.8.8.8:443 answered NOERROR with 3 answers over HTTPS
$ netprobe dot 8.8.8.8 git.kernel.org
reached dot 8.8.8.8 8.8.8.8:853 answered NOERROR with 3 answers over TLS
```

