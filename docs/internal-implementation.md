# AmpliFilter Implementation Documentation

## Scanning Engine
The current engine is a synchronous, single-threaded loop, which is inherited directly from EasyScanner v1.0. It is planned to be adopted to an asynchronous engine in the next major release.

Setting the timeout value low could increase scanning speed but potentially create more false timed-out hosts. This is recommended by the original author but discouraged by the current maintainer(s).

## Probes
The engine sends out a specially crafted UDP probe payload to each host that emulates a single malicious amplification request to test its behaviour.

For each protocol, the probe and default port is as the following.

| Protocol | Default Port | Default Probe Payload |
| :--- | :---: | :--- |
| **DNS** | 53 | ANY query to root zone (`.`) with EDNS0 |
| **NTP** | 123 | NTP V2 mode 7 (Private/Control - classic `monlist`) |
| **Memcached** | 11211 | `stats` command |
| **SNMP** | 161 | SNMPv2c GetBulk query (`public` community string) |
| **LDAP** | 389 | CLDAP search request (`objectclass=*`) |
| **SSDP** | 1900 | M-SEARCH discovery packet |
| **Chargen** | 19 | Character generator test payload |
| **Quake** | 27960 | `getstatus` connectionless packet |
| **mDNS** | 5353 | Multicast pointer record query |
| **TFTP** | 69 | Read request to `/x` (NETASCII decode) |
| **Portmap** | 111 | ONC RPC DUMP request (AUTH_NULL) |
| **NetBIOS** | 137 | NBSTAT query for domain/WORKGROUP info |
| **CoAP** | 5683 | CoAP v1 `GET /.well-known/core` |

The port is unchangeable in the current version without modifying the source code directly.

## Amplification Metric Calculation
Two amplification metrics are calculated during filtering. The application-level (payload) amplification factor and the "wire-level" amplification factor.

The payload amplification factor ($AF_{payload}$) is calculated by dividing the response payload size (length) with the request payload size.

$$AF_{payload} = \frac{L_{response,payload}}{L_{request,payload}}$$

There is no unified formula for wire-level amplification rate. The formula often depends on how much "deep" you decide to go down the OSI model and include metadata transferred with lower level PDUs.

In our implementation, the wire-level amplification factor is calculated based on the request and response payload size combined with the UDP and IPv4 header lengths.

The length of the UDP header is fixed, so $L_{header,UDP} = 8\,\text{bytes}$. The IPv4 header length is variable, and we decide to use its minimum length when with no options for simplicity, which gives $L_{header,IPv4} = 20\,\text{bytes}$.

So

$$AF_{wire} = \frac{L_{response,payload} + L_{header,UDP} + L_{header,IPv4}}{L_{request,payload}+L_{header,UDP} + L_{header,IPv4}} = \frac{L_{response,payload} + 28}{L_{request,payload} + 28}$$

Which is used in AmpliFilter.