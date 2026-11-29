# nmap XML import and the network pack

`rtic import file <engagement> scan.xml --format nmap` reads `nmap -oX` output. `rtic watch` detects it
automatically (`<nmaprun>`). RTIC never runs nmap itself; you run your scanner within your authorization,
and RTIC records what it reports.

| Property | Value |
|---|---|
| Adapter | `nmap` v1 (`src/rtic/ingestion/nmap.py`), optional dependency `rtic[burp]` (defusedxml) |
| Verified with | **genuine nmap 7.98 output** (`fixtures/genuine/nmap-7.98/`): a `-sT -sV` scan of throwaway synthetic services on 127.0.0.1. It contains identified services (vsftpd, OpenSSH), a TLS service nmap could not identify, unidentified services and a closed port |
| Imported | each **open** port of each **up** host as a network-service interface: transport, port, service name, product, version, extra info, TLS (`tunnel="ssl"`) and CPE |
| Not imported | closed, filtered and `open\|filtered` ports (counted in a warning); service fingerprints (`servicefp`, raw service bytes); NSE script output; OS guesses; traceroute; the scan command line |
| Host naming | the user-supplied hostname when the scan targeted one, else the IP. Reverse-DNS (PTR) names are recorded in evidence but not used for scope |
| Scope | each service is classified as `host:port`, so port-specific include and exclude rules apply. Out-of-scope services are quarantined like any other entry |
| Safety | defusedxml (entities and external references refused), streaming parse, size and entry caps, fuzzed |

## Services in RTIC
- **Inventory → Services** lists them. A service nmap could not identify shows "not identified"; it is
  never guessed from the port number.
- **Change detection:** each import records the service's observed state (name, product, version, TLS). A
  change in any of them is *material*: conclusions on that service become stale with a reason such as
  `service version changed: 9.6p1 -> 9.9p1`, and need triage or a retest.

## The `network` pack (`rtic pack install network`, then `rtic plan <eng> --pack network`)
Eight experimental control objectives on interfaces. They apply to network services, and the TLS and
cleartext checks also apply to web origins from HAR, Burp or OpenAPI:

| Control | Applies when |
|---|---|
| NET-SERVICE-EXPOSURE | every open network service |
| NET-REMOTE-ADMIN | ssh, telnet, RDP (`ms-wbt-server`), VNC, WinRM… |
| NET-CLEARTEXT-PROTOCOL | telnet, ftp, http, pop3, imap, smtp, ldap, snmp…, unless TLS-wrapped |
| NET-TLS-CONFIG | the interface uses TLS (including https web origins) |
| NET-DEFAULT-CREDENTIALS | services that authenticate users (remote admin, mail, directory, databases…) |
| NET-DATASTORE-EXPOSURE | databases, caches and brokers (mysql, postgresql, redis, mongodb…) |
| NET-SOFTWARE-CURRENCY | a product version was identified |
| NET-FILE-SHARING | SMB, NFS, rpcbind, AFP, rsync, iSCSI |

When nmap could not identify a service, every protocol-dependent control is **unknown** ("the scanner
could not identify the service"), never *not applicable*. References are CWE and MITRE ATT&CK identifiers
only; the objectives say what to assess and what evidence to keep, not how to attack.
