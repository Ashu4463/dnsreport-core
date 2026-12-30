# Security

DNSReport Core only reads public DNS records and the public TLS
certificate of the domain you ask it to check. It stores nothing and
logs nothing by default.

If you find a security issue (for example, a way the self-host web UI
could be abused for SSRF or amplification), please report it privately
to the maintainer instead of opening a public issue, and allow time for
a fix before disclosure.

Self-hosting notes: put the web UI behind rate limiting, do not expose
it as a public open resolver/proxy, and keep the container updated.
