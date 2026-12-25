# Demo TLS certificate (deliberately near-expiry, self-signed)

These files are only for the local loopback lab's optional TLS variant:

- `lab-cert.pem` — self-signed certificate for `CN=localhost`, SAN `DNS:localhost, IP:127.0.0.1`
- `lab-key.pem` — matching unencrypted RSA-2048 private key (public demo key; never use elsewhere)

The certificate was generated with:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout examples/lab/certs/lab-key.pem \
  -out examples/lab/certs/lab-cert.pem \
  -days 16 \
  -subj '/CN=localhost/O=Sentinel Lab DEMO ONLY' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
```

It expires soon after generation, so the TLS checks report it as expired or expiring within 30 days.
That is intentional: it lets `tls-posture` produce a real, locally provable finding without internet.

Start the TLS variant:

```bash
sentinel lab up --port 8088 --tls-port 8443
sentinel run --scope examples/scope-tls.json --out runs
```

`sentinel` connects without certificate verification (it is an assessment tool inspecting unknown
certificates, not a browser), so the self-signed certificate is accepted for probing while still
being reported by the TLS checks.
