# SOCKS5 Proxy Mode

With `socks-proxy=<address:port>` (or `--socks-proxy`) the standalone client does not create a tun device.
The tunnel's IP packets go into a TCP/IP stack in user space, and the tunnel is offered to applications as a
SOCKS5 proxy on the given address. Nothing in the system configuration changes: no routes, no DNS settings, no
root privileges.

```sh
snx-rs -m standalone -c ~/.config/snx-rs/work.conf --socks-proxy 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://intranet.example.com/
```

* Only the `CONNECT` command is supported, without authentication. Bind the proxy to `127.0.0.1` unless other
  machines need it.
* Destinations in the routes acquired from the server (plus `add-routes`, minus `ignore-routes`) go through the
  tunnel. With `default-route=true` everything does. Any other destination is dialed directly.
  With `no-routing=true` only `add-routes` go through the tunnel.
* Host names are resolved by the tunnel's DNS servers first, then by the system resolver.
* IPsec uses the UDP or TCPT transport: the kernel transport is replaced by UDP.
  Keepalive and SCV packets are sent through the user space stack.

## JSON mode

`--json` turns the standalone and info modes into a machine interface for a parent process. Every event is one JSON
object per line on stdout; logs go to stderr.

| Event              | Fields                                                    | Meaning                                                          |
|--------------------|-----------------------------------------------------------|------------------------------------------------------------------|
| `prompt`           | `secure`, `header`, `prompt`, `default`                   | Write the answer as one line to stdin.                           |
| `open_url`         | `url`                                                     | Identity provider login: open the URL in a browser.              |
| `notification`     | `summary`, `message`                                      |                                                                  |
| `connected`        | `socks_proxy`, `info`                                     | The tunnel is up.                                                |
| `disconnected`     |                                                           |                                                                  |
| `error`            | `message`                                                 | The process exits with an error.                                 |
| `login_options`    | `options` (`id`, `name`, `factors`)                       | Info mode: the login types the server offers.                    |
