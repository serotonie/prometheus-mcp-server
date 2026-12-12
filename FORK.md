# serotonie fork

This fork of [pab1it0/prometheus-mcp-server](https://github.com/pab1it0/prometheus-mcp-server)
adds three opt-in features for running the server next to an AI agent on a private
infrastructure. They live in `src/prometheus_mcp_server/fork_extensions.py` so that upstream
merges touch little shared code. Without the variables below, behaviour is unchanged.

| Variable | Effect |
| --- | --- |
| `PROMETHEUS_URL` | May list several comma-separated servers. They are tried in order on connection errors and 5xx answers; 4xx answers (for example an invalid query) are returned immediately. |
| `PROMETHEUS_USERNAME_FILE`, `PROMETHEUS_PASSWORD_FILE`, `PROMETHEUS_TOKEN_FILE` | Read the credential from a file (for example a Docker secret) when the plain variable is empty. |
| `PROMETHEUS_SANITIZE_OUTPUT` | `true` masks identifying data in every result and error returned to the client: URLs, e-mails, IPv4/IPv6 addresses (with ports), UUIDs and token-like strings become placeholders; internal domains are shortened to their host name; domains with a listed public TLD are masked. Prometheus UI links are disabled because they contain the server URL. |
| `PROMETHEUS_SANITIZE_INTERNAL_DOMAINS` | Comma-separated internal suffixes shortened to the host name. Default: `server,lan,local,localdomain,home,internal,intra,corp`. |
| `PROMETHEUS_SANITIZE_PUBLIC_TLDS` | Comma-separated TLDs whose domains are masked. Default: a list of common generic and European TLDs. |

Sanitization is pattern based: it reduces what reaches the model but cannot guarantee that
nothing sensitive remains, for example in free-text label values or host names that are not
qualified with a listed suffix. Metric names and Ceph-style daemon names such as `osd.3` are
kept. Values are not rounded and queries are not restricted: combine it with Prometheus
read-only credentials.

## Image and upstream sync

`docker.yml` runs the test suite and publishes `ghcr.io/serotonie/prometheus-mcp-server:latest`
(amd64 and arm64) from `main`. `sync-upstream.yml` checks upstream releases hourly, tests the
merge candidate, merges stable releases into `main` and starts the image build. Conflicts or
failures open an issue with a pushed `sync/upstream-<tag>` branch. Store a fine-grained token
with `contents` and `workflows` write access as `UPSTREAM_SYNC_TOKEN` so that upstream changes
to workflow files can be pushed. Upstream release, PyPI and issue automation workflows are
disabled in this fork.
