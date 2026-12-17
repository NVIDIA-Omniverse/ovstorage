<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Coming from the Client Library

This page maps Omniverse Client Library settings for S3, Nucleus credentials, sign-in, proxies, retries and unconfigured `omniverse://` servers to their ovstorage equivalents, with Python and C for each one.

ovstorage reads none of the Client Library's environment variables and no
`omniverse.toml`. Each setting becomes connection config, a credential in the
connection's `SecretBundle`, layer config, or process environment that the
host supplies. Find the setting in the table, then follow its section for the
Python and C forms.

Not every equivalent is in every release. The "Needs" column gives the
earliest ovstorage release that has it. The published Python package is
0.3.0, so a row that needs a later release needs a newer build.

| Client Library setting | ovstorage equivalent | Python | C | Needs |
|---|---|---|---|---|
| `omniClientSetS3Configuration*`, `[s3]` in `omniverse.toml` | An `s3` connection: config `bucket`, `region`, optional `endpoint` and `compatibility_profile`; credentials in the `SecretBundle` (`file_path` + `profile`, or `aws_access_key_id` + `aws_secret_access_key` + `aws_session_token`) | [Yes](#s3-configuration) | [Yes](#s3-configuration) | 0.3.0 and later |
| `OMNI_USER` / `OMNI_PASS` | `nucleus` connection credentials `username` + `password`, or `api_token`; the host reads its own environment | [Yes](#nucleus-username-and-password) | [Yes](#nucleus-username-and-password) | 0.3.0 and later |
| Discovery sign-in | A connection with no credential fields, then `authenticate_connection`: the `nucleus` `sso` method, or the `omniverse-storage-service` `interactive` method on a discovery `address` | [Yes](#interactive-sign-in) | [Yes](#interactive-sign-in) | 0.3.0 and later |
| `OMNICLIENT_HTTP_PROXY` | For an egress proxy: `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`. For a content cache (usd-content-cache): the `[ovstorage.content_cache]` table, keys `url` and `tls_verify` | [Yes](#http-proxy) | Proxy environment: yes. Content cache: no equivalent yet | Proxy environment: 0.3.0 and later. Content cache: 0.5.0 and later |
| `omniClientSetRetries` | The `retry` layer: `max_attempts`, `initial_delay_ms`, `max_delay_ms`, set at build and changed at runtime with `ovstorage_update_layer_config` | [Build time only](#retries); no runtime equivalent yet | [Build time and runtime](#retries) | Build time: 0.3.0 and later. C runtime update: 0.5.0 and later |
| Reading any `omniverse://` server without configuring it first | `signed_in_fallback = ["omniverse"]` on the `nucleus` layer; off by default | [Yes](#unconfigured-nucleus-servers) | [Yes](#unconfigured-nucleus-servers) | 0.5.0 and later; 0.3.x adds [one connection per server](#nucleus-username-and-password) |

The version column describes when each feature became available. The C
snippets use the names in headers that define `OVSTORAGE_HAS_VERB_FIRST_NAMES`.
For earlier headers, see the compatibility aliases at the end of the current
`ovstorage.h`. The snippets assume a `stack` builder,
a `registry` with the bundled plugins loaded, and an `ovstorage_error_t error`.
A connection snippet attaches to an `s3` or `nucleus` layer that sits below a
`redirect_follower`, because both backends answer reads with a redirect; the
[Retries](#retries) and [Unconfigured Nucleus servers](#unconfigured-nucleus-servers)
snippets show that graph. They leave out error handling: check every return value, and remember that a
`false` from `ovstorage_add_config_to_connection_request` or
`ovstorage_add_credential_to_connection_request` leaves the value with
the caller. The [C++ guide](../library-cpp/README.md) covers the builder, the
registry and ownership.

## S3 configuration

The `s3` plugin takes credentials **only from the connection's
`SecretBundle`**, in one of two shapes:

- `file_path`, an AWS shared credentials file, with an optional `profile`
  naming its section (default `default`). A leading `~/` expands to the home
  directory. When `file_path` is present, the explicit key fields are not
  read.
- The explicit fields `aws_access_key_id` and `aws_secret_access_key`, set
  together, with an optional `aws_session_token`.

The plugin never falls back to the `AWS_*` environment variables or to
`~/.aws/credentials` on its own. A bundle with neither shape makes an
anonymous connection, which reaches only public buckets. A host that wants
`AWS_ACCESS_KEY_ID`, `AWS_PROFILE` or a credentials file maps them into the
bundle itself. The `profile` *connection config* key does not select
credentials; put `profile` in the bundle beside `file_path`. See the
[S3 plugin reference](../plugin-storage/plugin-s3.md) for every config key and
the compatibility profiles for S3-compatible stores.

Python:

```python
import os

import ovstorage

request = ovstorage.ConnectionRequest("s3")
request.add_config("bucket", ovstorage.ConfigValue.string("my-bucket"))
request.add_config("region", ovstorage.ConfigValue.string("us-west-2"))
# An S3-compatible store also sets "endpoint" and "compatibility_profile".

# Explicit keys, mapped from the host's own environment:
request.add_credential(
    "aws_access_key_id",
    ovstorage.SecretValue.bytes(os.environ["AWS_ACCESS_KEY_ID"].encode()),
)
request.add_credential(
    "aws_secret_access_key",
    ovstorage.SecretValue.bytes(os.environ["AWS_SECRET_ACCESS_KEY"].encode()),
)
if token := os.environ.get("AWS_SESSION_TOKEN"):
    request.add_credential("aws_session_token", ovstorage.SecretValue.bytes(token.encode()))

# Or a shared credentials file and profile, instead of the keys above:
# request.add_credential("file_path", ovstorage.SecretValue.bytes(b"~/.aws/credentials"))
# request.add_credential(
#     "profile",
#     ovstorage.SecretValue.bytes(os.environ.get("AWS_PROFILE", "default").encode()),
# )
```

Attach the request with `.backend(PluginBackend("s3")).connection("s3", request)`
below a `RedirectFollower`: an S3 read answers with a presigned redirect, and
the follower fetches it. [Read remote objects](read-remote-objects.md) shows a
complete stack.

C:

```c
ovstorage_connection_request_t *request = ovstorage_create_connection_request("s3");
ovstorage_add_config_to_connection_request(
    request, "bucket", ovstorage_create_config_value_from_string("my-bucket"));
ovstorage_add_config_to_connection_request(
    request, "region", ovstorage_create_config_value_from_string("us-west-2"));

const char *path = "~/.aws/credentials";
const char *profile = "default";
ovstorage_add_credential_to_connection_request(
    request, "file_path",
    ovstorage_create_secret_value_from_bytes((const uint8_t *)path, strlen(path)));
ovstorage_add_credential_to_connection_request(
    request, "profile",
    ovstorage_create_secret_value_from_bytes((const uint8_t *)profile, strlen(profile)));

ovstorage_add_connection_to_stack(stack, "s3", &request, &error);
ovstorage_destroy_connection_request(request); /* NULL when the stack took it */
```

A configuration file declares the same connection, with a
`redirect_follower` (from the HTTP plugin) above `s3` to follow its read
redirects. `${NAME}` is substituted from the process environment by the host
when the connection is built, so the plugin still receives explicit fields:

```toml
[ovstorage]
root = "redirect_follower"

[ovstorage.layers.redirect_follower]
inner = "s3"

[ovstorage.layers.s3]

[[ovstorage.connections]]
backend_kind = "s3"
config = { bucket = "my-bucket", region = "us-west-2" }
credentials = { aws_access_key_id = "${AWS_ACCESS_KEY_ID}", aws_secret_access_key = "${AWS_SECRET_ACCESS_KEY}" }
```

Load it with the plugin registry attached, because `redirect_follower` and
`s3` are plugin layer kinds. In Python:

```python
registry = ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()])
storage = await ovstorage.Stack.from_config("ovstorage.toml").with_registry(registry).build()
```

In C, parse it with `ovstorage_create_stack_config_from_toml_path` and build it with
`ovstorage_build_stack_from_config_sync`, which resolves layer kinds only from the
`registry` it is given.

## Nucleus username and password

ovstorage does not read `OMNI_USER` or `OMNI_PASS`. A host that keeps those
variables reads them and puts the values in the `nucleus` connection's
`username` and `password` credential fields (the `userpass` method). For a
Nucleus API token, use the `api_token` field instead; it takes precedence over
`username` and `password`. A deployment that signals an API token by setting
`OMNI_USER` to `$omni-api-token` needs the host to check for that marker and
pass `OMNI_PASS` as `api_token`: the plugin does not interpret the marker and
would send it as a username.

Python:

```python
import os

import ovstorage

request = ovstorage.ConnectionRequest("nucleus")
request.add_config("server", ovstorage.ConfigValue.string("nucleus.example.com"))
user, secret = os.environ["OMNI_USER"], os.environ["OMNI_PASS"]
if user == "$omni-api-token":
    request.add_credential("api_token", ovstorage.SecretValue.bytes(secret.encode()))
else:
    request.add_credential("username", ovstorage.SecretValue.bytes(user.encode()))
    request.add_credential("password", ovstorage.SecretValue.bytes(secret.encode()))
```

C:

```c
const char *user = getenv("OMNI_USER");
const char *pass = getenv("OMNI_PASS");
if (user == NULL || pass == NULL) {
    return; /* both must be set: report the missing variable */
}

ovstorage_connection_request_t *request = ovstorage_create_connection_request("nucleus");
ovstorage_add_config_to_connection_request(
    request, "server", ovstorage_create_config_value_from_string("nucleus.example.com"));
if (strcmp(user, "$omni-api-token") == 0) {
    ovstorage_add_credential_to_connection_request(
        request, "api_token",
        ovstorage_create_secret_value_from_bytes((const uint8_t *)pass, strlen(pass)));
} else {
    ovstorage_add_credential_to_connection_request(
        request, "username",
        ovstorage_create_secret_value_from_bytes((const uint8_t *)user, strlen(user)));
    ovstorage_add_credential_to_connection_request(
        request, "password",
        ovstorage_create_secret_value_from_bytes((const uint8_t *)pass, strlen(pass)));
}
ovstorage_add_connection_to_stack(stack, "nucleus", &request, &error);
ovstorage_destroy_connection_request(request);
```

[Access an Omniverse Nucleus server](access-nucleus.md) shows a complete
stack, and the [Nucleus plugin reference](../plugin-storage/plugin-nucleus.md)
lists every credential method.

## Interactive sign-in

An interactive sign-in is a connection with no credential fields plus the
host driving `authenticate_connection` for it:

- **Nucleus** (`omniverse://`): a `nucleus` connection with only `server` set
  uses the `sso` method. The plugin finds the server's auth and storage
  interfaces through Nucleus discovery and emits the login URL as an
  `OpenBrowser` event.
- **Omniverse Storage Service**: an `omniverse-storage-service` connection
  whose `address` is a discovery root (`https://host`) uses the `interactive`
  method. The plugin reads the OIDC client from the discovery root and runs a
  browser (PKCE) or headless (device-code) flow. A direct `grpcs://` address
  has no sign-in flow.

The host declares what it can show. In Python, set `interactive_auth_capability`
on the `Stack` constructor. In C, pass `OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_BROWSER`,
`OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_HEADLESS` or
`OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_NONE` for the
`ovstorage_interactive_auth_capability_t` argument.

Python, after the stack is built:

```python
# target: the layer that owns the connection, such as "nucleus".
stream = await storage.authenticate_connection(target, connection_id, auto_open_browser=False)
try:
    async for event in stream:
        if event.kind == "OpenBrowser":
            print(f"Sign in at {event.url}")
        elif event.kind == "DeviceCode":
            print(f"Open {event.verification_url} and enter {event.user_code}")
        elif event.kind == "Succeeded":
            break
        elif event.kind in ("Failed", "Cancelled"):
            raise RuntimeError(f"sign-in {event.kind}: {event.message}")
finally:
    await stream.aclose()
```

C:

```c
ovstorage_authenticate_connection(handle, "nucleus", connection_id,
                                  OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_BROWSER,
                                  false, NULL, on_auth_event, user_data);
```

`connection_id` comes from `list_connections`. The
[Python interactive-authentication guide](../library-python/README.md#interactive-authentication)
shows the complete event loop, including device codes and the `Succeeded`
event's credential update. The
[Storage Service plugin reference](../plugin-storage/plugin-services-client.md)
covers stored sign-ins and `persistence_id`.

## HTTP proxy

ovstorage has two proxy paths. Pick the one that matches what the Client
Library proxy setting points at.

**A content cache (usd-content-cache).** The host-level
`[ovstorage.content_cache]` table routes eligible storage reads through the
cache as a forward proxy:

```toml
[ovstorage.content_cache]
url = "https://ucc.example.com:8443"
tls_verify = true
```

The CLI, the MCP server and the file-backed Python loader also accept
`OVSTORAGE__CONTENT_CACHE__URL` and `OVSTORAGE__CONTENT_CACHE__TLS_VERIFY`.
In Python, load the table with `Stack.from_config(...).with_registry(registry)`,
as in [S3 configuration](#s3-configuration); the programmatic `Stack` builder
has no content-cache option. The native C/C++ configuration loader
ignores the table, so C has no equivalent yet. The table needs 0.5.0 or
later: the 0.3.0 loader reads past it without an error, and every read goes
straight to the origin. Which requests use the cache,
and which always go direct, is in
[Content cache](../configuration.md#content-cache-usd-content-cache).

**An egress proxy.** Set the standard `HTTPS_PROXY`, `HTTP_PROXY`,
`ALL_PROXY` and `NO_PROXY` variables before the host starts. They are
process-wide and apply to Python and C hosts alike; the clients read them when
their connection pools are built. Only `http://` and `https://` proxies are
supported. See
[Outbound HTTP proxy](../configuration.md#outbound-http-proxy) for the
precedence rules and what the policy covers.

## Retries

The `retry` layer, from the core plugin, retries retryable failures of the
layer it wraps. A stack has retries only when it declares that layer. Its
three keys:

| Key | Default | Meaning |
|---|---|---|
| `max_attempts` | `5` | Attempts per retry phase, including the first. List and version streams have separate budgets for opening and yielding the first item. Must be at least `1`. Set `1` to disable retries in this layer. |
| `initial_delay_ms` | `100` | First backoff delay. |
| `max_delay_ms` | `30000` | Backoff cap. |

`initial_delay_ms` may not exceed `max_delay_ms` while `max_attempts` is above
`1`, so to turn retries off, set `max_attempts = 1` before changing the
delays.

The layer acts only on requests that pass through it, so it must sit on the
path from the stack's root. For the S3 stack above, make `retry` the root and
have it wrap the redirect follower. In a larger graph, point the layer that
wrapped the redirect follower at `retry` instead.

Python sets the keys when the stack is built. There is no runtime equivalent
yet: a Python host that needs a different budget builds a new stack.

```python
import ovstorage
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower
from ovstorage.retry import Retry

storage = await (
    ovstorage.Stack(root="retry")
    .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
    .wrapper(Retry("retry", "redirects", config={"max_attempts": ovstorage.ConfigValue.int_(1)}))
    .wrapper(RedirectFollower("redirects", "s3"))
    .backend(PluginBackend("s3"))
    .connection("s3", request)
    .build()
)
```

C sets them at build time with `ovstorage_add_layer_config_to_stack`, and changes
them on a built stack with `ovstorage_update_layer_config`, one key per call.
The runtime call needs 0.5.0 or later; the 0.3.0 header does not declare it.

```c
/* Build time: retry -> redirects -> s3, with retry as the root */
ovstorage_add_layer_to_stack(stack, registry, "s3", "s3", &error);
ovstorage_add_layer_to_stack(stack, registry, "redirects", "redirect_follower", &error);
ovstorage_set_stack_inner(stack, "redirects", "s3", &error);
ovstorage_add_layer_to_stack(stack, registry, "retry", "retry", &error);
ovstorage_set_stack_inner(stack, "retry", "redirects", &error);
ovstorage_set_stack_root(stack, "retry", &error);
ovstorage_add_layer_config_to_stack(
    stack, "retry", "max_attempts", ovstorage_create_config_value_from_int(5), &error);

/* Runtime, on the built handle */
ovstorage_config_value_t *attempts = ovstorage_create_config_value_from_int(1);
ovstorage_update_layer_config(handle, "retry", "max_attempts", attempts,
                              NULL, on_status, user_data);
ovstorage_destroy_config_value(attempts); /* copied before the call returns */
```

`target` is the layer instance name, not a storage address. The callback
reports `NotFound` for an unknown instance, `Unsupported` for a layer with no
runtime settings, and `InvalidArgument` for an unknown key or a value that
fails the rules above. The C++ wrapper exposes the same call as
`LayerHandle::update_layer_config`.

The `redirect_follower` keeps a separate budget for content-cache reads; see
[Content cache](../configuration.md#content-cache-usd-content-cache).

## Unconfigured Nucleus servers

By default, an `omniverse://<host>/` address that no connection serves returns
`NoRoute`. The `signed_in_fallback` grant on the `nucleus` layer gives the
layer read-only access to any server on first use. It is off until the host
sets it, and it needs 0.5.0 or later. On 0.3.x, add
one `nucleus` connection per server, as in
[Nucleus username and password](#nucleus-username-and-password) or
[Interactive sign-in](#interactive-sign-in). The value is a TOML array whose only accepted scheme is `omniverse`:

```toml
[ovstorage.layers.nucleus]
signed_in_fallback = ["omniverse"]
```

Python, on the programmatic builder:

```python
import ovstorage
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower

grant = ovstorage.ConfigValue.toml('signed_in_fallback = ["omniverse"]')
storage = await (
    ovstorage.Stack(
        root="redirects",
        interactive_auth_capability=ovstorage.InteractiveAuthCapability.BROWSER,
    )
    .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
    .wrapper(RedirectFollower("redirects", "nucleus"))
    .backend(PluginBackend("nucleus", config={"signed_in_fallback": grant}))
    .build()
)
```

C:

```c
ovstorage_add_layer_to_stack(stack, registry, "nucleus", "nucleus", &error);
ovstorage_add_layer_config_to_stack(
    stack, "nucleus", "signed_in_fallback",
    ovstorage_create_config_value_from_toml("signed_in_fallback = [\"omniverse\"]"),
    &error);
ovstorage_add_layer_to_stack(stack, registry, "redirects", "redirect_follower", &error);
ovstorage_set_stack_inner(stack, "redirects", "nucleus", &error);
ovstorage_set_stack_root(stack, "redirects", &error);
```

A Nucleus asset read answers with a large-file-transfer redirect, so the
`redirect_follower` above `nucleus` is what fetches the bytes.

Outside a configuration file, the grant is a TOML-valued `ConfigValue` whose
document repeats the key; a plain string is refused with `InvalidArgument`.

The first read of a new server registers a hidden connection for it, listed by
`list_connections` with `visible = false`. When the host's secret store holds
a matching sign-in, the layer resumes it. Otherwise the read returns
`AuthRequired`. The hidden connection's display name is
`Nucleus <host> (signed-in fallback)`. An asset reference can name the server,
so check the requested host before starting
[interactive sign-in](#interactive-sign-in) on that connection, and let the
application or user decide whether to sign in there. Retry the read after
sign-in succeeds. Mutations and `watch_directory` stay `Unsupported` on fallback
connections. The
[Nucleus signed-in fallback reference](../plugin-storage/plugin-nucleus.md#signed-in-fallback)
covers session limits, backoff after a failed sign-in, and redirect rules.

## Out of scope

Python has no `token_for` or `watch_tokens`. This is by design: a Python host
reads no connection's access token (see
[What's not supported](../library-python/README.md#whats-not-supported)).
Native hosts that hand a token to another component use the credential
authority in the
[C++ guide](../library-cpp/README.md#reading-access-tokens-the-credential-authority).
