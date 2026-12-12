# ueberauth_anyoauth

A [Ueberauth](https://github.com/ueberauth/ueberauth) strategy for **AnyOAuth** — Google, GitHub
and passwordless email through one OAuth 2.0 provider. The strategy uses state and PKCE S256, then
returns the verified profile as a normal Ueberauth identity.

AnyOAuth brokers the upstream provider. Your Phoenix or Plug app receives a project-scoped profile
and keeps its own session; provider tokens never reach the application.

## Install

```elixir
# mix.exs
defp deps do
  [
    {:ueberauth, "~> 0.10"},
    {:ueberauth_anyoauth, "~> 0.1"}
  ]
end
```

Until the Hex release, install from the tag:

```elixir
{:ueberauth_anyoauth,
 git: "https://github.com/AnyOAuth/ueberauth_anyoauth.git", tag: "v0.1.0"}
```

## Configure

Create an AnyOAuth project and register the exact callback:

```
https://app.example/auth/anyoauth/callback
```

```elixir
# config/config.exs
config :ueberauth, Ueberauth,
  providers: [
    anyoauth: {Ueberauth.Strategy.AnyOAuth, [
      client_id: System.fetch_env!("ANYOAUTH_CLIENT_ID"),
      client_secret: System.fetch_env!("ANYOAUTH_CLIENT_SECRET"),
      provider: "google"
    ]}
  ]
```

Add the Ueberauth plug and routes:

```elixir
pipeline :browser do
  # ...
  plug Ueberauth
end

scope "/auth", MyAppWeb do
  get "/:provider", AuthController, :request
  get "/:provider/callback", AuthController, :callback
end
```

```elixir
defmodule MyAppWeb.AuthController do
  use MyAppWeb, :controller

  def request(conn, _params), do: conn

  def callback(conn, _params) do
    auth = conn.assigns.ueberauth_auth
    # auth.uid is AnyOAuth's project-scoped subject.
    redirect(conn, to: "/dashboard")
  end
end
```

The strategy defaults to `https://api.anyoauth.com`. For local development, set `base_url` in the
provider options, for example `http://localhost:8787`, and register that callback.

For separate Google and GitHub buttons, use two provider keys:

```elixir
config :ueberauth, Ueberauth,
  providers: [
    anyoauth_google: {Ueberauth.Strategy.AnyOAuth, [client_id: ..., client_secret: ..., provider: "google"]},
    anyoauth_github: {Ueberauth.Strategy.AnyOAuth, [client_id: ..., client_secret: ..., provider: "github"]}
  ]
```

Links: `/auth/anyoauth_google` and `/auth/anyoauth_github`.

## Profile

```elixir
auth = conn.assigns.ueberauth_auth
auth.uid              # AnyOAuth subject
auth.info.name
auth.info.email
auth.info.nickname    # username, may be nil
auth.info.image       # avatar URL, may be nil
auth.extra.raw_info   # full verified profile
auth.credentials.token
```

Use `auth.uid` as the account key. Do not merge identities by email; AnyOAuth does not.

## Test

```sh
mix deps.get
mix test
```

The suite covers the authorization URL, provider selection, PKCE, the RFC 7636 challenge, token
exchange, profile mapping, state mismatch and cleanup. No AnyOAuth credentials are required.

## License

MIT
