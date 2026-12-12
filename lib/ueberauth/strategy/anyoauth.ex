defmodule Ueberauth.Strategy.AnyOAuth do
  @moduledoc """
  AnyOAuth strategy for Ueberauth.

  AnyOAuth brokers Google, GitHub and passwordless email behind one OAuth 2.0
  provider. The strategy uses state and PKCE S256, exchanges the code at
  `/v1/token`, and reads the verified profile from `/v1/profile`.
  """

  use Ueberauth.Strategy,
    default_provider: "google",
    base_url: "https://api.anyoauth.com"

  alias Ueberauth.Auth.Credentials
  alias Ueberauth.Auth.Extra
  alias Ueberauth.Auth.Info
  import Plug.Conn

  @providers ~w(google github email)
  @state_key :ueberauth_anyoauth_state
  @verifier_key :ueberauth_anyoauth_verifier
  @profile_key :ueberauth_anyoauth_profile
  @token_key :ueberauth_anyoauth_token

  @impl true
  def handle_request!(conn) do
    provider = option(conn, :provider, "google")

    if provider not in @providers do
      raise ArgumentError, "provider must be google, github or email"
    end

    state = random_state()
    verifier = random_verifier()

    conn
    |> put_session(@state_key, state)
    |> put_session(@verifier_key, verifier)
    |> redirect!(authorize_url(conn, provider, state, code_challenge(verifier)))
  end

  @impl true
  def handle_callback!(conn) do
    with code when is_binary(code) <- conn.params["code"],
         state when is_binary(state) <- conn.params["state"],
         stored when stored == state <- get_session(conn, @state_key),
         verifier when is_binary(verifier) <- get_session(conn, @verifier_key),
         {:ok, token} <- exchange_code(conn, code, verifier),
         {:ok, profile} <- fetch_profile(conn, token["access_token"]) do
      conn
      |> put_private(@profile_key, profile)
      |> put_private(@token_key, token)
    else
      _ ->
        conn
        |> set_errors!([
          error("anyoauth_callback_failed", "AnyOAuth sign-in failed. Please start again.")
        ])
    end
  end

  @impl true
  def handle_cleanup!(conn) do
    conn
    |> delete_session(@state_key)
    |> delete_session(@verifier_key)
    |> put_private(@profile_key, nil)
    |> put_private(@token_key, nil)
  end

  @impl true
  def uid(conn), do: conn.private[@profile_key]["subject"]

  @impl true
  def info(conn) do
    profile = conn.private[@profile_key]

    %Info{
      name: profile["name"],
      nickname: profile["username"],
      email: profile["email"],
      image: profile["avatarUrl"]
    }
  end

  @impl true
  def extra(conn), do: %Extra{raw_info: conn.private[@profile_key]}

  @impl true
  def credentials(conn) do
    token = conn.private[@token_key] || %{}

    %Credentials{
      token: token["access_token"],
      token_type: token["token_type"],
      expires: true,
      expires_at: System.system_time(:second) + (token["expires_in"] || 0),
      scopes: ["profile"]
    }
  end

  @doc false
  def authorize_url(conn, provider, state, challenge) do
    config = config(conn)

    query =
      URI.encode_query(%{
        client_id: config.client_id,
        provider: provider,
        redirect_uri: callback_url(conn),
        response_type: "code",
        state: state,
        code_challenge: challenge,
        code_challenge_method: "S256"
      })

    config.base_url <> "/authorize?" <> query
  end

  @doc false
  def code_challenge(verifier) do
    :crypto.hash(:sha256, verifier)
    |> Base.url_encode64(padding: false)
  end

  @doc false
  def random_verifier do
    64
    |> :crypto.strong_rand_bytes()
    |> Base.url_encode64(padding: false)
  end

  @doc false
  def random_state do
    24
    |> :crypto.strong_rand_bytes()
    |> Base.url_encode64(padding: false)
  end

  defp exchange_code(conn, code, verifier) do
    config = config(conn)

    body =
      URI.encode_query(%{
        grant_type: "authorization_code",
        client_id: config.client_id,
        client_secret: config.client_secret,
        code: code,
        redirect_uri: callback_url(conn),
        code_verifier: verifier
      })

    with {:ok, response} <- post(config.base_url <> "/v1/token", body),
         {:ok, token} when is_map(token) <- Jason.decode(response) do
      {:ok, token}
    else
      _ -> {:error, :invalid_token}
    end
  end

  defp fetch_profile(conn, access_token) when is_binary(access_token) do
    config = config(conn)

    headers = [
      {~c"authorization", to_charlist("Bearer " <> access_token)},
      {~c"accept", ~c"application/json"}
    ]

    with {:ok, body} <- get(config.base_url <> "/v1/profile", headers),
         {:ok, %{"subject" => subject} = profile} when is_binary(subject) <- Jason.decode(body) do
      {:ok, profile}
    else
      _ -> {:error, :invalid_profile}
    end
  end

  defp fetch_profile(_conn, _token), do: {:error, :missing_token}

  defp post(url, body) do
    headers = [
      {~c"content-type", ~c"application/x-www-form-urlencoded"},
      {~c"accept", ~c"application/json"}
    ]

    request(:post, url, headers, body)
  end

  defp get(url, headers), do: request(:get, url, headers, "")

  defp request(:get, url, headers, _body) do
    request = {to_charlist(url), headers}

    case :httpc.request(:get, request, [timeout: 15_000, connect_timeout: 5_000],
           body_format: :binary
         ) do
      {:ok, {{_, status, _}, _headers, response}} when status in 200..299 ->
        {:ok, response}

      {:ok, {{_, status, _}, _headers, _response}} ->
        {:error, {:http_status, status}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp request(:post, url, headers, body) do
    request =
      {to_charlist(url), headers, ~c"application/x-www-form-urlencoded", to_charlist(body)}

    case :httpc.request(:post, request, [timeout: 15_000, connect_timeout: 5_000],
           body_format: :binary
         ) do
      {:ok, {{_, status, _}, _headers, response}} when status in 200..299 ->
        {:ok, response}

      {:ok, {{_, status, _}, _headers, _response}} ->
        {:error, {:http_status, status}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp option(conn, key, default), do: conn |> options() |> Keyword.get(key, default)

  defp config(conn) do
    options = options(conn) || []

    %{
      client_id: Keyword.fetch!(options, :client_id),
      client_secret: Keyword.fetch!(options, :client_secret),
      base_url:
        Keyword.get(options, :base_url, "https://api.anyoauth.com")
        |> String.trim_trailing("/")
    }
  end
end
