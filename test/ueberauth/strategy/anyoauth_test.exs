defmodule Ueberauth.Strategy.AnyOAuthTest do
  use ExUnit.Case, async: false

  alias Ueberauth.Strategy.AnyOAuth

  @verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  @profile %{
    "subject" => "sub_123",
    "provider" => "github",
    "providerSubject" => "gh_123",
    "name" => "Jane",
    "username" => "jane",
    "email" => "jane@example.com",
    "emailVerified" => true,
    "avatarUrl" => "https://avatars.example/jane.png"
  }

  defp conn(path, options) do
    Plug.Test.conn(:get, path)
    |> Plug.Test.init_test_session(%{})
    |> Plug.Conn.fetch_query_params()
    |> Plug.Conn.put_private(:ueberauth_request_options, options: options)
  end

  test "builds an authorization URL with provider and PKCE S256" do
    conn =
      conn("/auth/anyoauth", client_id: "prj_test", client_secret: "secret", provider: "github")

    conn = AnyOAuth.handle_request!(conn)
    assert conn.status == 302
    assert conn.halted

    location = conn |> Plug.Conn.get_resp_header("location") |> List.first()
    query = location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    assert query["client_id"] == "prj_test"
    assert query["provider"] == "github"
    assert query["response_type"] == "code"
    assert query["code_challenge_method"] == "S256"
    assert String.length(query["code_challenge"]) == 43
    assert query["state"] != ""
    assert URI.parse(location).path == "/authorize"
  end

  test "rejects an unknown provider" do
    conn =
      conn("/auth/anyoauth", client_id: "prj_test", client_secret: "secret", provider: "saml")

    assert_raise ArgumentError, ~r/provider/, fn -> AnyOAuth.handle_request!(conn) end
  end

  test "computes the RFC 7636 challenge" do
    assert AnyOAuth.code_challenge(@verifier) == @challenge
  end

  test "exchanges the code and reads the profile" do
    bypass = Bypass.open()

    Bypass.expect_once(bypass, "POST", "/v1/token", fn conn ->
      {:ok, body, conn} = Plug.Conn.read_body(conn)
      params = URI.decode_query(body)
      assert params["grant_type"] == "authorization_code"
      assert params["code"] == "code-value"
      assert params["code_verifier"] == @verifier

      Plug.Conn.resp(
        conn,
        200,
        Jason.encode!(%{
          "access_token" => "aop_token",
          "token_type" => "Bearer",
          "expires_in" => 900,
          "scope" => "profile"
        })
      )
    end)

    Bypass.expect_once(bypass, "GET", "/v1/profile", fn conn ->
      assert Plug.Conn.get_req_header(conn, "authorization") == ["Bearer aop_token"]
      Plug.Conn.resp(conn, 200, Jason.encode!(@profile))
    end)

    conn =
      conn("/auth/anyoauth/callback?code=code-value&state=state-value",
        client_id: "prj_test",
        client_secret: "secret",
        base_url: "http://localhost:#{bypass.port}"
      )

    conn =
      conn
      |> Plug.Conn.put_session(:ueberauth_anyoauth_state, "state-value")
      |> Plug.Conn.put_session(:ueberauth_anyoauth_verifier, @verifier)
      |> AnyOAuth.handle_callback!()

    assert conn.private[:ueberauth_anyoauth_profile] == @profile
    assert conn.private[:ueberauth_anyoauth_token]["access_token"] == "aop_token"
    refute conn.assigns[:ueberauth_failure]
  end

  test "fails closed on a state mismatch" do
    conn =
      conn("/auth/anyoauth/callback?code=code-value&state=wrong",
        client_id: "prj_test",
        client_secret: "secret"
      )
      |> Plug.Conn.put_session(:ueberauth_anyoauth_state, "expected")
      |> Plug.Conn.put_session(:ueberauth_anyoauth_verifier, @verifier)
      |> AnyOAuth.handle_callback!()

    assert conn.assigns[:ueberauth_failure]
  end

  test "maps uid, info, extra and credentials" do
    conn =
      conn("/auth/anyoauth/callback", client_id: "prj_test", client_secret: "secret")
      |> Plug.Conn.put_private(:ueberauth_anyoauth_profile, @profile)
      |> Plug.Conn.put_private(:ueberauth_anyoauth_token, %{
        "access_token" => "aop_token",
        "token_type" => "Bearer",
        "expires_in" => 900
      })

    assert AnyOAuth.uid(conn) == "sub_123"
    assert AnyOAuth.info(conn).name == "Jane"
    assert AnyOAuth.info(conn).email == "jane@example.com"
    assert AnyOAuth.extra(conn).raw_info == @profile
    assert AnyOAuth.credentials(conn).token == "aop_token"
    assert AnyOAuth.credentials(conn).scopes == ["profile"]
  end

  test "cleans up session keys" do
    conn =
      conn("/auth/anyoauth/callback", client_id: "prj_test", client_secret: "secret")
      |> Plug.Conn.put_session(:ueberauth_anyoauth_state, "state")
      |> Plug.Conn.put_session(:ueberauth_anyoauth_verifier, @verifier)

    conn = AnyOAuth.handle_cleanup!(conn)
    assert Plug.Conn.get_session(conn, :ueberauth_anyoauth_state) == nil
    assert Plug.Conn.get_session(conn, :ueberauth_anyoauth_verifier) == nil
  end
end
