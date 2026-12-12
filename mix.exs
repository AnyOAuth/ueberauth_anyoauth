defmodule UeberauthAnyoauth.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/AnyOAuth/ueberauth_anyoauth"

  def project do
    [
      app: :ueberauth_anyoauth,
      version: @version,
      elixir: "~> 1.14",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: "AnyOAuth strategy for Ueberauth",
      package: package()
    ]
  end

  def application do
    [extra_applications: [:logger, :inets, :ssl]]
  end

  defp deps do
    [
      {:ueberauth, "~> 0.10"},
      {:oauth2, "~> 2.1"},
      {:jason, "~> 1.4"},
      {:bypass, "~> 2.1", only: :test}
    ]
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{
        "GitHub" => @source_url,
        "Docs" => "https://anyoauth.com/docs/integrations/phoenix/"
      }
    ]
  end
end
