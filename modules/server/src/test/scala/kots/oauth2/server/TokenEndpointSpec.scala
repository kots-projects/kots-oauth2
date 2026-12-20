package kots.oauth2.server

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64

import cats.effect.IO
import kots.oauth2.core.AuthorizationCode
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.ClientAuthMethod
import kots.oauth2.core.ClientId
import kots.oauth2.core.ClientSecret
import kots.oauth2.core.ClientSecretHash
import kots.oauth2.core.Clock
import kots.oauth2.core.CodeChallenge
import kots.oauth2.core.CodeChallengeMethod
import kots.oauth2.core.CodeVerifier
import kots.oauth2.core.Entropy
import kots.oauth2.core.LifetimePolicy
import kots.oauth2.core.Lifetimes
import kots.oauth2.core.OAuth2Error
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Pkce
import kots.oauth2.core.RedirectUri
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.http.TokenResponse
import kots.oauth2.store.Client
import kots.oauth2.store.CodeRecord
import kots.oauth2.store.memory.InMemoryClientStore
import kots.oauth2.store.memory.InMemoryCodeStore
import kots.oauth2.store.memory.InMemoryGrantStore
import kots.oauth2.store.memory.InMemoryTokenStore
import munit.CatsEffectSuite

class TokenEndpointSpec extends CatsEffectSuite {

  private val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val clientId: ClientId = unsafe(ClientId.from("client-1"))

  private val subject: Subject = unsafe(Subject.from("user-1"))

  private val callback: RedirectUri = unsafe(RedirectUri.from("https://client.example/cb"))

  private val verifier: CodeVerifier =
    unsafe(CodeVerifier.from("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))

  private val challenge: CodeChallenge =
    unsafe(CodeChallenge.from("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"))

  private val pkce: Pkce = Pkce(challenge, CodeChallengeMethod.S256)

  private val refused: String = "a" * 42 + "!"

  private def record(name: String): CodeRecord =
    CodeRecord(
      code = unsafe(AuthorizationCode.from(name)),
      clientId = clientId,
      redirectUri = callback,
      redirectSupplied = false,
      subject = subject,
      scopes = unsafe(Scopes.parse("read")),
      details = AuthorizationDetails.empty,
      pkce = Some(pkce),
      expiresAt = Start.plusSeconds(60L)
    )

  private def client(method: ClientAuthMethod = ClientAuthMethod.ClientSecretBasic): Client =
    Client(
      clientId,
      Set(callback),
      unsafe(Scopes.parse("read")),
      method,
      if (method == ClientAuthMethod.None) None
      else Some(ClientSecretHash.of(unsafe(ClientSecret.from("s3cret"))))
    )

  private def basic(id: String, secret: String): Option[String] =
    Some(Base64.getEncoder.encodeToString(s"$id:$secret".getBytes(StandardCharsets.UTF_8)))

  private def codeParams(code: String, raw: String = verifier.value): Map[String, String] =
    Map(
      "grant_type" -> "authorization_code",
      "code" -> code,
      "code_verifier" -> raw,
      "client_id" -> clientId.value
    )

  private def refreshParams(token: String): Map[String, String] =
    Map("grant_type" -> "refresh_token", "refresh_token" -> token, "client_id" -> clientId.value)

  private def setup(
      stored: Option[CodeRecord] = Some(record("code-1")),
      clients: List[Client] = List(client())
  ): IO[TokenEndpoint[IO]] = {
    val clock = new Clock[IO] {
      def instant: IO[Instant] = IO.pure(Start)
    }
    var calls: Int = 0
    val entropy = new Entropy[IO] {
      def bytes(n: Int): IO[Array[Byte]] = IO {
        calls += 1
        Array.fill(n)(calls.toByte)
      }
    }
    for {
      codes <- InMemoryCodeStore.create[IO](clock)
      _ <- stored.fold(IO.unit)(codes.save)
      tokens <- InMemoryTokenStore.create[IO](clock)
      grants <- InMemoryGrantStore.create[IO]
      devices <- kots.oauth2.store.memory.InMemoryDeviceStore.create[IO](clock)
      registry <- InMemoryClientStore.create[IO](clients)
    } yield new TokenEndpoint[IO](
      new RegisteredClientAuthentication[IO](registry),
      new TokenService[IO](codes, tokens, grants, devices, clock, entropy, Lifetimes(LifetimePolicy.defaults))
    )
  }

  private def code(result: Either[OAuth2Error, TokenResponse]): Option[String] =
    result.left.toOption.map(_.code)

  private val TokenUri: String = "https://server.example/token"

  private def dpopSetup: IO[TokenEndpoint[IO]] = {
    val clock = new Clock[IO] {
      def instant: IO[Instant] = IO.pure(Start)
    }
    var calls: Int = 0
    val entropy = new Entropy[IO] {
      def bytes(n: Int): IO[Array[Byte]] = IO {
        calls += 1
        Array.fill(n)(calls.toByte)
      }
    }
    for {
      codes <- InMemoryCodeStore.create[IO](clock)
      _ <- codes.save(record("code-1"))
      tokens <- InMemoryTokenStore.create[IO](clock)
      grants <- InMemoryGrantStore.create[IO]
      devices <- kots.oauth2.store.memory.InMemoryDeviceStore.create[IO](clock)
      registry <- InMemoryClientStore.create[IO](List(client()))
      replays <- kots.oauth2.store.memory.InMemoryReplayStore.create[IO](clock)
    } yield new TokenEndpoint[IO](
      new RegisteredClientAuthentication[IO](registry),
      new TokenService[IO](
        codes,
        tokens,
        grants,
        devices,
        clock,
        entropy,
        Lifetimes(LifetimePolicy.defaults),
        signer = Some(
          TokenService.Signing(
            unsafe(kots.oauth2.core.Issuer.from("https://server.example")),
            kots.oauth2.jose.Fakes.signingKey
          )
        )
      ),
      dpop = Some(TokenEndpoint.Proofs(new DpopProofs[IO](replays, clock), TokenUri))
    )
  }

  private def proof(compact: String = TokenUri): String =
    kots.oauth2.jose.Dpop
      .prove(
        kots.oauth2.jose.Fakes.signingKey.alg,
        kots.oauth2.jose.Fakes.signingPair.getPrivate,
        kots.oauth2.jose.Fakes.signingJwk,
        unsafe(kots.oauth2.core.JwtId.from("proof-1")),
        "POST",
        compact,
        Start
      )
      .toOption
      .get

  test("a client is refused, as unauthorized, a grant type it was not allowed") {
    val coded = client().copy(grantTypes = Set(kots.oauth2.core.GrantType.AuthorizationCode))
    for {
      endpoint <- setup(clients = List(coded))
      refused <- endpoint(
        basic("client-1", "s3cret"),
        Map("grant_type" -> "client_credentials", "client_id" -> clientId.value),
        None
      )
      granted <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"), None)
    } yield {
      assertEquals(code(refused), Some("unauthorized_client"))
      assert(granted.isRight, granted.toString)
    }
  }

  test("a proven token request mints a key bound token of the dpop type") {
    for {
      endpoint <- dpopSetup
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"), Some(proof()))
    } yield {
      val response = result.toOption.get
      assertEquals(response.tokenType, "DPoP")
      val claims = kots.oauth2.jose.Jwt
        .claims(
          response.accessToken.value,
          kots.oauth2.jose.Jwks(List(kots.oauth2.jose.Fakes.signingJwk)),
          Start
        )
        .toOption
        .get
      assertEquals(claims.jkt, kots.oauth2.jose.Dpop.thumbprint(kots.oauth2.jose.Fakes.signingJwk).toOption)
    }
  }

  test("a spoiled proof refuses the token request") {
    for {
      endpoint <- dpopSetup
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"), Some("not-a-proof"))
    } yield assertEquals(code(result), Some("invalid_dpop_proof"))
  }

  test("an unproven request keeps the bearer token type") {
    for {
      endpoint <- dpopSetup
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
    } yield assertEquals(result.toOption.map(_.tokenType), Some("Bearer"))
  }

  test("a token exchange request is answered with the issued token type") {
    for {
      endpoint <- setup()
      first <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
      token = first.toOption.get.accessToken
      result <- endpoint(
        basic("client-1", "s3cret"),
        Map(
          "grant_type" -> "urn:ietf:params:oauth:grant-type:token-exchange",
          "subject_token" -> token.value,
          "subject_token_type" -> "urn:ietf:params:oauth:token-type:access_token",
          "client_id" -> "client-1"
        )
      )
    } yield {
      val response = result.toOption.get
      assertEquals(response.issuedTokenType, Some(kots.oauth2.core.ExchangeTokenType.AccessToken))
      assertEquals(response.refreshToken, None)
    }
  }

  test("an authorization code request is answered with a token response") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
    } yield {
      val response = result.toOption.get
      assert(response.accessToken.value.nonEmpty)
      assertEquals(response.expiresIn, 3600L)
      assertEquals(response.scope, unsafe(Scopes.parse("read")))
      assert(response.refreshToken.isDefined)
    }
  }

  test("a refresh request is answered with a rotated token response") {
    for {
      endpoint <- setup()
      first <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
      rotated = first.toOption.get.refreshToken.get.value
      second <- endpoint(basic("client-1", "s3cret"), refreshParams(rotated))
      reused <- endpoint(basic("client-1", "s3cret"), refreshParams(rotated))
    } yield {
      assertNotEquals(second.toOption.map(_.accessToken.value), first.toOption.map(_.accessToken.value))
      assert(second.toOption.flatMap(_.refreshToken).isDefined)
      assertEquals(code(reused), Some("invalid_grant"))
    }
  }

  test("a client credentials request is answered without a refresh token") {
    for {
      endpoint <- setup()
      result <- endpoint(
        basic("client-1", "s3cret"),
        Map("grant_type" -> "client_credentials", "scope" -> "read", "client_id" -> clientId.value)
      )
    } yield {
      val response = result.toOption.get
      assert(response.accessToken.value.nonEmpty)
      assertEquals(response.refreshToken, None)
      assertEquals(response.scope, unsafe(Scopes.parse("read")))
    }
  }

  test("a client credentials request with an unregistered scope is refused") {
    for {
      endpoint <- setup()
      result <- endpoint(
        basic("client-1", "s3cret"),
        Map("grant_type" -> "client_credentials", "scope" -> "read write", "client_id" -> clientId.value)
      )
    } yield assertEquals(code(result), Some("invalid_scope"))
  }

  test("an unregistered client is refused with invalid_client") {
    for {
      endpoint <- setup(clients = Nil)
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
    } yield assertEquals(code(result), Some("invalid_client"))
  }

  test("a wrong secret is refused without a description") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "wrong"), codeParams("code-1"))
    } yield {
      assertEquals(code(result), Some("invalid_client"))
      assertEquals(result.left.toOption.flatMap(_.description), None)
    }
  }

  test("a public client is answered without a refresh token") {
    for {
      endpoint <- setup(clients = List(client(ClientAuthMethod.None)))
      result <- endpoint(None, codeParams("code-1"))
    } yield {
      assert(result.isRight)
      assertEquals(result.toOption.flatMap(_.refreshToken), None)
    }
  }

  test("a request without a grant type is refused with invalid_request") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "s3cret"), Map("code" -> "code-1", "client_id" -> clientId.value))
    } yield assertEquals(code(result), Some("invalid_request"))
  }

  test("an unknown grant type is refused with unsupported_grant_type") {
    for {
      endpoint <- setup()
      result <- endpoint(
        basic("client-1", "s3cret"),
        Map("grant_type" -> "password", "client_id" -> clientId.value)
      )
    } yield assertEquals(code(result), Some("unsupported_grant_type"))
  }

  test("a malformed code verifier is refused with invalid_request") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1", refused))
    } yield assertEquals(code(result), Some("invalid_request"))
  }

  test("a replayed code is refused with invalid_grant") {
    for {
      endpoint <- setup()
      first <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
      second <- endpoint(basic("client-1", "s3cret"), codeParams("code-1"))
    } yield {
      assert(first.isRight)
      assertEquals(code(second), Some("invalid_grant"))
    }
  }

  test("a body client id that disagrees with the credentials is refused") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "s3cret"), codeParams("code-1").updated("client_id", "client-2"))
    } yield assertEquals(code(result), Some("invalid_client"))
  }

  private val mtlsId: ClientId = unsafe(ClientId.from("client-mtls"))

  private def mtlsSetup: IO[TokenEndpoint[IO]] = {
    val clock = new Clock[IO] {
      def instant: IO[Instant] = IO.pure(Start)
    }
    var calls: Int = 0
    val entropy = new Entropy[IO] {
      def bytes(n: Int): IO[Array[Byte]] = IO {
        calls += 1
        Array.fill(n)(calls.toByte)
      }
    }
    val bound = Client(
      mtlsId,
      Set.empty,
      unsafe(Scopes.parse("read")),
      ClientAuthMethod.SelfSignedTlsClientAuth,
      None,
      certificateThumbprint = Some(
        unsafe(
          kots.oauth2.core.CertificateThumbprint
            .from(kots.oauth2.jose.Fakes.ClientCertificateThumbprint)
        )
      )
    )
    for {
      codes <- InMemoryCodeStore.create[IO](clock)
      tokens <- InMemoryTokenStore.create[IO](clock)
      grants <- InMemoryGrantStore.create[IO]
      devices <- kots.oauth2.store.memory.InMemoryDeviceStore.create[IO](clock)
      registry <- InMemoryClientStore.create[IO](List(client(), bound))
    } yield new TokenEndpoint[IO](
      new RegisteredClientAuthentication[IO](registry),
      new TokenService[IO](
        codes,
        tokens,
        grants,
        devices,
        clock,
        entropy,
        Lifetimes(LifetimePolicy.defaults),
        Some(
          TokenService.Signing(
            unsafe(kots.oauth2.core.Issuer.from("https://server.example")),
            kots.oauth2.jose.Fakes.signingKey
          )
        )
      ),
      None,
      Set("10.0.0.1")
    )
  }

  private def mintedClaims(result: Either[OAuth2Error, TokenResponse]) =
    kots.oauth2.jose.Jwt
      .claims(
        result.toOption.get.accessToken.value,
        kots.oauth2.jose.Jwks(List(kots.oauth2.jose.Fakes.signingJwk)),
        Start
      )
      .toOption
      .get

  test("a request without a body client id authenticates by the header alone") {
    for {
      endpoint <- setup()
      result <- endpoint(basic("client-1", "s3cret"), Map("grant_type" -> "client_credentials"))
    } yield assert(result.isRight)
  }

  test("a mutual tls token carries the certificate confirmation") {
    val forwarded = java.net.URLEncoder.encode(kots.oauth2.jose.Fakes.ClientCertificatePem, "UTF-8")
    for {
      endpoint <- mtlsSetup
      result <- endpoint(
        None,
        Map("grant_type" -> "client_credentials", "client_id" -> mtlsId.value),
        None,
        Some(forwarded),
        Some("10.0.0.1")
      )
    } yield assertEquals(
      mintedClaims(result).x5t.map(_.value),
      Some(kots.oauth2.jose.Fakes.ClientCertificateThumbprint)
    )
  }

  test("a secret client token carries no certificate confirmation") {
    for {
      endpoint <- mtlsSetup
      result <- endpoint(
        basic("client-1", "s3cret"),
        Map("grant_type" -> "client_credentials", "client_id" -> clientId.value)
      )
    } yield assertEquals(mintedClaims(result).x5t, None)
  }

  test("a forwarded certificate from a source that is no configured proxy is refused") {
    val forwarded = java.net.URLEncoder.encode(kots.oauth2.jose.Fakes.ClientCertificatePem, "UTF-8")
    val parameters = Map("grant_type" -> "client_credentials", "client_id" -> mtlsId.value)
    for {
      endpoint <- mtlsSetup
      stranger <- endpoint(None, parameters, None, Some(forwarded), Some("203.0.113.9"))
      unknown <- endpoint(None, parameters, None, Some(forwarded), None)
    } yield {
      assertEquals(code(stranger), Some("invalid_client"))
      assertEquals(code(unknown), Some("invalid_client"))
    }
  }
}
