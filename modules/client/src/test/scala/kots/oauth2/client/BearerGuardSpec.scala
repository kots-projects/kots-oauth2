package kots.oauth2.client

import java.time.Instant

import cats.effect.IO
import kots.oauth2.core.Acr
import kots.oauth2.core.Audience
import kots.oauth2.core.ClientId
import kots.oauth2.core.Clock
import kots.oauth2.core.Issuer
import kots.oauth2.core.JwtId
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.jose.Fakes
import kots.oauth2.jose.Jwks
import kots.oauth2.jose.Jwt
import kots.oauth2.jose.JwtClaims
import munit.CatsEffectSuite

class BearerGuardSpec extends CatsEffectSuite {

  private val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val issuer: Issuer = unsafe(Issuer.from("https://server.example"))

  private val published: Jwks = Jwks(List(Fakes.signingJwk))

  private def clockAt(now: Instant): Clock[IO] =
    new Clock[IO] {
      def instant: IO[Instant] = IO.pure(now)
    }

  private def claims(
      scopes: String = "read write",
      issuedBy: Issuer = issuer,
      expiresAt: Instant = Start.plusSeconds(3600L)
  ): JwtClaims =
    JwtClaims(
      issuer = issuedBy,
      subject = unsafe(Subject.from("user-1")),
      audience = List(unsafe(Audience.from("https://api.example"))),
      clientId = unsafe(ClientId.from("client-1")),
      scopes = unsafe(Scopes.parse(scopes)),
      issuedAt = Start,
      expiresAt = expiresAt,
      tokenId = unsafe(JwtId.from("jwt-1"))
    )

  private def bearer(minted: JwtClaims): Option[String] =
    Some("Bearer " + Jwt.issue(Fakes.signingKey, minted).toOption.get)

  private val resource: Audience = unsafe(Audience.from("https://api.example"))

  private def guard(now: Instant = Start, audience: Audience = resource): BearerGuard[IO] =
    new BearerGuard[IO](IO.pure(Right(published)), issuer, clockAt(now), audience)

  test("a valid bearer token is accepted with its claims") {
    guard()
      .verify(bearer(claims()), unsafe(Scopes.parse("read")))
      .map { verified =>
        assertEquals(verified.toOption.map(_.subject.value), Some("user-1"))
        assertEquals(verified.toOption.map(_.scopes), Some(unsafe(Scopes.parse("read write"))))
      }
  }

  private val key: kots.oauth2.core.KeyThumbprint =
    unsafe(kots.oauth2.core.KeyThumbprint.from("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"))

  private val otherKey: kots.oauth2.core.KeyThumbprint =
    unsafe(kots.oauth2.core.KeyThumbprint.from("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"))

  private val certificate: kots.oauth2.core.CertificateThumbprint =
    unsafe(kots.oauth2.core.CertificateThumbprint.from("BemrEoEAcUobpCSYeBpZzeHt_OVDWYeWZSLeb4Y914o"))

  test("a key bound token is refused without the proof key and accepted with it") {
    val bound = bearer(claims().copy(jkt = Some(key)))
    for {
      bare <- guard().verify(bound, Scopes.empty)
      wrong <- guard().verify(bound, Scopes.empty, proofKey = Some(otherKey))
      right <- guard().verify(bound, Scopes.empty, proofKey = Some(key))
    } yield {
      assertEquals(bare.left.toOption.map(_.status), Some(401))
      assert(bare.left.toOption.exists(_.header.contains("invalid_token")))
      assertEquals(wrong.left.toOption.map(_.status), Some(401))
      assert(right.isRight)
    }
  }

  test("a certificate bound token is refused without the certificate and accepted with it") {
    val bound = bearer(claims().copy(x5t = Some(certificate)))
    for {
      bare <- guard().verify(bound, Scopes.empty)
      right <- guard().verify(bound, Scopes.empty, certificate = Some(certificate))
    } yield {
      assertEquals(bare.left.toOption.map(_.status), Some(401))
      assert(right.isRight)
    }
  }

  test("a missing or non bearer header is challenged without an error code") {
    for {
      missing <- guard().verify(None, Scopes.empty)
      basic <- guard().verify(Some("Basic abc"), Scopes.empty)
    } yield {
      assertEquals(missing.left.toOption.map(_.status), Some(401))
      assert(missing.left.toOption.exists(!_.header.contains("error=")))
      assertEquals(basic.left.toOption.map(_.status), Some(401))
    }
  }

  test("the scheme is read regardless of case and of the whitespace around the token") {
    val token = bearer(claims()).get.drop("Bearer ".length)
    for {
      lower <- guard().verify(Some("bearer " + token), Scopes.empty)
      upper <- guard().verify(Some("BEARER " + token), Scopes.empty)
      spaced <- guard().verify(Some("  Bearer   " + token + " "), Scopes.empty)
      bare <- guard().verify(Some("Bearer"), Scopes.empty)
      split <- guard().verify(Some("Bearer " + token + " extra"), Scopes.empty)
    } yield {
      assertEquals(lower.toOption.map(_.subject.value), Some("user-1"))
      assertEquals(upper.toOption.map(_.subject.value), Some("user-1"))
      assertEquals(spaced.toOption.map(_.subject.value), Some("user-1"))
      assert(bare.left.toOption.exists(!_.header.contains("error=")))
      assert(split.left.toOption.exists(_.header.contains("invalid_request")))
      assertEquals(split.left.toOption.map(_.status), Some(400))
    }
  }

  test("a garbage, expired or foreign token is challenged as invalid_token") {
    for {
      garbage <- guard().verify(Some("Bearer not.a.jwt"), Scopes.empty)
      expired <- guard(Start.plusSeconds(3720L)).verify(bearer(claims()), Scopes.empty)
      foreign <- guard().verify(
        bearer(claims(issuedBy = unsafe(Issuer.from("https://other.example")))),
        Scopes.empty
      )
    } yield {
      assert(garbage.left.toOption.exists(_.header.contains("invalid_token")))
      assert(expired.left.toOption.exists(_.header.contains("invalid_token")))
      assert(foreign.left.toOption.exists(_.header.contains("invalid_token")))
      assertEquals(garbage.left.toOption.map(_.status), Some(401))
    }
  }

  test("a token without the required scope is challenged as insufficient_scope") {
    guard()
      .verify(bearer(claims(scopes = "read")), unsafe(Scopes.parse("write")))
      .map { refused =>
        assertEquals(refused.left.toOption.map(_.status), Some(403))
        assert(refused.left.toOption.exists(_.header.contains("insufficient_scope")))
      }
  }

  test("a token below the required acr is challenged for step up authentication") {
    val gold = unsafe(Acr.from("gold"))
    for {
      bare <- guard().verify(bearer(claims()), Scopes.empty, Some(gold))
      lesser <- guard().verify(
        bearer(claims().copy(acr = Some(unsafe(Acr.from("bronze"))))),
        Scopes.empty,
        Some(gold)
      )
    } yield {
      assertEquals(bare.left.toOption.map(_.status), Some(401))
      assert(bare.left.toOption.exists(_.header.contains("insufficient_user_authentication")))
      assert(bare.left.toOption.exists(_.header.contains("""acr_values="gold"""")))
      assert(lesser.left.toOption.exists(_.header.contains("insufficient_user_authentication")))
    }
  }

  test("a token carrying the required acr is accepted") {
    val gold = unsafe(Acr.from("gold"))
    guard()
      .verify(bearer(claims().copy(acr = Some(gold))), unsafe(Scopes.parse("read")), Some(gold))
      .map(verified => assertEquals(verified.toOption.flatMap(_.acr), Some(gold)))
  }

  test("a token for another audience is challenged as invalid_token") {
    guard(audience = unsafe(Audience.from("https://other.example")))
      .verify(bearer(claims()), Scopes.empty)
      .map { refused =>
        assertEquals(refused.left.toOption.map(_.status), Some(401))
        assert(refused.left.toOption.exists(_.header.contains("invalid_token")))
      }
  }

  test("a token without an audience is challenged when the guard demands one") {
    guard(audience = unsafe(Audience.from("https://api.example")))
      .verify(bearer(claims().copy(audience = Nil)), Scopes.empty)
      .map(refused => assert(refused.left.toOption.exists(_.header.contains("invalid_token"))))
  }

  test("a token carrying the demanded audience is accepted") {
    guard(audience = unsafe(Audience.from("https://api.example")))
      .verify(bearer(claims()), unsafe(Scopes.parse("read")))
      .map(verified => assertEquals(verified.toOption.map(_.subject.value), Some("user-1")))
  }

  test("a provider token of the plain jwt type is read only when allowed") {
    val compact = kots.oauth2.jose.Jws
      .sign(
        kots.oauth2.jose.Alg.RS256,
        Fakes.keyId("key-1"),
        Fakes.signingPair.getPrivate,
        Jwt.render(claims()),
        "JWT"
      )
      .toOption
      .get
    val strict = guard()
    val tolerant = new BearerGuard[IO](
      IO.pure(Right(published)),
      issuer,
      clockAt(Start),
      resource,
      tokenTypes = Set(Jwt.AccessTokenType, "JWT")
    )
    for {
      refused <- strict.verify(Some("Bearer " + compact), Scopes.empty)
      accepted <- tolerant.verify(Some("Bearer " + compact), Scopes.empty)
    } yield {
      assert(refused.left.toOption.exists(_.header.contains("invalid_token")))
      assertEquals(accepted.toOption.map(_.subject.value), Some("user-1"))
    }
  }

  test("an unavailable key set is challenged as invalid_token") {
    new BearerGuard[IO](IO.pure(Left(ParseFailure("Discovery", "down"))), issuer, clockAt(Start), resource)
      .verify(bearer(claims()), Scopes.empty)
      .map(refused => assert(refused.left.toOption.exists(_.header.contains("invalid_token"))))
  }

  test("a token minted ahead of the verifier clock is tolerated within the skew") {
    val minted = claims().copy(notBefore = Some(Start))
    for {
      tolerated <- guard(now = Start.minusSeconds(5L)).verify(bearer(minted), Scopes.empty)
      refused <- guard(now = Start.minusSeconds(120L)).verify(bearer(minted), Scopes.empty)
    } yield {
      assertEquals(tolerated.toOption.map(_.subject.value), Some("user-1"))
      assert(refused.left.toOption.exists(_.header.contains("invalid_token")))
    }
  }

  test("every error challenge says why in an error description") {
    for {
      expired <- guard(Start.plusSeconds(3720L)).verify(bearer(claims()), Scopes.empty)
      foreign <- guard().verify(
        bearer(claims(issuedBy = unsafe(Issuer.from("https://other.example")))),
        Scopes.empty
      )
      elsewhere <- guard(audience = unsafe(Audience.from("https://other.example")))
        .verify(bearer(claims()), Scopes.empty)
      narrow <- guard().verify(bearer(claims(scopes = "read")), unsafe(Scopes.parse("write")))
      split <- guard().verify(Some("Bearer a b"), Scopes.empty)
      keyless <- new BearerGuard[IO](
        IO.pure(Left(ParseFailure("Discovery", "down"))),
        issuer,
        clockAt(Start),
        resource
      )
        .verify(bearer(claims()), Scopes.empty)
    } yield {
      def described(refused: Either[BearerGuard.Challenge, JwtClaims]): Option[String] =
        refused.left.toOption
          .flatMap(c => """error_description="([^"]*)"""".r.findFirstMatchIn(c.header))
          .map(_.group(1))
      assertEquals(described(expired), Some("expired"))
      assertEquals(described(foreign), Some("issued by another issuer"))
      assertEquals(described(elsewhere), Some("meant for another audience"))
      assertEquals(described(narrow), Some("a required scope is not granted"))
      assertEquals(described(split), Some("the authorization holds more than a token"))
      assertEquals(described(keyless), Some("the signing keys are unavailable"))
    }
  }

  test("a description carries no quote or backslash, so the challenge stays one header value") {
    new BearerGuard[IO](
      IO.pure(Right(published)),
      issuer,
      clockAt(Start),
      resource,
      tokenTypes = Set("a\"b\\c")
    )
      .verify(bearer(claims()), Scopes.empty)
      .map { refused =>
        val header = refused.left.toOption.map(_.header).getOrElse("")
        assert("""error_description="[^"\\]*"$""".r.findFirstIn(header).isDefined, header)
      }
  }

  test("a missing token is challenged with neither an error nor a description") {
    guard()
      .verify(None, Scopes.empty)
      .map(refused => assertEquals(refused.left.toOption.map(_.header), Some("Bearer realm=\"oauth2\"")))
  }

  test("a token sent in a form body is verified as one sent in the authorization") {
    val token = bearer(claims()).get.drop("Bearer ".length)
    for {
      posted <- guard().verifyRequest(
        None,
        Map("access_token" -> token, "q" -> "1"),
        unsafe(Scopes.parse("read"))
      )
      beside <- guard().verifyRequest(Some("Basic abc"), Map("access_token" -> token), Scopes.empty)
      none <- guard().verifyRequest(None, Map("q" -> "1"), Scopes.empty)
    } yield {
      assertEquals(posted.toOption.map(_.subject.value), Some("user-1"))
      assertEquals(beside.toOption.map(_.subject.value), Some("user-1"))
      assertEquals(none.left.toOption, Some(BearerGuard.missing))
    }
  }

  test("a token sent both ways, or sent empty, is refused as an invalid request") {
    val token = bearer(claims()).get.drop("Bearer ".length)
    for {
      twice <- guard().verifyRequest(Some("Bearer " + token), Map("access_token" -> token), Scopes.empty)
      empty <- guard().verifyRequest(None, Map("access_token" -> ""), Scopes.empty)
    } yield {
      assertEquals(twice.left.toOption.map(_.status), Some(400))
      assert(
        twice.left.toOption.exists(
          _.header.contains("""error_description="the token is sent more than once"""")
        )
      )
      assertEquals(empty.left.toOption.map(_.status), Some(400))
      assert(empty.left.toOption.exists(_.header.contains("""error_description="the token is empty"""")))
    }
  }
}
