package kots.oauth2.client

import java.time.Duration
import java.time.Instant

import cats.effect.IO
import cats.effect.kernel.Ref
import cats.syntax.all._
import kots.oauth2.core.Clock
import kots.oauth2.core.Issuer
import kots.oauth2.core.Lifetime
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.TestClock
import kots.oauth2.jose.Fakes
import munit.CatsEffectSuite
import org.http4s.Charset
import org.http4s.HttpApp
import org.http4s.Response
import org.http4s.Status
import org.http4s.client.Client

class DiscoverySpec extends CatsEffectSuite {

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private val issuer: Issuer = unsafe(Issuer.from("https://server.example"))

  private val ttl: Lifetime = unsafe(Lifetime.fromSeconds(300L))

  private def metadataBody: String =
    """{"issuer":"https://server.example",""" +
      """"authorization_endpoint":"https://server.example/authorize",""" +
      """"token_endpoint":"https://server.example/token",""" +
      """"jwks_uri":"https://server.example/jwks"}"""

  private def jwksBody(kid: String): String =
    s"""{"keys":[{"kid":"$kid","kty":"RSA","alg":"RS256","use":"sig",""" +
      s""""n":"${Fakes.Modulus}","e":"${Fakes.Exponent}"}]}"""

  private def transport(
      fetches: Ref[IO, Int],
      kid: Ref[IO, String],
      served: String => String = identity
  ): Client[IO] =
    Client.fromHttpApp(HttpApp[IO] { request =>
      val encoder = org.http4s.EntityEncoder.stringEncoder[IO](Charset.`UTF-8`)
      fetches.update(_ + 1) >> kid.get.map { current =>
        val body =
          if (request.uri.path.toString.contains("jwks")) jwksBody(current)
          else metadataBody
        Response[IO](Status.Ok).withEntity(served(body))(encoder)
      }
    })

  private def clockOf(test: TestClock): Clock[IO] =
    new Clock[IO] {
      def instant: IO[Instant] = IO(test.instant)
    }

  test("discovery is fetched once inside the lifetime and again after it") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      discovery <- Discovery.create[IO](transport(fetches, kid), issuer, clockOf(ticking), ttl)
      first <- discovery.metadata
      second <- discovery.metadata
      inside <- fetches.get
      _ <- IO(ticking.advance(301L))
      _ <- discovery.metadata
      after <- fetches.get
    } yield {
      assertEquals(first.toOption.get.tokenEndpoint.value, "https://server.example/token")
      assertEquals(second.toOption.get.jwksUri.value, "https://server.example/jwks")
      assertEquals(inside, 1)
      assertEquals(after, 2)
    }
  }

  test("a published key is found and an unknown kid forces one refreshing refetch") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      discovery <- Discovery.create[IO](transport(fetches, kid), issuer, clockOf(ticking), ttl)
      found <- discovery.key(Fakes.keyId("key-1"))
      _ <- kid.set("key-2")
      rotated <- discovery.key(Fakes.keyId("key-2"))
      missing <- discovery.key(Fakes.keyId("key-9"))
    } yield {
      assertEquals(found.toOption.map(_.kid.value), Some("key-1"))
      assertEquals(rotated.toOption.map(_.kid.value), Some("key-2"))
      assert(missing.isLeft)
    }
  }

  test("the published key set is cached as a whole") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      discovery <- Discovery.create[IO](transport(fetches, kid), issuer, clockOf(ticking), ttl)
      first <- discovery.keys
      second <- discovery.keys
      count <- fetches.get
    } yield {
      assertEquals(first.toOption.map(_.keys.length), Some(1))
      assertEquals(second.map(_.keys.length), Right(1): Either[ParseFailure, Int])
      assertEquals(count, 2)
    }
  }

  private def failing(down: Ref[IO, Boolean], fetches: Ref[IO, Int], padding: Int = 0): Client[IO] =
    Client.fromHttpApp(HttpApp[IO] { request =>
      val encoder = org.http4s.EntityEncoder.stringEncoder[IO](Charset.`UTF-8`)
      fetches.update(_ + 1) >> down.get.map { refused =>
        val body =
          if (request.uri.path.toString.contains("jwks")) jwksBody("key-1") + " " * padding
          else metadataBody
        if (refused) Response[IO](Status.InternalServerError)
        else Response[IO](Status.Ok).withEntity(body)(encoder)
      }
    })

  test("the stale key set serves when a refetch after the lifetime fails") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      down <- Ref.of[IO, Boolean](false)
      discovery <- Discovery.create[IO](failing(down, fetches), issuer, clockOf(ticking), ttl)
      _ <- discovery.keys
      _ <- down.set(true)
      _ <- IO(ticking.advance(301L))
      stale <- discovery.keys
      found <- discovery.key(Fakes.keyId("key-1"))
    } yield {
      assertEquals(stale.toOption.map(_.keys.length), Some(1))
      assertEquals(found.toOption.map(_.kid.value), Some("key-1"))
    }
  }

  test("unknown kids refetch the key set once inside the cooldown") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      down <- Ref.of[IO, Boolean](false)
      discovery <- Discovery.create[IO](failing(down, fetches), issuer, clockOf(ticking), ttl)
      _ <- discovery.keys
      before <- fetches.get
      _ <- List("a", "b", "c", "d").traverse_(name => discovery.key(Fakes.keyId(name)))
      after <- fetches.get
    } yield assertEquals(after - before, 1)
  }

  test("a body beyond the cap is refused") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      down <- Ref.of[IO, Boolean](false)
      discovery <- Discovery.create[IO](
        failing(down, fetches, padding = 4096),
        issuer,
        clockOf(ticking),
        ttl,
        maxBody = 2048
      )
      keys <- discovery.keys
    } yield assert(keys.isLeft)
  }

  test("a metadata document naming another issuer is refused") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      discovery <- Discovery.create[IO](
        transport(fetches, kid, _.replace("https://server.example\"", "https://other.example\"")),
        issuer,
        clockOf(ticking),
        ttl
      )
      answered <- discovery.metadata
    } yield assert(answered.isLeft)
  }

  test("an explicit refresh forgets both caches") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      discovery <- Discovery.create[IO](transport(fetches, kid), issuer, clockOf(ticking), ttl)
      _ <- discovery.metadata
      _ <- discovery.keys
      _ <- discovery.refresh
      _ <- discovery.metadata
      _ <- discovery.keys
      count <- fetches.get
    } yield assertEquals(count, 4)
  }

  test("a published key set keeps only the usable signing keys") {
    val text =
      s"""{"keys":[
         |{"kid":"sig-1","kty":"RSA","alg":"RS256","use":"sig","n":"${Fakes.Modulus}","e":"AQAB"},
         |{"kid":"enc-1","kty":"RSA","alg":"RSA-OAEP","use":"enc","n":"${Fakes.Modulus}","e":"AQAB"},
         |{"kid":"odd-1","kty":"oct","alg":"HS256","k":"secret"},
         |{"kty":"RSA","alg":"RS256","n":"${Fakes.Modulus}","e":"AQAB"}
         |]}""".stripMargin
    val parsed = Discovery.keys(text).toOption.get
    assertEquals(parsed.keys.map(_.kid.value), List("sig-1"))
    assert(Discovery.keys("""{"nokeys":true}""").isLeft)
    assert(Discovery.keys("not json").isLeft)
  }

  test("the userinfo endpoint is read when the document declares one") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    val declaring: String => String =
      _.replace("}", ""","userinfo_endpoint":"https://server.example/userinfo"}""")
    for {
      fetches <- Ref.of[IO, Int](0)
      kid <- Ref.of[IO, String]("key-1")
      declared <- Discovery.create[IO](transport(fetches, kid, declaring), issuer, clockOf(ticking), ttl)
      found <- declared.metadata
      silent <- Discovery.create[IO](transport(fetches, kid), issuer, clockOf(ticking), ttl)
      none <- silent.metadata
      broken <- Discovery.create[IO](
        transport(fetches, kid, _.replace("}", ""","userinfo_endpoint":"not a uri"}""")),
        issuer,
        clockOf(ticking),
        ttl
      )
      refused <- broken.metadata
    } yield {
      assertEquals(
        found.toOption.flatMap(_.userinfoEndpoint).map(_.value),
        Some("https://server.example/userinfo")
      )
      assertEquals(none.toOption.map(_.userinfoEndpoint), Some(None))
      assert(refused.isLeft)
    }
  }

  test("an OpenID issuer is discovered at its openid-configuration") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      asked <- Ref.of[IO, List[String]](Nil)
      served = Client.fromHttpApp(HttpApp[IO] { request =>
        asked
          .update(_ :+ request.uri.path.renderString)
          .as(
            Response[IO](Status.Ok)
              .withEntity(metadataBody)(org.http4s.EntityEncoder.stringEncoder[IO](Charset.`UTF-8`))
          )
      })
      discovery <- Discovery.openId[IO](served, issuer, clockOf(ticking), ttl)
      found <- discovery.metadata
      paths <- asked.get
    } yield {
      assertEquals(found.toOption.map(_.tokenEndpoint.value), Some("https://server.example/token"))
      assertEquals(paths, List("/.well-known/openid-configuration"))
    }
  }
}
