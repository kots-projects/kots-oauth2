package kots.oauth2.client

import java.time.Duration
import java.time.Instant

import cats.effect.IO
import cats.effect.kernel.Ref
import kots.oauth2.core.Clock
import kots.oauth2.core.EndpointUri
import kots.oauth2.core.Lifetime
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.TestClock
import kots.oauth2.jose.Fakes
import kots.oauth2.jose.Jwks
import munit.CatsEffectSuite
import org.http4s.Charset
import org.http4s.HttpApp
import org.http4s.Response
import org.http4s.Status
import org.http4s.client.Client

class JwksSourceSpec extends CatsEffectSuite {

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private val location: EndpointUri = unsafe(EndpointUri.from("https://server.example/jwks"))

  private val ttl: Lifetime = unsafe(Lifetime.fromSeconds(300L))

  private def body(kid: String): String =
    s"""{"keys":[{"kid":"$kid","kty":"RSA","alg":"RS256","use":"sig",""" +
      s""""n":"${Fakes.Modulus}","e":"${Fakes.Exponent}"}]}"""

  private def transport(down: Ref[IO, Boolean], fetches: Ref[IO, Int], kid: String): Client[IO] =
    Client.fromHttpApp(HttpApp[IO] { _ =>
      val encoder = org.http4s.EntityEncoder.stringEncoder[IO](Charset.`UTF-8`)
      fetches.update(_ + 1) >> down.get.map { refused =>
        if (refused) Response[IO](Status.InternalServerError)
        else Response[IO](Status.Ok).withEntity(body(kid))(encoder)
      }
    })

  private def clockOf(test: TestClock): Clock[IO] =
    new Clock[IO] {
      def instant: IO[Instant] = IO(test.instant)
    }

  test("a stale key set serves when the refetch fails") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      down <- Ref.of[IO, Boolean](false)
      fetches <- Ref.of[IO, Int](0)
      source <- JwksSource.url[IO](transport(down, fetches, "key-1"), location, clockOf(ticking), ttl)
      _ <- source.keys
      _ <- down.set(true)
      _ <- IO(ticking.advance(301L))
      stale <- source.keys
    } yield assertEquals(stale.toOption.map(_.keys.length), Some(1))
  }

  test("without the stale option a failed refetch is an error") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      down <- Ref.of[IO, Boolean](false)
      fetches <- Ref.of[IO, Int](0)
      source <- JwksSource.url[IO](
        transport(down, fetches, "key-1"),
        location,
        clockOf(ticking),
        ttl,
        staleOnError = false
      )
      _ <- source.keys
      _ <- down.set(true)
      _ <- IO(ticking.advance(301L))
      failed <- source.keys
    } yield assert(failed.isLeft)
  }

  test("a failing fetch is attempted again as many times as the retries allow") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      down <- Ref.of[IO, Boolean](true)
      fetches <- Ref.of[IO, Int](0)
      source <- JwksSource
        .url[IO](transport(down, fetches, "key-1"), location, clockOf(ticking), ttl, retries = 2)
      failed <- source.keys
      count <- fetches.get
    } yield {
      assert(failed.isLeft)
      assertEquals(count, 3)
    }
  }

  test("two sources verify one token") {
    val ticking = new TestClock(start, Duration.ofSeconds(1L))
    for {
      down <- Ref.of[IO, Boolean](false)
      fetches <- Ref.of[IO, Int](0)
      remote <- JwksSource.url[IO](transport(down, fetches, "key-remote"), location, clockOf(ticking), ttl)
      local = JwksSource[IO](IO.pure(Right(Jwks(List(Fakes.signingJwk)))))
      merged = JwksSource.merge[IO](remote, local)
      found <- merged.keys
      broken <- JwksSource.merge[IO](JwksSource[IO](IO.pure(Left(ParseFailure("x", "down")))), local).keys
      none <- JwksSource.merge[IO](JwksSource[IO](IO.pure(Left(ParseFailure("x", "down"))))).keys
    } yield {
      assertEquals(found.toOption.map(_.keys.length), Some(2))
      assertEquals(broken.toOption.map(_.keys.length), Some(1))
      assert(none.isLeft)
    }
  }
}
