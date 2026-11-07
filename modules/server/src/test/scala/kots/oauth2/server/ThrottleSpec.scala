package kots.oauth2.server

import java.time.Instant

import cats.effect.IO
import cats.syntax.all._
import kots.oauth2.core.Clock
import kots.oauth2.core.IntrospectionResponse
import kots.oauth2.core.OAuth2Error
import kots.oauth2.core.Subject
import kots.oauth2.http.DeviceAuthorizationLogic
import kots.oauth2.http.DeviceAuthorizationResponse
import kots.oauth2.http.IntrospectionLogic
import kots.oauth2.http.TokenLogic
import kots.oauth2.http.VerificationLogic
import kots.oauth2.store.memory.InMemoryRateLimiter
import munit.CatsEffectSuite

class ThrottleSpec extends CatsEffectSuite {

  private val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private val clock: Clock[IO] = new Clock[IO] {
    def instant: IO[Instant] = IO.pure(Start)
  }

  private def limiter(limit: Int): IO[InMemoryRateLimiter[IO]] =
    InMemoryRateLimiter.create[IO](clock, limit, 60L)

  private val answered: TokenLogic[IO] = new TokenLogic[IO] {
    def apply(
        basic: Option[String],
        parameters: Map[String, String],
        proof: Option[String],
        certificate: Option[String],
        source: Option[String]
    ) =
      IO.pure(Left(OAuth2Error.InvalidGrant()))
  }

  private def request(id: String): Map[String, String] =
    Map("grant_type" -> "authorization_code", "client_id" -> id)

  test("the token logic passes through until the limit and then answers the wait") {
    for {
      limited <- limiter(2).map(Throttle.token[IO](_, answered))
      first <- limited(None, request("client-1"))
      second <- limited(None, request("client-1"))
      third <- limited(None, request("client-1"))
    } yield {
      assertEquals(first, Left(OAuth2Error.InvalidGrant()))
      assertEquals(second, Left(OAuth2Error.InvalidGrant()))
      assertEquals(third, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  test("clients are limited independently and a missing id shares one bucket") {
    for {
      limited <- limiter(1).map(Throttle.token[IO](_, answered))
      _ <- limited(None, request("client-1"))
      other <- limited(None, request("client-2"))
      bare <- limited(None, Map("grant_type" -> "authorization_code"))
      refused <- limited(None, Map("grant_type" -> "authorization_code"))
    } yield {
      assertEquals(other, Left(OAuth2Error.InvalidGrant()))
      assertEquals(bare, Left(OAuth2Error.InvalidGrant()))
      assertEquals(refused, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  test("the introspection and device logics are limited the same way") {
    val introspection = new IntrospectionLogic[IO] {
      def apply(basic: Option[String], parameters: Map[String, String], source: Option[String]) =
        IO.pure(Right(IntrospectionResponse.inactive))
    }
    val device = new DeviceAuthorizationLogic[IO] {
      def apply(basic: Option[String], parameters: Map[String, String], source: Option[String]) =
        IO.pure(Left(OAuth2Error.InvalidClient()): Either[OAuth2Error, DeviceAuthorizationResponse])
    }
    for {
      limitedIntrospection <- limiter(1).map(Throttle.introspection[IO](_, introspection))
      limitedDevice <- limiter(1).map(Throttle.device[IO](_, device))
      passed <- limitedIntrospection(None, Map("client_id" -> "client-1"))
      refused <- limitedIntrospection(None, Map("client_id" -> "client-1"))
      devicePassed <- limitedDevice(None, Map("client_id" -> "client-1"))
      deviceRefused <- limitedDevice(None, Map("client_id" -> "client-1"))
    } yield {
      assertEquals(passed, Right(IntrospectionResponse.inactive))
      assertEquals(refused, Left(OAuth2Error.RateLimited(60L)))
      assertEquals(devicePassed, Left(OAuth2Error.InvalidClient()))
      assertEquals(deviceRefused, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  private val entered: VerificationLogic[IO] = new VerificationLogic[IO] {
    def page(session: Option[String]) = IO.pure(Right("page"))

    def decide(session: Option[String], parameters: Map[String, String], source: Option[String]) =
      IO.pure(Right("entry"))
  }

  private def sessions(known: (String, String)*): Login[IO] = new Login[IO] {
    def subject(session: Option[SessionId]): IO[Option[Subject]] =
      IO.pure(session.flatMap(id => known.toMap.get(id.value)).flatMap(Subject.from(_).toOption))
  }

  test("entry is limited for the session that entered and not for another") {
    for {
      limited <- limiter(1).map(
        Throttle.verification[IO](_, sessions("s-1" -> "person-1", "s-2" -> "person-2"), entered)
      )
      first <- limited.decide(Some("s-1"), Map.empty)
      second <- limited.decide(Some("s-1"), Map.empty)
      other <- limited.decide(Some("s-2"), Map.empty)
    } yield {
      assertEquals(first, Right("entry"))
      assertEquals(second, Left(OAuth2Error.RateLimited(60L)))
      assertEquals(other, Right("entry"))
    }
  }

  test("an entry by a caller who is not signed in is answered and not counted") {
    for {
      limited <- limiter(1).map(Throttle.verification[IO](_, sessions("s-1" -> "person-1"), entered))
      _ <- limited.decide(Some("stranger"), Map.empty)
      _ <- limited.decide(None, Map.empty)
      owner <- limited.decide(Some("s-1"), Map.empty)
      refused <- limited.decide(Some("s-1"), Map.empty)
    } yield {
      assertEquals(owner, Right("entry"))
      assertEquals(refused, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  test("two sessions of one person draw on one entry budget") {
    for {
      limited <- limiter(1).map(
        Throttle.verification[IO](_, sessions("s-1" -> "person", "s-2" -> "person"), entered)
      )
      first <- limited.decide(Some("s-1"), Map.empty)
      second <- limited.decide(Some("s-2"), Map.empty)
    } yield {
      assertEquals(first, Right("entry"))
      assertEquals(second, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  private def basicOf(id: String): Option[String] =
    Some(java.util.Base64.getEncoder.encodeToString(s"$id:secret".getBytes("UTF-8")))

  test("one source cannot draw a fresh bucket by changing the client id") {
    for {
      limited <- limiter(1).map(Throttle.token[IO](_, answered))
      first <- limited(None, request("client-1"), None, None, Some("203.0.113.9"))
      varied <- limited(None, request("client-2"), None, None, Some("203.0.113.9"))
      elsewhere <- limited(None, request("client-3"), None, None, Some("203.0.113.10"))
    } yield {
      assertEquals(first, Left(OAuth2Error.InvalidGrant()))
      assertEquals(varied, Left(OAuth2Error.RateLimited(60L)))
      assertEquals(elsewhere, Left(OAuth2Error.InvalidGrant()))
    }
  }

  test("clients that authenticate with basic are keyed by their own id, not one shared key") {
    for {
      limited <- limiter(1).map(Throttle.token[IO](_, answered))
      first <- limited(basicOf("client-1"), Map("grant_type" -> "authorization_code"))
      other <- limited(basicOf("client-2"), Map("grant_type" -> "authorization_code"))
      again <- limited(basicOf("client-1"), Map("grant_type" -> "authorization_code"))
    } yield {
      assertEquals(first, Left(OAuth2Error.InvalidGrant()))
      assertEquals(other, Left(OAuth2Error.InvalidGrant()))
      assertEquals(again, Left(OAuth2Error.RateLimited(60L)))
    }
  }

  test("entries from one source draw on one budget whichever session makes them") {
    for {
      limited <- limiter(1).map(
        Throttle.verification[IO](_, sessions("s-1" -> "person-1", "s-2" -> "person-2"), entered)
      )
      first <- limited.decide(Some("s-1"), Map.empty, Some("203.0.113.9"))
      second <- limited.decide(Some("s-2"), Map.empty, Some("203.0.113.9"))
      elsewhere <- limited.decide(Some("s-2"), Map.empty, Some("203.0.113.10"))
    } yield {
      assertEquals(first, Right("entry"))
      assertEquals(second, Left(OAuth2Error.RateLimited(60L)))
      assertEquals(elsewhere, Right("entry"))
    }
  }

  test("a window that has ended is dropped from the limiter") {
    for {
      now <- cats.effect.Ref.of[IO, Instant](Start)
      moving = new Clock[IO] { def instant: IO[Instant] = now.get }
      held <- InMemoryRateLimiter.create[IO](moving, 1, 60L, 4)
      _ <- (1 to 5).toList.traverse_(n => held.acquire(s"key-$n"))
      before <- held.size
      _ <- now.set(Start.plusSeconds(120L))
      _ <- held.acquire("fresh")
      after <- held.size
    } yield {
      assertEquals(before, 5)
      assertEquals(after, 1)
    }
  }
}
