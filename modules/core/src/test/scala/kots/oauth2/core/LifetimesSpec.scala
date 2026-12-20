package kots.oauth2.core

import java.time.Duration
import munit.FunSuite

class LifetimesSpec extends FunSuite {

  private def id(value: String): ClientId =
    ClientId.from(value).fold(failure => fail(failure.toString), identity)

  private val short: LifetimePolicy =
    LifetimePolicy.defaults.copy(accessToken =
      Lifetime.fromSeconds(60L).fold(failure => fail(failure.toString), identity)
    )

  test("a client with its own policy gets its lifetimes, the rest the fallback") {
    val lifetimes = Lifetimes(LifetimePolicy.defaults, Map(id("short") -> short))
    assertEquals(lifetimes.of(id("short"), TokenType.Access).seconds, 60L)
    assertEquals(lifetimes.of(id("other"), TokenType.Access).seconds, 3600L)
    assertEquals(lifetimes.of(id("short"), TokenType.Refresh), LifetimePolicy.defaults.refreshToken)
  }

  test("a clock skew is refused below zero or above its bound") {
    assertEquals(ClockSkew.from(Duration.ofSeconds(30L)).map(_.duration), Right(Duration.ofSeconds(30L)))
    assertEquals(ClockSkew.from(Duration.ZERO).map(_.duration), Right(Duration.ZERO))
    assertEquals(ClockSkew.from(ClockSkew.Bound).map(_.duration), Right(ClockSkew.Bound))
    assert(ClockSkew.from(Duration.ofSeconds(-1L)).isLeft)
    assert(ClockSkew.from(ClockSkew.Bound.plusSeconds(1L)).isLeft)
  }
}
