package kots.oauth2.store.memory

import cats.effect.IO
import kots.oauth2.store.Observation
import munit.CatsEffectSuite

class MemoryMetricsSpec extends CatsEffectSuite {

  test("observations are counted and their latency accumulated per endpoint, status and error code") {
    for {
      metrics <- InMemoryMetrics.create[IO]
      _ <- metrics.observed(Observation("/token", 200, None, 5L))
      _ <- metrics.observed(Observation("/token", 200, None, 7L))
      _ <- metrics.observed(Observation("/token", 400, Some("invalid_grant"), 3L))
      _ <- metrics.observed(Observation("/token", 400, Some("invalid_client"), 4L))
      counters <- metrics.counters
    } yield {
      assertEquals(counters.get(("/token", 200, None)), Some((2L, 12L)))
      assertEquals(counters.get(("/token", 400, Some("invalid_grant"))), Some((1L, 3L)))
      assertEquals(counters.get(("/token", 400, Some("invalid_client"))), Some((1L, 4L)))
      assertEquals(counters.get(("/jwks", 200, None)), None)
    }
  }
}
