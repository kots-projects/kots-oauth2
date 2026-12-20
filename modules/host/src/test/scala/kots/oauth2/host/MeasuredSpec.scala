package kots.oauth2.host

import cats.data.Kleisli
import cats.data.OptionT
import cats.effect.IO
import cats.syntax.all._
import kots.oauth2.http.Server
import kots.oauth2.store.memory.InMemoryMetrics
import munit.CatsEffectSuite
import org.http4s.HttpRoutes
import org.http4s.MediaType
import org.http4s.Method
import org.http4s.Request
import org.http4s.Response
import org.http4s.Status
import org.http4s.Uri
import org.http4s.headers.`Content-Type`
import org.http4s.headers.Location

class MeasuredSpec extends CatsEffectSuite {

  private type Key = (String, Int, Option[String])

  private def request(path: String): Request[IO] =
    Request[IO](method = Method.GET, uri = Uri.unsafeFromString(s"http://localhost$path"))

  private def answering(response: Response[IO]): HttpRoutes[IO] =
    Kleisli((_: Request[IO]) => OptionT.some[IO](response))

  private def json(status: Status, body: String): Response[IO] =
    Response[IO](status).withEntity(body).withContentType(`Content-Type`(MediaType.application.json))

  private def observed(
      routes: HttpRoutes[IO],
      templates: List[String],
      paths: String*
  ): IO[(List[String], Set[Key])] =
    for {
      metrics <- InMemoryMetrics.create[IO]
      measured = Measured(metrics, templates, routes)
      bodies <- paths.toList.traverse(path =>
        measured.run(request(path)).value.flatMap(_.traverse(_.as[String]))
      )
      counters <- metrics.counters
    } yield (bodies.flatten, counters.keySet)

  test("an answered request is counted with its endpoint, status and latency") {
    for {
      metrics <- InMemoryMetrics.create[IO]
      measured = Measured(metrics, List("/health"), Interpreter.routes[IO](List(Server.health[IO])))
      first <- measured.run(request("/health")).value
      _ <- measured.run(request("/health")).value
      counters <- metrics.counters
    } yield {
      assertEquals(first.map(_.status), Some(Status.Ok))
      val (count, nanos) = counters(("/health", 200, None))
      assertEquals(count, 2L)
      assert(nanos >= 0L)
      assertEquals(counters.size, 1)
    }
  }

  test("an unmatched request is not observed") {
    for {
      metrics <- InMemoryMetrics.create[IO]
      measured = Measured(metrics, List("/health"), Interpreter.routes[IO](List(Server.health[IO])))
      missed <- measured.run(request("/absent")).value
      counters <- metrics.counters
    } yield {
      assertEquals(missed, None)
      assertEquals(counters, Map.empty[Key, (Long, Long)])
    }
  }

  test("requests to one endpoint template are counted under it, whatever their path parameter") {
    observed(
      answering(Response[IO](Status.Unauthorized)),
      List("/token", "/register/{client_id}"),
      "/register/a",
      "/register/b"
    )
      .map { case (_, keys) => assertEquals(keys, Set[Key](("/register/{client_id}", 401, None))) }
  }

  test("an error answer is counted with its error code and passed on unchanged") {
    val body = """{"error":"invalid_grant","error_description":"the code is spent"}"""
    observed(answering(json(Status.BadRequest, body)), List("/token"), "/token").map { case (bodies, keys) =>
      assertEquals(bodies, List(body))
      assertEquals(keys, Set[Key](("/token", 400, Some("invalid_grant"))))
    }
  }

  test("an error redirected to the client is counted with its error code") {
    val redirected = Response[IO](Status.Found).putHeaders(
      Location(Uri.unsafeFromString("https://client.example/cb?error=access_denied&state=s"))
    )
    observed(answering(redirected), List("/authorize"), "/authorize")
      .map { case (_, keys) => assertEquals(keys, Set[Key](("/authorize", 302, Some("access_denied")))) }
  }

  test("an unknown, malformed or non-JSON error is counted without a code and passed on unchanged") {
    val unknown = """{"error":"<script>"}"""
    for {
      first <- observed(answering(json(Status.BadRequest, unknown)), List("/token"), "/token")
      second <- observed(answering(json(Status.BadRequest, "{not json")), List("/token"), "/token")
      third <- observed(
        answering(Response[IO](Status.BadRequest).withEntity("Invalid value")),
        List("/token"),
        "/token"
      )
    } yield {
      assertEquals(
        List(first, second, third).map(_._1),
        List(List(unknown), List("{not json"), List("Invalid value"))
      )
      assertEquals(
        List(first, second, third).flatMap(_._2),
        List.fill(3)(("/token", 400, None: Option[String]))
      )
    }
  }

  test("a successful JSON answer passes on unchanged and without a code") {
    observed(answering(json(Status.Ok, """{"error":"invalid_grant"}""")), List("/token"), "/token").map {
      case (bodies, keys) =>
        assertEquals(bodies, List("""{"error":"invalid_grant"}"""))
        assertEquals(keys, Set[Key](("/token", 200, None)))
    }
  }
}
