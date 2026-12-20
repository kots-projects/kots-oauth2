package kots.oauth2.host

import cats.effect.IO
import cats.syntax.all._
import com.comcast.ip4s.Port
import munit.CatsEffectSuite
import org.http4s.BasicCredentials
import org.http4s.Method
import org.http4s.Request
import org.http4s.Status
import org.http4s.Uri
import org.http4s.UrlForm
import org.http4s.ember.client.EmberClientBuilder
import org.http4s.headers.Authorization

class DevelopmentSpec extends CatsEffectSuite {

  private def field(text: String, name: String): String =
    io.circe.parser
      .parse(text)
      .toOption
      .flatMap(_.hcursor.get[String](name).toOption)
      .getOrElse(sys.error(s"no $name in $text"))

  test("the development server answers discovery and issues a seeded token over real http") {
    val bound = for {
      server <- Development.server[IO](Port.fromInt(0).get)
      client <- EmberClientBuilder.default[IO].build
    } yield (server, client)
    bound.use { case (server, client) =>
      val base = s"http://localhost:${server.address.getPort}"
      val accepts = org.http4s.headers.Accept(org.http4s.MediaType.application.json)
      for {
        metadata <- client.expect[String](
          Request[IO](
            uri = Uri.unsafeFromString(s"$base/.well-known/oauth-authorization-server"),
            headers = org.http4s.Headers(accepts)
          )
        )
        token <- client.expect[String](
          Request[IO](
            method = Method.POST,
            uri = Uri.unsafeFromString(s"$base/token"),
            headers = org.http4s.Headers(
              Authorization(BasicCredentials(Development.SeedClientId, Development.SeedClientSecret)),
              accepts
            )
          ).withEntity(
            UrlForm(
              "grant_type" -> "client_credentials",
              "client_id" -> Development.SeedClientId
            )
          )
        )
        jwks <- client.status(Request[IO](uri = Uri.unsafeFromString(s"$base/jwks")))
      } yield {
        assertEquals(field(metadata, "issuer"), Development.SeedIssuer)
        assertEquals(
          field(metadata, "jwks_uri"),
          s"${Development.SeedIssuer}/${kots.oauth2.http.Endpoints.JwksPath}"
        )
        assertEquals(
          field(metadata, "registration_endpoint"),
          s"${Development.SeedIssuer}/${kots.oauth2.http.Endpoints.RegisterPath}"
        )
        assertEquals(
          field(metadata, "device_authorization_endpoint"),
          s"${Development.SeedIssuer}/${kots.oauth2.http.Endpoints.DeviceAuthorizationPath}"
        )
        assert(field(token, "access_token").count(_ == '.') == 2)
        assertEquals(jwks, Status.Ok)
      }
    }
  }

  private def grants(text: String): List[String] =
    io.circe.parser
      .parse(text)
      .toOption
      .flatMap(_.hcursor.get[List[String]]("grant_types_supported").toOption)
      .getOrElse(sys.error(s"no grant_types_supported in $text"))

  test("the served metadata offers the assertion grant only where issuers are configured") {
    def document(issuers: Option[kots.oauth2.server.AssertionIssuers[IO]]): IO[String] =
      Development.assembled[IO](issuers).flatMap { case (served, _) =>
        served
          .run(
            Request[IO](
              uri = Uri.unsafeFromString(
                "http://localhost/.well-known/oauth-authorization-server"
              )
            )
          )
          .value
          .flatMap(_.fold(IO.pure(""))(_.bodyText.compile.string))
      }
    for {
      without <- document(None)
      configured <- document(Some(kots.oauth2.server.AssertionIssuers.static[IO](Map.empty)))
    } yield {
      assert(!grants(without).contains(kots.oauth2.core.GrantType.IdJag.value))
      assert(grants(configured).contains(kots.oauth2.core.GrantType.IdJag.value))
    }
  }

  test("the trusted issuer list is read from configuration and fails closed") {
    assertEquals(DevServer.trusted(None), Right(Nil))
    assertEquals(DevServer.trusted(Some("")), Right(Nil))
    assertEquals(
      DevServer.trusted(Some("https://idp.example, https://other.example")).map(_.map(_.value)),
      Right(List("https://idp.example", "https://other.example"))
    )
    assert(DevServer.trusted(Some("not an issuer")).isLeft)
  }

  test("the discovered document leads back to the server that published it") {
    val accepts = org.http4s.headers.Accept(org.http4s.MediaType.application.json)
    val bound = for {
      server <- Development.server[IO](Port.fromInt(28100).get, None, "http://localhost:28100")
      client <- EmberClientBuilder.default[IO].build
    } yield (server, client)
    bound.use { case (server, client) =>
      val base = s"http://localhost:${server.address.getPort}"
      for {
        metadata <- client.expect[String](
          Request[IO](
            uri = Uri.unsafeFromString(s"$base/.well-known/oauth-authorization-server"),
            headers = org.http4s.Headers(accepts)
          )
        )
        token <- client
          .run(
            Request[IO](
              method = Method.POST,
              uri = Uri.unsafeFromString(field(metadata, "token_endpoint")),
              headers = org.http4s.Headers(
                Authorization(
                  BasicCredentials(Development.SeedClientId, Development.SeedClientSecret)
                ),
                accepts
              )
            ).withEntity(UrlForm("grant_type" -> "client_credentials"))
          )
          .use(response => IO.pure(response.status))
      } yield {
        assertEquals(field(metadata, "issuer"), base)
        assertEquals(token, Status.Ok)
      }
    }
  }

  test("the served issuer is read from configuration and falls back to the bound address") {
    assertEquals(DevServer.served(None, 8080), Right("http://localhost:8080"))
    assertEquals(DevServer.served(Some(""), 9000), Right("http://localhost:9000"))
    assertEquals(DevServer.served(Some("https://issuer.example"), 8080), Right("https://issuer.example"))
    assert(DevServer.served(Some("not an issuer"), 8080).isLeft)
  }

  test("the advertised verification address is a page a person can visit") {
    val accepts = org.http4s.headers.Accept(org.http4s.MediaType.application.json)
    val bound = for {
      server <- Development.server[IO](Port.fromInt(28120).get, None, "http://localhost:28120")
      client <- EmberClientBuilder.default[IO].build
    } yield (server, client)
    bound.use { case (server, client) =>
      val base = s"http://localhost:${server.address.getPort}"
      for {
        device <- client.expect[String](
          Request[IO](
            method = Method.POST,
            uri = Uri.unsafeFromString(s"$base/${kots.oauth2.http.Endpoints.DeviceAuthorizationPath}"),
            headers = org.http4s.Headers(
              Authorization(BasicCredentials(Development.SeedClientId, Development.SeedClientSecret)),
              accepts
            )
          ).withEntity(UrlForm("scope" -> "read"))
        )
        advertised = field(device, "verification_uri")
        anonymous <- client.run(Request[IO](uri = Uri.unsafeFromString(advertised))).use { response =>
          response.bodyText.compile.string.map(response.status -> _)
        }
        visited <- client
          .run(
            Request[IO](uri = Uri.unsafeFromString(advertised))
              .addCookie(kots.oauth2.http.Endpoints.SessionCookie, Development.SeedSession)
          )
          .use(response => response.bodyText.compile.string.map(response.status -> _))
      } yield {
        assertEquals(advertised, s"$base/${kots.oauth2.http.Endpoints.VerificationPath}")
        assertEquals(anonymous._1, Status.Ok)
        assert(anonymous._2.contains("sign in first"), anonymous._2)
        assertEquals(visited._1, Status.Ok)
        assert(visited._2.contains("user_code"), visited._2)
      }
    }
  }

  test("entry is budgeted for a person typing while the token endpoint keeps its own") {
    val codes = List(
      "BCDF-GHJK",
      "BCDF-GHJL",
      "BCDF-GHJM",
      "BCDF-GHJN",
      "BCDF-GHJP",
      "BCDF-GHJQ",
      "BCDF-GHJR",
      "BCDF-GHJS",
      "BCDF-GHJT",
      "BCDF-GHJV",
      "BCDF-GHJW",
      "BCDF-GHJX"
    )
    Development.assembled[IO]().flatMap { case (served, _) =>
      def entry(code: String): IO[Option[Status]] =
        served
          .run(
            Request[IO](
              method = Method.POST,
              uri = Uri.unsafeFromString(s"http://localhost/${kots.oauth2.http.Endpoints.VerificationPath}")
            ).withEntity(UrlForm("user_code" -> code))
              .addCookie(kots.oauth2.http.Endpoints.SessionCookie, Development.SeedSession)
          )
          .value
          .map(_.map(_.status))
      for {
        answers <- codes.traverse(entry)
        token <- served
          .run(
            Request[IO](
              method = Method.POST,
              uri = Uri.unsafeFromString("http://localhost/token"),
              headers = org.http4s.Headers(
                Authorization(BasicCredentials(Development.SeedClientId, Development.SeedClientSecret))
              )
            ).withEntity(UrlForm("grant_type" -> "client_credentials"))
          )
          .value
          .map(_.map(_.status))
      } yield {
        assertEquals(answers.head, Some(Status.Ok))
        assert(answers.contains(Some(Status.TooManyRequests)), answers.toString)
        assertEquals(token, Some(Status.Ok))
      }
    }
  }

  test("two seeded sessions of one person draw on one entry budget") {
    val codes = List("BCDF-GHJK", "BCDF-GHJL", "BCDF-GHJM", "BCDF-GHJN", "BCDF-GHJP", "BCDF-GHJQ")
    Development.assembled[IO]().flatMap { case (served, _) =>
      def entry(cookie: String, code: String): IO[(Status, String)] =
        served
          .run(
            Request[IO](
              method = Method.POST,
              uri = Uri.unsafeFromString(s"http://localhost/${kots.oauth2.http.Endpoints.VerificationPath}")
            ).withEntity(UrlForm("user_code" -> code))
              .addCookie(kots.oauth2.http.Endpoints.SessionCookie, cookie)
          )
          .value
          .flatMap(
            _.fold(IO.pure(Status.NotFound -> ""))(answer =>
              answer.bodyText.compile.string.map(answer.status -> _)
            )
          )
      for {
        first <- codes.traverse(entry(Development.SeedSession, _))
        second <- codes.traverse(entry(Development.SecondSeedSession, _))
      } yield {
        assert(!second.head._2.contains("sign in first"), second.head._2)
        assert(
          (first ++ second).exists(_._1 == Status.TooManyRequests),
          (first ++ second).map(_._1).toString
        )
      }
    }
  }

  test("a configured sign in address is where a person with no session is sent") {
    val signIn = kots.oauth2.core.EndpointUri.from("https://dev.example/sign-in").toOption.get
    def arrival(routes: org.http4s.HttpRoutes[IO]): IO[(Status, String)] =
      routes
        .run(
          Request[IO](
            uri = Uri.unsafeFromString(
              "http://localhost/authorize?response_type=code" +
                s"&client_id=${Development.SeedClientId}" +
                "&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&scope=read&state=xyz" +
                "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
            )
          )
        )
        .value
        .map(
          _.fold(Status.NotFound -> "")(answer =>
            answer.status -> answer.headers.headers
              .find(_.name.toString == "Location")
              .map(_.value)
              .getOrElse("")
          )
        )
    for {
      configured <- Development.assembled[IO](signIn = Some(signIn)).flatMap { case (routes, _) =>
        arrival(routes)
      }
      bare <- Development.assembled[IO]().flatMap { case (routes, _) => arrival(routes) }
    } yield {
      assertEquals(configured._1, Status.Found)
      assertEquals(configured._2, signIn.value)
      assertEquals(bare._1, Status.Found)
      assert(bare._2.contains("error=access_denied"), bare._2)
    }
  }

  test("the sign in address is read from configuration and fails closed") {
    assertEquals(DevServer.signIn(None), Right(None))
    assertEquals(DevServer.signIn(Some("")), Right(None))
    assertEquals(
      DevServer.signIn(Some("https://dev.example/sign-in")).map(_.map(_.value)),
      Right(Some("https://dev.example/sign-in"))
    )
    assert(DevServer.signIn(Some("not an address")).isLeft)
  }

  test("the assembled routes count each answer under the template of its endpoint") {
    for {
      metrics <- kots.oauth2.store.memory.InMemoryMetrics.create[IO]
      served <- Development.assembled[IO](metrics = Some(metrics)).map(_._1)
      _ <- List("first", "second").traverse_ { id =>
        served.run(Request[IO](method = Method.GET, uri = Uri.unsafeFromString(s"/register/$id"))).value
      }
      counters <- metrics.counters
    } yield assertEquals(counters.keySet.map(_._1), Set("/register/{client_id}"))
  }
}
