package kots.oauth2.host

import cats.syntax.all._
import cats.data.Kleisli
import cats.data.OptionT
import cats.effect.Temporal

import fs2.Chunk
import fs2.Stream
import io.circe.parser.parse
import kots.oauth2.core.OAuth2Error
import kots.oauth2.store.Metrics
import kots.oauth2.store.Observation
import org.http4s.HttpRoutes
import org.http4s.MediaType
import org.http4s.Response
import org.http4s.Uri
import org.http4s.headers.Location

object Measured {

  /** Routes whose answers are counted by endpoint template, status and code. */
  def apply[F[_]: Temporal](
      metrics: Metrics[F],
      templates: List[String],
      routes: HttpRoutes[F]
  ): HttpRoutes[F] = {
    val known = templates.map(template => template -> segments(template))
    Kleisli { request =>
      OptionT {
        Temporal[F].monotonic.flatMap { begun =>
          routes.run(request).value.flatMap {
            case Some(response) =>
              labelled(response).flatMap { case (error, passed) =>
                Temporal[F].monotonic.flatMap { finished =>
                  metrics
                    .observed(
                      Observation(
                        endpoint(known, request.uri.path),
                        response.status.code,
                        error,
                        (finished - begun).toNanos
                      )
                    )
                    .as(passed.some)
                }
              }
            case None => Temporal[F].pure(None: Option[Response[F]])
          }
        }
      }
    }
  }

  /** The label of a path that no template matches. */
  val Unmatched: String = "unmatched"

  private def segments(path: String): Vector[String] = path.split('/').toVector.filter(_.nonEmpty)

  private def endpoint(known: List[(String, Vector[String])], path: Uri.Path): String = {
    val parts = path.segments.map(_.decoded()).toVector
    known
      .collectFirst {
        case (template, pattern)
            if pattern.size == parts.size &&
              pattern.zip(parts).forall { case (expected, part) =>
                expected.startsWith("{") || expected == part
              } =>
          template
      }
      .getOrElse(Unmatched)
  }

  private def coded(code: Option[String]): Option[String] = code.filter(OAuth2Error.knownCodes.contains)

  private def labelled[F[_]: Temporal](response: Response[F]): F[(Option[String], Response[F])] =
    if (response.status.responseClass == org.http4s.Status.Redirection)
      Temporal[F].pure(
        (coded(response.headers.get[Location].flatMap(_.uri.query.params.get("error"))), response)
      )
    else if (
      response.status.code < 400 || !response.contentType.exists(_.mediaType == MediaType.application.json)
    )
      Temporal[F].pure((None, response))
    else
      response.body.compile.to(Chunk).map { bytes =>
        val error = parse(new String(bytes.toArray, java.nio.charset.StandardCharsets.UTF_8)).toOption
          .flatMap(_.hcursor.get[String]("error").toOption)
        (coded(error), response.withBodyStream(Stream.chunk(bytes)))
      }
}
