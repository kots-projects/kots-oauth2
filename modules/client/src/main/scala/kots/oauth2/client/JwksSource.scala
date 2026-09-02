package kots.oauth2.client

import java.time.Instant

import cats.Monad
import cats.effect.Concurrent
import cats.effect.kernel.Ref
import cats.effect.std.Semaphore
import cats.syntax.all._
import fs2.Chunk

import kots.oauth2.core.Clock
import kots.oauth2.core.EndpointUri
import kots.oauth2.core.Lifetime
import kots.oauth2.core.ParseFailure
import kots.oauth2.jose.Jwks
import org.http4s.Request
import org.http4s.Uri
import org.http4s.client.Client

/** A published key set, as `BearerGuard` reads it. */
trait JwksSource[F[_]] {

  def keys: F[Either[ParseFailure, Jwks]]
}

object JwksSource {

  def apply[F[_]](read: F[Either[ParseFailure, Jwks]]): JwksSource[F] =
    new JwksSource[F] {
      def keys: F[Either[ParseFailure, Jwks]] = read
    }

  /** The key set at a url, kept for `ttl`, refetched `retries` more times on error. */
  def url[F[_]: Concurrent](
      transport: Client[F],
      location: EndpointUri,
      clock: Clock[F],
      ttl: Lifetime,
      retries: Int = 0,
      staleOnError: Boolean = true,
      maxBody: Int = Discovery.MaxBody
  ): F[JwksSource[F]] =
    for {
      cache <- Ref.of[F, Option[(Instant, Jwks)]](None)
      gate <- Semaphore[F](1L)
    } yield new JwksSource[F] {
      def keys: F[Either[ParseFailure, Jwks]] =
        clock.instant.flatMap { now =>
          cache.get.flatMap {
            case Some((fetchedAt, value)) if !Lifetime.isExpired(now, fetchedAt, ttl) =>
              value.asRight[ParseFailure].pure[F]
            case _ => gate.permit.surround(renewed(now))
          }
        }

      private def renewed(now: Instant): F[Either[ParseFailure, Jwks]] =
        cache.get.flatMap {
          case Some((fetchedAt, value)) if !Lifetime.isExpired(now, fetchedAt, ttl) =>
            value.asRight[ParseFailure].pure[F]
          case stale =>
            attempt(retries).flatMap {
              case Right(value)  => cache.set(Some((now, value))).as(value.asRight[ParseFailure])
              case Left(failure) =>
                (if (staleOnError) stale.map(_._2).toRight(failure) else Left(failure)).pure[F]
            }
        }

      private def attempt(remaining: Int): F[Either[ParseFailure, Jwks]] =
        fetch.flatMap {
          case Left(_) if remaining > 0 => attempt(remaining - 1)
          case other                    => other.pure[F]
        }

      private def fetch: F[Either[ParseFailure, Jwks]] =
        transport
          .run(Request[F](uri = Uri.unsafeFromString(location.value)))
          .use { response =>
            if (!response.status.isSuccess)
              (Left(ParseFailure("JwksSource", s"answered ${response.status.code}")): Either[
                ParseFailure,
                String
              ]).pure[F]
            else
              response.body.take(maxBody.toLong + 1L).compile.to(Chunk).map { bytes =>
                if (bytes.size > maxBody) Left(ParseFailure("JwksSource", "the document is too large"))
                else Right(new String(bytes.toArray, java.nio.charset.StandardCharsets.UTF_8))
              }
          }
          .map(_.flatMap(Discovery.keys))
          .handleError(_ => Left(ParseFailure("JwksSource", "the key set is unreachable")))
    }

  /** The keys of every source that answers; a failure only when none does. */
  def merge[F[_]: Monad](first: JwksSource[F], rest: JwksSource[F]*): JwksSource[F] =
    JwksSource(
      (first +: rest.toList).traverse(_.keys).map { answers =>
        val found = answers.collect { case Right(set) => set }
        if (found.isEmpty) answers.head.map(_ => Jwks.empty)
        else Right(Jwks(found.flatMap(_.keys)))
      }
    )
}
