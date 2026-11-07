package kots.oauth2.client

import java.time.Instant

import cats.syntax.all._
import cats.effect.Concurrent
import cats.effect.kernel.Ref
import cats.effect.std.Semaphore
import fs2.Chunk

import kots.oauth2.core.Clock
import kots.oauth2.core.EndpointUri
import kots.oauth2.core.Issuer
import kots.oauth2.core.KeyId
import kots.oauth2.core.Lifetime
import kots.oauth2.core.ParseFailure
import kots.oauth2.jose.Alg
import kots.oauth2.jose.Jwk
import kots.oauth2.jose.Jwks
import io.circe.Json
import org.http4s.Request
import org.http4s.Uri
import org.http4s.client.Client

final case class DiscoveredMetadata(
    issuer: Issuer,
    authorizationEndpoint: EndpointUri,
    tokenEndpoint: EndpointUri,
    jwksUri: EndpointUri,
    userinfoEndpoint: Option[EndpointUri] = None
)

final class Discovery[F[_]: Concurrent] private (
    transport: Client[F],
    issuer: Issuer,
    document: String,
    clock: Clock[F],
    ttl: Lifetime,
    cooldown: Lifetime,
    maxBody: Int,
    documents: Ref[F, Option[(Instant, DiscoveredMetadata)]],
    published: Ref[F, Option[(Instant, Jwks)]],
    forced: Ref[F, Option[Instant]],
    documentsGate: Semaphore[F],
    publishedGate: Semaphore[F]
) {

  def metadata: F[Either[ParseFailure, DiscoveredMetadata]] =
    cached(documents, documentsGate)(fetchMetadata)

  def keys: F[Either[ParseFailure, Jwks]] =
    cached(published, publishedGate)(fetchKeys)

  def key(kid: KeyId): F[Either[ParseFailure, Jwk]] =
    keys.flatMap {
      case Left(failure) => failure.asLeft[Jwk].pure[F]
      case Right(set)    =>
        set.find(kid) match {
          case Some(found) => found.asRight[ParseFailure].pure[F]
          case None        =>
            refetched >> published.get.map(
              _.toRight(ParseFailure("Discovery", "no key for the kid"))
                .flatMap(_._2.find(kid).toRight(ParseFailure("Discovery", "no key for the kid")))
            )
        }
    }

  def refresh: F[Unit] =
    documents.set(None) >> published.set(None)

  private def refetched: F[Unit] =
    clock.instant.flatMap { now =>
      forced
        .modify {
          case Some(last) if !Lifetime.isExpired(now, last, cooldown) => (Some(last), false)
          case _                                                      => (Some(now), true)
        }
        .flatMap(allowed =>
          if (allowed)
            publishedGate.permit.surround(fetchKeys.flatMap {
              case Right(value) => published.set(Some((now, value)))
              case Left(_)      => ().pure[F]
            })
          else ().pure[F]
        )
    }

  private def cached[A](
      cache: Ref[F, Option[(Instant, A)]],
      lock: Semaphore[F]
  )(fetch: F[Either[ParseFailure, A]]): F[Either[ParseFailure, A]] =
    clock.instant.flatMap { now =>
      cache.get.flatMap {
        case Some((fetchedAt, value)) if !Lifetime.isExpired(now, fetchedAt, ttl) =>
          value.asRight[ParseFailure].pure[F]
        case _ => lock.permit.surround(renewed(cache, fetch, now))
      }
    }

  private def renewed[A](
      cache: Ref[F, Option[(Instant, A)]],
      fetch: F[Either[ParseFailure, A]],
      now: Instant
  ): F[Either[ParseFailure, A]] =
    cache.get.flatMap {
      case Some((fetchedAt, value)) if !Lifetime.isExpired(now, fetchedAt, ttl) =>
        value.asRight[ParseFailure].pure[F]
      case stale =>
        fetch.flatMap {
          case Right(value)  => cache.set(Some((now, value))).as(Right(value): Either[ParseFailure, A])
          case Left(failure) =>
            stale.fold(failure.asLeft[A])(_._2.asRight[ParseFailure]).pure[F]
        }
    }

  private def fetchMetadata: F[Either[ParseFailure, DiscoveredMetadata]] =
    body(s"${issuer.value}/.well-known/$document")
      .map(_.flatMap(Discovery.metadataOf(issuer, _)))

  private def fetchKeys: F[Either[ParseFailure, Jwks]] =
    metadata.flatMap {
      case Left(failure)   => failure.asLeft[Jwks].pure[F]
      case Right(document) => body(document.jwksUri.value).map(_.flatMap(Discovery.keysOf))
    }

  private def body(location: String): F[Either[ParseFailure, String]] =
    transport.run(Request[F](uri = Uri.unsafeFromString(location))).use { response =>
      if (!response.status.isSuccess)
        (Left(ParseFailure("Discovery", s"answered ${response.status.code}")): Either[ParseFailure, String])
          .pure[F]
      else
        response.body.take(maxBody.toLong + 1L).compile.to(Chunk).map { bytes =>
          if (bytes.size > maxBody) Left(ParseFailure("Discovery", "the document is too large"))
          else Right(new String(bytes.toArray, java.nio.charset.StandardCharsets.UTF_8))
        }
    }
}

object Discovery {

  val MaxBody: Int = 1048576

  val Cooldown: Lifetime = Lifetime.fromSeconds(10L).toOption.get

  def create[F[_]: Concurrent](
      transport: Client[F],
      issuer: Issuer,
      clock: Clock[F],
      ttl: Lifetime,
      cooldown: Lifetime = Cooldown,
      maxBody: Int = MaxBody
  ): F[Discovery[F]] =
    at(transport, issuer, "oauth-authorization-server", clock, ttl, cooldown, maxBody)

  /** The same, reading the document an OpenID Connect issuer publishes. */
  def openId[F[_]: Concurrent](
      transport: Client[F],
      issuer: Issuer,
      clock: Clock[F],
      ttl: Lifetime,
      cooldown: Lifetime = Cooldown,
      maxBody: Int = MaxBody
  ): F[Discovery[F]] =
    at(transport, issuer, "openid-configuration", clock, ttl, cooldown, maxBody)

  private def at[F[_]: Concurrent](
      transport: Client[F],
      issuer: Issuer,
      document: String,
      clock: Clock[F],
      ttl: Lifetime,
      cooldown: Lifetime,
      maxBody: Int
  ): F[Discovery[F]] =
    for {
      documents <- Ref.of[F, Option[(Instant, DiscoveredMetadata)]](None)
      published <- Ref.of[F, Option[(Instant, Jwks)]](None)
      forced <- Ref.of[F, Option[Instant]](None)
      documentsGate <- Semaphore[F](1L)
      publishedGate <- Semaphore[F](1L)
    } yield new Discovery(
      transport,
      issuer,
      document,
      clock,
      ttl,
      cooldown,
      maxBody,
      documents,
      published,
      forced,
      documentsGate,
      publishedGate
    )

  private def metadataOf(expected: Issuer, text: String): Either[ParseFailure, DiscoveredMetadata] =
    for {
      json <- parse(text)
      cursor = json.hcursor
      declared <- string(cursor, "issuer").flatMap(Issuer.from)
      _ <- Either.cond(declared == expected, (), ParseFailure("Discovery", "issuer does not match"))
      authorization <- string(cursor, "authorization_endpoint").flatMap(EndpointUri.from)
      token <- string(cursor, "token_endpoint").flatMap(EndpointUri.from)
      jwks <- string(cursor, "jwks_uri").flatMap(EndpointUri.from)
      userinfo <- cursor.get[String]("userinfo_endpoint").toOption.traverse(EndpointUri.from)
    } yield DiscoveredMetadata(declared, authorization, token, jwks, userinfo)

  def keys(text: String): Either[ParseFailure, Jwks] =
    for {
      json <- parse(text)
      entries <- json.hcursor
        .downField("keys")
        .values
        .toRight(ParseFailure("Discovery", "no keys array"))
    } yield Jwks(entries.toList.flatMap(entry => keyOf(entry).toOption))

  private def keysOf(text: String): Either[ParseFailure, Jwks] = keys(text)

  private def keyOf(entry: Json): Either[ParseFailure, Jwk] = {
    val cursor = entry.hcursor
    for {
      kid <- string(cursor, "kid").flatMap(KeyId.from)
      alg <- string(cursor, "alg").flatMap(Alg.from)
      kty <- string(cursor, "kty")
      key <- kty match {
        case "RSA" =>
          for {
            n <- string(cursor, "n")
            e <- string(cursor, "e")
            built <- Jwk.rsa(kid, alg, n, e)
          } yield built
        case "EC" =>
          for {
            crv <- string(cursor, "crv")
            x <- string(cursor, "x")
            y <- string(cursor, "y")
            built <- Jwk.ec(kid, alg, crv, x, y)
          } yield built
        case "OKP" =>
          for {
            crv <- string(cursor, "crv")
            x <- string(cursor, "x")
            built <- Jwk.okp(kid, alg, crv, x)
          } yield built
        case other => Left(ParseFailure("Discovery", s"unknown key type $other"))
      }
    } yield key
  }

  private def parse(text: String): Either[ParseFailure, Json] =
    io.circe.parser.parse(text).left.map(_ => ParseFailure("Discovery", "not json"))

  private def string(cursor: io.circe.HCursor, name: String): Either[ParseFailure, String] =
    cursor.get[String](name).left.map(_ => ParseFailure("Discovery", s"no $name"))
}
