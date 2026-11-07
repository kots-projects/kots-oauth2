package kots.oauth2.server

import cats.syntax.all._
import cats.Monad

import kots.oauth2.core.ClientCredentials
import kots.oauth2.core.OAuth2Error
import kots.oauth2.core.Subject
import kots.oauth2.http.DeviceAuthorizationLogic
import kots.oauth2.http.IntrospectionLogic
import kots.oauth2.http.TokenLogic
import kots.oauth2.http.VerificationLogic
import kots.oauth2.store.RateLimiter

object Throttle {

  val AnonymousKey: String = "anonymous"

  def key(parameters: Map[String, String]): String =
    parameters.getOrElse("client_id", AnonymousKey)

  def keys(
      basic: Option[String],
      parameters: Map[String, String],
      source: Option[String]
  ): List[String] =
    source.map(SourceKey + " " + _).toList :+
      basic
        .flatMap(held => ClientCredentials.fromBasic(held).toOption)
        .map(_.id.value)
        .getOrElse(key(parameters))

  val SourceKey: String = "source"

  def token[F[_]: Monad](limiter: RateLimiter[F], inner: TokenLogic[F]): TokenLogic[F] =
    new TokenLogic[F] {
      def apply(
          basic: Option[String],
          parameters: Map[String, String],
          proof: Option[String],
          certificate: Option[String],
          source: Option[String]
      ) =
        limited(limiter, keys(basic, parameters, source))(
          inner(basic, parameters, proof, certificate, source)
        )
    }

  def introspection[F[_]: Monad](
      limiter: RateLimiter[F],
      inner: IntrospectionLogic[F]
  ): IntrospectionLogic[F] =
    new IntrospectionLogic[F] {
      def apply(basic: Option[String], parameters: Map[String, String], source: Option[String]) =
        limited(limiter, keys(basic, parameters, source))(inner(basic, parameters, source))
    }

  def device[F[_]: Monad](
      limiter: RateLimiter[F],
      inner: DeviceAuthorizationLogic[F]
  ): DeviceAuthorizationLogic[F] =
    new DeviceAuthorizationLogic[F] {
      def apply(basic: Option[String], parameters: Map[String, String], source: Option[String]) =
        limited(limiter, keys(basic, parameters, source))(inner(basic, parameters, source))
    }

  val VerificationKey: String = "verification"

  def verification[F[_]: Monad](
      limiter: RateLimiter[F],
      login: Login[F],
      inner: VerificationLogic[F]
  ): VerificationLogic[F] =
    new VerificationLogic[F] {
      def page(session: Option[String]) = inner.page(session)

      def decide(session: Option[String], parameters: Map[String, String], source: Option[String]) =
        login.subject(session.flatMap(raw => SessionId.from(raw).toOption)).flatMap {
          case None          => inner.decide(session, parameters, source)
          case Some(subject) =>
            limited(
              limiter,
              source.map(VerificationKey + " " + SourceKey + " " + _).toList :+ entry(subject)
            )(
              inner.decide(session, parameters, source)
            )
        }
    }

  private def entry(subject: Subject): String =
    VerificationKey + " " + subject.value

  private def limited[F[_]: Monad, A](limiter: RateLimiter[F], keys: List[String])(
      inner: => F[Either[OAuth2Error, A]]
  ): F[Either[OAuth2Error, A]] =
    keys.collectFirstSomeM(limiter.acquire).flatMap {
      case Some(retryAfter) =>
        (OAuth2Error.RateLimited(retryAfter): OAuth2Error).asLeft[A].pure[F]
      case None => inner
    }
}
