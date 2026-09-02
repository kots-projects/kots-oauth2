package kots.oauth2.server

import cats.Monad
import cats.data.ValidatedNec
import cats.syntax.all._

import kots.oauth2.core.AuthorizationCode
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.AuthorizationRequest
import kots.oauth2.core.ClientFault
import kots.oauth2.core.ClientId
import kots.oauth2.core.Clock
import kots.oauth2.core.CodeChallengeMethod
import kots.oauth2.core.Entropy
import kots.oauth2.core.Lifetime
import kots.oauth2.core.LifetimePolicy
import kots.oauth2.core.OAuth2Error
import kots.oauth2.core.Pkce
import kots.oauth2.core.RedirectUri
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.TokenType
import kots.oauth2.store.Client
import kots.oauth2.store.CodeRecord
import kots.oauth2.store.CodeStore
import kots.oauth2.store.ConsentStore

final class AuthorizationService[F[_]: Monad](
    codes: CodeStore[F],
    consent: ConsentStore[F],
    clock: Clock[F],
    entropy: Entropy[F],
    policy: LifetimePolicy
) {

  def issue(
      request: AuthorizationRequest,
      client: Client,
      subject: Subject,
      details: AuthorizationDetails
  ): F[Either[OAuth2Error, AuthorizationCode]] =
    validate(request, client).fold(
      errors => errors.head.asLeft.pure[F],
      { case (redirectUri, scopes, pkce) =>
        val supplied = request.redirectUri.isDefined
        consent.decide(request.clientId, subject, scopes).flatMap {
          case false => (OAuth2Error.AccessDenied(): OAuth2Error).asLeft.pure[F]
          case true  =>
            mint(request.clientId, redirectUri, supplied, subject, scopes, details, pkce, request.resource)
        }
      }
    )

  def target(client: Client, requested: Option[RedirectUri]): Either[ClientFault, RedirectUri] =
    (requested, client.redirectUris.toList) match {
      case (Some(uri), _) if client.allowsRedirect(uri) => Right(uri)
      case (Some(_), _)                                 => Left(ClientFault.RedirectNotRegistered)
      case (None, single :: Nil)                        => Right(single)
      case (None, _)                                    => Left(ClientFault.RedirectMissing)
    }

  private def validate(
      request: AuthorizationRequest,
      client: Client
  ): ValidatedNec[OAuth2Error, (RedirectUri, Scopes, Pkce)] =
    (redirect(client, request.redirectUri), scopes(client, request.scope), challenge(request.pkce)).tupled

  private def redirect(
      client: Client,
      requested: Option[RedirectUri]
  ): ValidatedNec[OAuth2Error, RedirectUri] =
    target(client, requested).leftMap(_.error).toValidatedNec

  private def scopes(client: Client, requested: Scopes): ValidatedNec[OAuth2Error, Scopes] =
    Either
      .cond(client.allowsScopes(requested), requested, OAuth2Error.InvalidScope(): OAuth2Error)
      .toValidatedNec

  private def challenge(requested: Option[Pkce]): ValidatedNec[OAuth2Error, Pkce] =
    requested match {
      case Some(pkce) if pkce.method == CodeChallengeMethod.S256 => pkce.validNec
      case Some(_)                                               =>
        OAuth2Error.InvalidRequest(Some("only S256 code_challenge_method is supported")).invalidNec
      case None => OAuth2Error.InvalidRequest(Some("code_challenge is required")).invalidNec
    }

  private def mint(
      clientId: ClientId,
      redirectUri: RedirectUri,
      supplied: Boolean,
      subject: Subject,
      scopes: Scopes,
      details: AuthorizationDetails,
      pkce: Pkce,
      resource: Option[kots.oauth2.core.ResourceIndicator]
  ): F[Either[OAuth2Error, AuthorizationCode]] =
    for {
      now <- clock.instant
      raw <- entropy.bytes(AuthorizationService.CodeEntropyBytes)
      parsed = AuthorizationCode
        .from(Entropy.hex(raw))
        .leftMap(failure =>
          OAuth2Error.ServerError(Some(s"${failure.typeName}: ${failure.reason}")): OAuth2Error
        )
      issued <- parsed.fold(
        error => error.asLeft.pure[F],
        code =>
          codes
            .save(
              CodeRecord(
                code = code,
                clientId = clientId,
                redirectUri = redirectUri,
                redirectSupplied = supplied,
                subject = subject,
                scopes = scopes,
                details = details,
                pkce = Some(pkce),
                expiresAt = Lifetime.expiresAt(now, LifetimePolicy.of(policy, TokenType.AuthorizationCode)),
                resource = resource
              )
            )
            .as(Right(code))
      )
    } yield issued
}

object AuthorizationService {
  val CodeEntropyBytes: Int = 32
}
