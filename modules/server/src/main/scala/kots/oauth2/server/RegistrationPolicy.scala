package kots.oauth2.server

import kots.oauth2.core.ClientRegistration
import kots.oauth2.core.GrantType
import kots.oauth2.core.OAuth2Error
import kots.oauth2.core.RegistrationToken
import kots.oauth2.core.RegistrationTokenHash
import kots.oauth2.core.Scopes

/** What a registration may ask for; a missing bound lets anything through. */
final case class RegistrationPolicy(
    scopes: Option[Scopes] = None,
    redirectSchemes: Option[Set[String]] = None,
    grantTypes: Option[Set[GrantType]] = None,
    initialToken: Option[RegistrationTokenHash] = None
) {

  def admits(registration: ClientRegistration): Either[OAuth2Error, Unit] =
    for {
      _ <- Either.cond(
        scopes.forall(Scopes.isSubsetOf(registration.scopes, _)),
        (),
        OAuth2Error.InvalidClientMetadata(Some("the scope is beyond the policy")): OAuth2Error
      )
      _ <- Either.cond(
        grantTypes.forall(registration.grantTypes.subsetOf),
        (),
        OAuth2Error.InvalidClientMetadata(Some("the grant type is beyond the policy")): OAuth2Error
      )
      _ <- Either.cond(
        redirectSchemes.forall(allowed =>
          registration.redirectUris.forall(uri => allowed.contains(uri.value.takeWhile(_ != ':')))
        ),
        (),
        OAuth2Error.InvalidRedirectUri(Some("the redirect scheme is beyond the policy")): OAuth2Error
      )
    } yield ()

  def opens(presented: Option[String]): Boolean =
    initialToken.forall(hash =>
      presented
        .flatMap(raw => RegistrationToken.from(raw).toOption)
        .exists(RegistrationTokenHash.verify(hash, _))
    )
}

object RegistrationPolicy {

  val unbounded: RegistrationPolicy = RegistrationPolicy()
}
