package kots.oauth2.store

import java.time.Instant

import kots.oauth2.core.AccessToken
import kots.oauth2.core.AccessTokenHash
import kots.oauth2.core.Audience
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.CertificateThumbprint
import kots.oauth2.core.ClientId
import kots.oauth2.core.GrantId
import kots.oauth2.core.GrantType
import kots.oauth2.core.KeyThumbprint
import kots.oauth2.core.RefreshToken
import kots.oauth2.core.RefreshTokenHash
import kots.oauth2.core.RevocationToken
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.TokenTypeHint

final case class TokenRecord(
    accessTokenHash: AccessTokenHash,
    refreshTokenHash: Option[RefreshTokenHash],
    grantId: GrantId,
    clientId: ClientId,
    subject: Subject,
    scopes: Scopes,
    details: AuthorizationDetails,
    issuedAt: Instant,
    accessExpiresAt: Instant,
    refreshExpiresAt: Option[Instant],
    audience: Option[Audience] = None,
    actor: Option[Subject] = None,
    grant: GrantType = GrantType.AuthorizationCode,
    jkt: Option[KeyThumbprint] = None,
    x5t: Option[CertificateThumbprint] = None
) {
  def isAccessExpired(now: Instant): Boolean = !now.isBefore(accessExpiresAt)

  def isRefreshExpired(now: Instant): Boolean =
    refreshExpiresAt.fold(true)(expiry => !now.isBefore(expiry))

  def matchesAccess(token: AccessToken): Boolean =
    AccessTokenHash.verify(accessTokenHash, token)

  def matchesRefresh(token: RefreshToken): Boolean =
    refreshTokenHash.exists(hash => RefreshTokenHash.verify(hash, token))
}

final case class IssuedToken(
    accessToken: AccessToken,
    refreshToken: Option[RefreshToken],
    record: TokenRecord
)

trait TokenStore[F[_]] {
  def save(record: TokenRecord): F[Unit]

  def findByAccess(token: AccessToken): F[Option[TokenRecord]]

  def findByRefresh(token: RefreshToken): F[Option[TokenRecord]]

  def drop(refreshToken: RefreshToken): F[Unit]

  def retire(refreshToken: RefreshToken, grantId: GrantId): F[Boolean]

  def rotated(refreshToken: RefreshToken): F[Option[GrantId]]

  def revoke(token: RevocationToken, hint: Option[TokenTypeHint], clientId: ClientId): F[Option[GrantId]]

  def revokeGrant(grantId: GrantId): F[Unit]

  def removeClient(clientId: ClientId): F[Unit]

  def sweep: F[Int]
}
