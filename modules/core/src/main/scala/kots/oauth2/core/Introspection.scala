package kots.oauth2.core

import java.time.Instant

import cats.data.ValidatedNec
import cats.syntax.all._

final case class IntrospectionRequest(token: RevocationToken, hint: Option[TokenTypeHint])

object IntrospectionRequest {

  def from(params: Map[String, String]): ValidatedNec[OAuth2Error, IntrospectionRequest] =
    (
      Params.field(params, "token")(RevocationToken.from),
      Params.fieldOpt(params, "token_type_hint")(TokenTypeHint.from)
    ).mapN(IntrospectionRequest.apply)
}

sealed abstract class IntrospectionResponse(val active: Boolean)

object IntrospectionResponse {

  val ActiveFlag: String = "active"

  case object Inactive extends IntrospectionResponse(false)

  final case class Active(
      kind: TokenTypeHint,
      scopes: Scopes,
      clientId: ClientId,
      subject: Subject,
      issuedAt: Instant,
      expiresAt: Instant,
      notBefore: Instant,
      username: Option[Subject] = None,
      audience: Option[Audience] = None,
      jkt: Option[KeyThumbprint] = None,
      x5t: Option[CertificateThumbprint] = None
  ) extends IntrospectionResponse(true)

  object Active {

    val AccessTokenType: String = "Bearer"
  }

  def inactive: IntrospectionResponse = Inactive

  def active(
      kind: TokenTypeHint,
      scopes: Scopes,
      clientId: ClientId,
      subject: Subject,
      issuedAt: Instant,
      expiresAt: Instant,
      notBefore: Instant,
      username: Option[Subject] = None,
      audience: Option[Audience] = None,
      jkt: Option[KeyThumbprint] = None,
      x5t: Option[CertificateThumbprint] = None
  ): IntrospectionResponse =
    Active(kind, scopes, clientId, subject, issuedAt, expiresAt, notBefore, username, audience, jkt, x5t)
}
