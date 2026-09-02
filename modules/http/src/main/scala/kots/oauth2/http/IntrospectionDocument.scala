package kots.oauth2.http

import kots.oauth2.core.ClientId
import kots.oauth2.core.IntrospectionResponse
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.Wire
import io.circe.Json

object IntrospectionDocument {

  def render(response: IntrospectionResponse): Map[String, Json] =
    response match {
      case IntrospectionResponse.Inactive =>
        Map(IntrospectionResponse.ActiveFlag -> Json.False)
      case active: IntrospectionResponse.Active =>
        Map(
          IntrospectionResponse.ActiveFlag -> Json.True,
          "client_id" -> Json.fromString(Wire[ClientId].encode(active.clientId)),
          "token_type" -> Json.fromString(IntrospectionResponse.Active.AccessTokenType),
          "exp" -> Json.fromLong(active.expiresAt.getEpochSecond),
          "iat" -> Json.fromLong(active.issuedAt.getEpochSecond),
          "nbf" -> Json.fromLong(active.notBefore.getEpochSecond),
          "sub" -> Json.fromString(Wire[Subject].encode(active.subject))
        ) ++ active.username.map(owner =>
          "username" -> Json.fromString(Wire[Subject].encode(owner))
        ) ++ active.audience.map(target => "aud" -> Json.fromString(target.value)) ++
          confirmation(active) ++ (if (active.scopes.value.isEmpty) Map.empty[String, Json]
                                   else Map("scope" -> Json.fromString(Wire[Scopes].encode(active.scopes))))
    }

  private def confirmation(active: IntrospectionResponse.Active): Map[String, Json] = {
    val members = active.jkt.map(key => "jkt" -> Json.fromString(key.value)).toList ++
      active.x5t.map(certificate => "x5t#S256" -> Json.fromString(certificate.value)).toList
    if (members.isEmpty) Map.empty else Map("cnf" -> Json.fromFields(members))
  }
}
