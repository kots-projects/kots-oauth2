package kots.oauth2.jose

import java.security.PrivateKey
import java.time.Instant

import cats.syntax.traverse._

import kots.oauth2.core.Acr
import kots.oauth2.core.Audience
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.CertificateThumbprint
import kots.oauth2.core.ClientId
import kots.oauth2.core.ClockSkew
import kots.oauth2.core.Issuer
import kots.oauth2.core.JwtId
import kots.oauth2.core.KeyId
import kots.oauth2.core.KeyThumbprint
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import io.circe.Json

final case class SigningKey(kid: KeyId, alg: Alg, key: PrivateKey)

final case class JwtClaims(
    issuer: Issuer,
    subject: Subject,
    audience: List[Audience],
    clientId: ClientId,
    scopes: Scopes,
    issuedAt: Instant,
    expiresAt: Instant,
    tokenId: JwtId,
    acr: Option[Acr] = None,
    jkt: Option[KeyThumbprint] = None,
    x5t: Option[CertificateThumbprint] = None,
    notBefore: Option[Instant] = None,
    details: AuthorizationDetails = AuthorizationDetails.empty,
    extra: Map[String, Json] = Map.empty
)

object Jwt {

  val AccessTokenType: String = "at+jwt"

  val IdentityAssertionTyp: String = "oauth-id-jag+jwt"

  def issue(signing: SigningKey, claims: JwtClaims): Either[ParseFailure, String] =
    Either
      .cond(
        claims.extra.keys.forall(!ReservedClaims.contains(_)),
        (),
        ParseFailure("Jwt", "an extra claim names a reserved claim")
      )
      .flatMap(_ => Jws.sign(signing.alg, signing.kid, signing.key, render(claims), AccessTokenType))

  val ReservedClaims: Set[String] = Set(
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "client_id",
    "azp",
    "scope",
    "acr",
    "cnf",
    Details.Claim
  )

  def claims(
      compact: String,
      keys: Jwks,
      now: Instant,
      types: Set[String] = Set(AccessTokenType),
      skew: ClockSkew = ClockSkew.zero
  ): Either[ParseFailure, JwtClaims] =
    for {
      payload <- types.toList
        .map(typ => Jws.verify(compact, keys, typ))
        .reduceLeft((first, second) => first.orElse(second))
      parsed <- parse(payload)
      _ <- Either.cond(
        now.minus(skew.duration).isBefore(parsed.expiresAt),
        (),
        ParseFailure("Jwt", "expired")
      )
      _ <- Either.cond(
        !now.plus(skew.duration).isBefore(parsed.issuedAt),
        (),
        ParseFailure("Jwt", "issued in the future")
      )
      _ <- parsed.notBefore match {
        case None        => Right(())
        case Some(valid) =>
          Either.cond(!now.plus(skew.duration).isBefore(valid), (), ParseFailure("Jwt", "not yet valid"))
      }
    } yield parsed

  def render(claims: JwtClaims): String =
    Json
      .fromFields(
        List(
          "iss" -> Json.fromString(claims.issuer.value),
          "sub" -> Json.fromString(claims.subject.value),
          "client_id" -> Json.fromString(claims.clientId.value),
          "jti" -> Json.fromString(claims.tokenId.value),
          "iat" -> Json.fromLong(claims.issuedAt.getEpochSecond),
          "exp" -> Json.fromLong(claims.expiresAt.getEpochSecond)
        ) ++
          claims.notBefore.map(value => "nbf" -> Json.fromLong(value.getEpochSecond)) ++
          audienceOf(claims.audience) ++
          claims.acr.map(value => "acr" -> Json.fromString(value.value)) ++
          (if (claims.details.value.isEmpty) Nil
           else List(Details.Claim -> Details.render(claims.details))) ++
          confirmation(claims) ++
          (if (claims.scopes.value.isEmpty) Nil
           else
             List(
               "scope" -> Json.fromString(claims.scopes.value.map(_.value).toVector.sorted.mkString(" "))
             )) ++
          claims.extra.toList
      )
      .noSpaces

  val CertificateConfirmation: String = "x5t#S256"

  private def audienceOf(audience: List[Audience]): List[(String, Json)] =
    audience match {
      case Nil        => Nil
      case one :: Nil => List("aud" -> Json.fromString(one.value))
      case many       => List("aud" -> Json.fromValues(many.map(value => Json.fromString(value.value))))
    }

  private def confirmation(claims: JwtClaims): Option[(String, Json)] = {
    val members = claims.jkt.map(value => "jkt" -> Json.fromString(value.value)).toList ++
      claims.x5t.map(value => CertificateConfirmation -> Json.fromString(value.value)).toList
    if (members.isEmpty) None else Some("cnf" -> Json.fromFields(members))
  }

  private def parse(payload: String): Either[ParseFailure, JwtClaims] =
    for {
      json <- io.circe.parser.parse(payload).left.map(_ => ParseFailure("Jwt", "payload is not json"))
      cursor = json.hcursor
      issuer <- string(cursor, "iss").flatMap(Issuer.from)
      subject <- string(cursor, "sub").flatMap(Subject.from)
      clientId <- string(cursor, "client_id")
        .orElse(string(cursor, "azp"))
        .flatMap(ClientId.from)
      tokenId <- string(cursor, "jti").flatMap(JwtId.from)
      issuedAt <- number(cursor, "iat")
      expiresAt <- number(cursor, "exp")
      notBefore <- cursor
        .get[Long]("nbf")
        .toOption
        .traverse(seconds => (Right(Instant.ofEpochSecond(seconds)): Either[ParseFailure, Instant]))
      audience <- audiences(cursor)
      scopes <- cursor.get[String]("scope").toOption.traverse(Scopes.parse).map(_.getOrElse(Scopes.empty))
      acr <- cursor.get[String]("acr").toOption.traverse(Acr.from)
      details <- cursor
        .downField(Details.Claim)
        .focus
        .fold(Right(AuthorizationDetails.empty): Either[ParseFailure, AuthorizationDetails])(Details.of)
      jkt <- cursor.downField("cnf").get[String]("jkt").toOption.traverse(KeyThumbprint.from)
      x5t <- cursor
        .downField("cnf")
        .get[String](CertificateConfirmation)
        .toOption
        .traverse(CertificateThumbprint.from)
    } yield JwtClaims(
      issuer,
      subject,
      audience,
      clientId,
      scopes,
      issuedAt,
      expiresAt,
      tokenId,
      acr,
      jkt,
      x5t,
      notBefore,
      details,
      json.asObject.fold(Map.empty[String, Json])(obj =>
        obj.toMap.filter { case (name, _) => !ReservedClaims.contains(name) }
      )
    )

  private def audiences(cursor: io.circe.HCursor): Either[ParseFailure, List[Audience]] =
    cursor
      .get[String]("aud")
      .toOption
      .map(List(_))
      .orElse(cursor.get[List[String]]("aud").toOption)
      .getOrElse(Nil)
      .traverse(Audience.from)

  private def string(cursor: io.circe.HCursor, name: String): Either[ParseFailure, String] =
    cursor.get[String](name).left.map(_ => ParseFailure("Jwt", s"no $name claim"))

  private def number(cursor: io.circe.HCursor, name: String): Either[ParseFailure, Instant] =
    cursor.get[Long](name).left.map(_ => ParseFailure("Jwt", s"no $name claim")).map(Instant.ofEpochSecond)
}
